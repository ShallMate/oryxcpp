// Copyright 2025 Guowei Ling.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "oryxcpp/spdz_mpc.h"

#include <cryptoTools/Crypto/RandomOracle.h>
#include <libOTe/TwoChooseOne/SoftSpokenOT/SoftSpokenMalOtExt.h>
#include <libOTe/TwoChooseOne/SoftSpokenOT/SoftSpokenShOtExt.h>
#include <libOTe/Vole/Silent/SilentVoleReceiver.h>
#include <libOTe/Vole/Silent/SilentVoleSender.h>
#include <macoro/sync_wait.h>
#include <macoro/when_all.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

#include "oryxcpp/relic_context.h"

namespace oryxcpp {

namespace {

constexpr size_t kVoleBatchSize = 512;
constexpr size_t kTripleCacheBatch = 16;
const oc::block kDealerSeed(0x4f7279784d504331ULL, 0x9e3779b97f4a7c15ULL);

inline Fp256 ExpandBlockToFp(const oc::block& b, const PrimeField& field) {
  std::array<oc::block, 4> blocks;
  oc::mAesFixedKey.ecbEncCounterMode(b, blocks);
  std::array<uint64_t, 8> words{};
  std::memcpy(words.data(), blocks.data(), sizeof(words));
  return field.Reduce512(words);
}

inline std::array<uint8_t, 32> HashCommit(std::span<const uint8_t> payload,
                                          const oc::block& nonce) {
  std::array<uint8_t, 32> digest{};
  oc::RandomOracle ro(32);
  if (!payload.empty()) {
    ro.Update(payload.data(), payload.size());
  }
  ro.Update(nonce);
  ro.Final(digest);
  return digest;
}

inline std::vector<Fp256> UnpackFpVec(std::span<const uint8_t> buf) {
  if (buf.size() % 32 != 0) {
    throw std::runtime_error("UnpackFpVec: buffer size not multiple of 32");
  }
  size_t n = buf.size() / 32;
  std::vector<Fp256> out(n);
  for (size_t i = 0; i < n; ++i) {
    out[i] = Fp256::FromLittleEndian(buf.subspan(i * 32, 32));
  }
  return out;
}

}  // namespace

struct SpdzMpcSystem::Impl {
  struct PeerChannel {
    coproto::Socket vole_send_sock;
    coproto::Socket vole_recv_sock;
    coproto::Socket ot_send_sock;
    coproto::Socket ot_recv_sock;

    // SilentVole state (used in malicious mode to authenticate against alpha_j)
    oc::SilentVoleSender<Fp256, Fp256, CoeffCtxFp> vole_sender;
    oc::SilentVoleReceiver<Fp256, Fp256, CoeffCtxFp> vole_recver;
    std::vector<Fp256> send_b;
    size_t send_pos = 0;
    std::vector<Fp256> recv_a;
    std::vector<Fp256> recv_c;
    size_t recv_pos = 0;

    // SoftSpokenOT state (used for Gilboa OLE in Beaver triple generation)
    oc::SoftSpokenMalOtSender base_mal_sender;
    oc::SoftSpokenMalOtReceiver base_mal_recver;
    oc::SoftSpokenMalOtSender mal_ot_sender;
    oc::SoftSpokenMalOtReceiver mal_ot_recver;
    oc::SoftSpokenShOtSender<> sh_ot_sender;
    oc::SoftSpokenShOtReceiver<> sh_ot_recver;
    bool ot_send_init = false;
    bool ot_recv_init = false;
  };

  std::vector<std::unique_ptr<PeerChannel>> peers;
  std::vector<BeaverTriple> triple_cache;
  bool malicious_flag = false;
  bool mal_base_ready = false;

  Impl(MpcNetwork& net, bool malicious_security)
      : malicious_flag(malicious_security) {
    size_t world = net.WorldSize();
    size_t rank = net.Rank();
    peers.resize(world);
    for (size_t j = 0; j < world; ++j) {
      if (j == rank) continue;
      peers[j] = std::make_unique<PeerChannel>();
      auto& sock = net.Peer(j);
      // Fork in identical SessionID order across every pair (rank, j)
      if (rank < j) {
        peers[j]->vole_send_sock = sock.fork();
        peers[j]->vole_recv_sock = sock.fork();
        peers[j]->ot_send_sock = sock.fork();
        peers[j]->ot_recv_sock = sock.fork();
      } else {
        peers[j]->vole_recv_sock = sock.fork();
        peers[j]->vole_send_sock = sock.fork();
        peers[j]->ot_recv_sock = sock.fork();
        peers[j]->ot_send_sock = sock.fork();
      }
      if (malicious_security) {
        peers[j]->base_mal_sender.init(2, true);
        peers[j]->base_mal_recver.init(2, true);
      } else {
        peers[j]->sh_ot_sender.init(2, true);
        peers[j]->sh_ot_recver.init(2, true);
      }
    }
  }

  // Runs 1 shared bidirectional BaseOT + SoftSpoken extension per peer and feeds
  // independent 128-OT base slices via setBaseOts() to Gilboa OLE and SilentVole.
  coproto::task<void> EnsureMalBaseOts(oc::PRNG& prng) {
    if (mal_base_ready || !malicious_flag) co_return;
    EnsureRelicContext();
    size_t world = peers.size();
    constexpr size_t kBaseCount = 128;
    constexpr size_t kTotalExt = kBaseCount * 3;

    std::vector<oc::AlignedUnVector<std::array<oc::block, 2>>> ext_send(world);
    std::vector<oc::AlignedUnVector<oc::block>> ext_recv(world);
    std::vector<oc::BitVector> ext_choices(world);

    std::vector<coproto::task<void>> tasks;
    for (size_t j = 0; j < world; ++j) {
      if (!peers[j]) continue;
      auto& p = *peers[j];
      ext_send[j].resize(kTotalExt);
      ext_recv[j].resize(kTotalExt);
      ext_choices[j].resize(kTotalExt);
      ext_choices[j].randomize(prng);
      tasks.push_back(
          p.base_mal_sender.send(ext_send[j], prng, p.ot_send_sock));
      tasks.push_back(p.base_mal_recver.receive(
          ext_choices[j], ext_recv[j], prng, p.ot_recv_sock));
    }
    auto res = co_await macoro::when_all_ready(std::move(tasks));
    for (auto& r : res) r.result();

    auto sub_choices = [](const oc::BitVector& src, size_t offset,
                          size_t count) {
      oc::BitVector sub(count);
      for (size_t b = 0; b < count; ++b) {
        sub[b] = src[offset + b] ? 1 : 0;
      }
      return sub;
    };

    for (size_t j = 0; j < world; ++j) {
      if (!peers[j]) continue;
      auto& p = *peers[j];

      p.mal_ot_sender.init(2, true);
      p.mal_ot_recver.init(2, true);
      p.vole_sender.mOtExtSender.emplace(2);
      p.vole_sender.mOtExtRecver.emplace(2);
      p.vole_recver.mOtExtSender.emplace(2);
      p.vole_recver.mOtExtRecver.emplace(2);

      p.mal_ot_sender.setBaseOts(
          oc::span<oc::block>(ext_recv[j].data(), kBaseCount),
          sub_choices(ext_choices[j], 0, kBaseCount));
      p.mal_ot_recver.setBaseOts(
          oc::span<std::array<oc::block, 2>>(ext_send[j].data(), kBaseCount));

      p.vole_sender.mOtExtSender->setBaseOts(
          oc::span<oc::block>(ext_recv[j].data() + kBaseCount, kBaseCount),
          sub_choices(ext_choices[j], kBaseCount, kBaseCount));
      p.vole_recver.mOtExtRecver->setBaseOts(
          oc::span<std::array<oc::block, 2>>(ext_send[j].data() + kBaseCount,
                                             kBaseCount));

      p.vole_recver.mOtExtSender->setBaseOts(
          oc::span<oc::block>(ext_recv[j].data() + 2 * kBaseCount, kBaseCount),
          sub_choices(ext_choices[j], 2 * kBaseCount, kBaseCount));
      p.vole_sender.mOtExtRecver->setBaseOts(
          oc::span<std::array<oc::block, 2>>(
              ext_send[j].data() + 2 * kBaseCount, kBaseCount));

      p.ot_send_init = true;
      p.ot_recv_init = true;
    }
    mal_base_ready = true;
  }

  coproto::task<void> RefillVoleSend(size_t peer, const Fp256& alpha_i,
                                     const PrimeField& field, oc::PRNG& prng) {
    EnsureRelicContext();
    PrimeField::SetActive(&field);
    auto& p = *peers[peer];
    CoeffCtxFp ctx(&field);
    // Generate kVoleBatchSize + 1 VOLEs; the extra slot is used for consistency check.
    size_t total = kVoleBatchSize + 1;
    p.vole_sender.configure(total, oc::SilentBaseType::BaseExtend, 128, ctx);
    oc::AlignedUnVector<Fp256> b(total);
    co_await p.vole_sender.silentSend(alpha_i, b, prng, p.vole_send_sock);

    // 1-round malicious consistency check over F_p:
    // Receiver commits to (C_chk, A_chk) = (c* + sum X^{k+1} c_k, a* + sum X^{k+1} a_k)
    // using challenge X derived from seed, and Sender verifies B_chk + C_chk * alpha_i == A_chk.
    oc::block seed;
    prng.get(&seed, 1);
    co_await p.vole_send_sock.send(seed);

    std::array<uint8_t, 64> msg{};  // C_chk (32B) || A_chk (32B)
    co_await p.vole_send_sock.recv(msg);
    Fp256 c_chk = Fp256::FromLittleEndian(std::span<const uint8_t>(msg.data(), 32));
    Fp256 a_chk = Fp256::FromLittleEndian(std::span<const uint8_t>(msg.data() + 32, 32));

    Fp256 x = ExpandBlockToFp(seed, field);
    std::vector<Fp256> x_pows(kVoleBatchSize);
    Fp256 x_pow = x;
    for (size_t k = 0; k < kVoleBatchSize; ++k) {
      x_pows[k] = x_pow;
      x_pow = field.Mul(x_pow, x);
    }
    Fp256 b_chk = field.Add(
        b[kVoleBatchSize],
        field.InnerProduct(x_pows,
                           std::span<const Fp256>(b.data(), kVoleBatchSize)));
    Fp256 expected_a = field.Add(b_chk, field.Mul(c_chk, alpha_i));
    if (expected_a != a_chk) {
      throw std::runtime_error(
          "SilentVole consistency check failed (malicious receiver)");
    }

    p.send_b.assign(b.begin(), b.begin() + kVoleBatchSize);
    p.send_pos = 0;
  }

  coproto::task<void> RefillVoleRecv(size_t peer, const PrimeField& field,
                                     oc::PRNG& prng) {
    EnsureRelicContext();
    PrimeField::SetActive(&field);
    auto& p = *peers[peer];
    CoeffCtxFp ctx(&field);
    size_t total = kVoleBatchSize + 1;
    p.vole_recver.configure(total, oc::SilentBaseType::BaseExtend, 128, ctx);
    oc::AlignedUnVector<Fp256> c(total);
    oc::AlignedUnVector<Fp256> a(total);
    co_await p.vole_recver.silentReceive(c, a, prng, p.vole_recv_sock);

    oc::block seed;
    co_await p.vole_recv_sock.recv(seed);

    Fp256 x = ExpandBlockToFp(seed, field);
    std::vector<Fp256> x_pows(kVoleBatchSize);
    Fp256 x_pow = x;
    for (size_t k = 0; k < kVoleBatchSize; ++k) {
      x_pows[k] = x_pow;
      x_pow = field.Mul(x_pow, x);
    }
    Fp256 c_chk = field.Add(
        c[kVoleBatchSize],
        field.InnerProduct(x_pows,
                           std::span<const Fp256>(c.data(), kVoleBatchSize)));
    Fp256 a_chk = field.Add(
        a[kVoleBatchSize],
        field.InnerProduct(x_pows,
                           std::span<const Fp256>(a.data(), kVoleBatchSize)));

    std::array<uint8_t, 64> msg{};
    c_chk.ToLittleEndian(std::span<uint8_t>(msg.data(), 32));
    a_chk.ToLittleEndian(std::span<uint8_t>(msg.data() + 32, 32));
    co_await p.vole_recv_sock.send(msg);

    p.recv_c.assign(c.begin(), c.begin() + kVoleBatchSize);
    p.recv_a.assign(a.begin(), a.begin() + kVoleBatchSize);
    p.recv_pos = 0;
  }

  // Batched Gilboa OLE over F_p using SoftSpokenOT:
  // Sender holds y[0..count-1], Receiver holds x[0..count-1].
  // Outputs s[0..count-1] (Sender) and r[0..count-1] (Receiver) such that
  // s[k] + r[k] = x[k] * y[k] mod p.
  coproto::task<std::vector<Fp256>> GilboaOleSend(
      size_t peer, std::vector<Fp256> y, const PrimeField& field,
      bool malicious_security, oc::PRNG& prng) {
    EnsureRelicContext();
    size_t count = y.size();
    std::vector<Fp256> s(count, Fp256::Zero());
    if (count == 0) co_return s;

    auto& p = *peers[peer];
    size_t bits = field.BitLength();
    size_t num_ots = count * bits;

    oc::AlignedUnVector<std::array<oc::block, 2>> ot_msgs(num_ots);
    if (malicious_security) {
      if (!p.ot_send_init) {
        co_await p.mal_ot_sender.genBaseOts(prng, p.ot_send_sock);
        p.ot_send_init = true;
      }
      co_await p.mal_ot_sender.send(ot_msgs, prng, p.ot_send_sock);
    } else {
      if (!p.ot_send_init) {
        co_await p.sh_ot_sender.genBaseOts(prng, p.ot_send_sock);
        p.ot_send_init = true;
      }
      co_await p.sh_ot_sender.send(ot_msgs, prng, p.ot_send_sock);
    }

    // Batch-expand all OT block pairs with VAES + AVX-512 IFMA.
    std::vector<Fp256> h0(num_ots);
    std::vector<Fp256> h1(num_ots);
    field.ExpandBlockPairsToFpBatch(ot_msgs.data(), num_ots, h0.data(),
                                    h1.data());

    std::vector<Fp256> diff(num_ots);
    field.SubBatch(h0, h1, diff);

    std::vector<Fp256> tau_vec(num_ots);
    std::vector<Fp256> pow2_y(bits);
    for (size_t k = 0; k < count; ++k) {
      Fp256 cur_y = y[k];
      for (size_t bit = 0; bit < bits; ++bit) {
        pow2_y[bit] = cur_y;
        cur_y = field.Add(cur_y, cur_y);
      }
      size_t base = k * bits;
      field.AddBatch(std::span<const Fp256>(diff.data() + base, bits), pow2_y,
                     std::span<Fp256>(tau_vec.data() + base, bits));

      s[k] = field.Neg(
          field.Sum(std::span<const Fp256>(h0.data() + base, bits)));
    }

    co_await p.ot_send_sock.send(tau_vec);
    co_return s;
  }

  coproto::task<std::vector<Fp256>> GilboaOleRecv(
      size_t peer, std::vector<Fp256> x, const PrimeField& field,
      bool malicious_security, oc::PRNG& prng) {
    EnsureRelicContext();
    size_t count = x.size();
    std::vector<Fp256> r(count, Fp256::Zero());
    if (count == 0) co_return r;

    auto& p = *peers[peer];
    size_t bits = field.BitLength();
    size_t num_ots = count * bits;

    oc::BitVector choices(num_ots);
    if (bits == 256) {
      std::memcpy(choices.data(), x.data(), count * 32);
    } else {
      for (size_t k = 0; k < count; ++k) {
        for (size_t bit = 0; bit < bits; ++bit) {
          choices[k * bits + bit] = x[k].Bit(bit) ? 1 : 0;
        }
      }
    }

    oc::AlignedUnVector<oc::block> ot_msgs(num_ots);
    if (malicious_security) {
      if (!p.ot_recv_init) {
        co_await p.mal_ot_recver.genBaseOts(prng, p.ot_recv_sock);
        p.ot_recv_init = true;
      }
      co_await p.mal_ot_recver.receive(choices, ot_msgs, prng, p.ot_recv_sock);
    } else {
      if (!p.ot_recv_init) {
        co_await p.sh_ot_recver.genBaseOts(prng, p.ot_recv_sock);
        p.ot_recv_init = true;
      }
      co_await p.sh_ot_recver.receive(choices, ot_msgs, prng, p.ot_recv_sock);
    }

    std::vector<Fp256> tau_vec(num_ots);
    co_await p.ot_recv_sock.recv(tau_vec);

    // Batch-expand chosen OT blocks with VAES + AVX-512 IFMA, then sum
    // branchlessly in 8-wide AVX-512 lanes via SumMaskedAdd.
    std::vector<Fp256> hb(num_ots);
    field.ExpandBlocksToFpBatch(ot_msgs.data(), num_ots, hb.data());

    const uint8_t* cbytes = choices.data();
    for (size_t k = 0; k < count; ++k) {
      size_t base = k * bits;
      r[k] = field.SumMaskedAdd(
          std::span<const Fp256>(hb.data() + base, bits),
          std::span<const Fp256>(tau_vec.data() + base, bits), cbytes, base,
          num_ots);
    }

    co_return r;
  }
};

SpdzMpcSystem::SpdzMpcSystem(std::shared_ptr<MpcNetwork> net,
                             bool malicious_security, const PrimeField& field,
                             PreprocMode mode, oc::block prng_seed)
    : net_(std::move(net)),
      rank_(net_ ? net_->Rank() : 0),
      world_size_(net_ ? net_->WorldSize() : 0),
      malicious_security_(malicious_security),
      field_(field),
      mode_(mode),
      prng_(prng_seed),
      dealer_prng_(kDealerSeed) {
  if (!net_) {
    throw std::invalid_argument("SpdzMpcSystem: net cannot be null");
  }
  if (malicious_security_) {
    if (mode_ == PreprocMode::TrustedDealer) {
      for (size_t p = 0; p < world_size_; ++p) {
        Fp256 a = field_.Random(dealer_prng_);
        if (p == rank_) alpha_i_ = a;
      }
    } else {
      alpha_i_ = field_.Random(prng_);
    }
  }
  impl_ = std::make_unique<Impl>(*net_, malicious_security_);
}

SpdzMpcSystem::~SpdzMpcSystem() = default;
SpdzMpcSystem::SpdzMpcSystem(SpdzMpcSystem&&) noexcept = default;
SpdzMpcSystem& SpdzMpcSystem::operator=(SpdzMpcSystem&&) noexcept = default;

// ========== Local Operations ==========

SecretShare SpdzMpcSystem::SharePublic(const Fp256& value) const {
  SecretShare s;
  s.value_share = (rank_ == 0) ? field_.Reduce256(value) : Fp256::Zero();
  if (malicious_security_) {
    s.mac_share = field_.Mul(alpha_i_, field_.Reduce256(value));
  }
  return s;
}

SecretShare SpdzMpcSystem::Add(const SecretShare& a,
                               const SecretShare& b) const {
  return {
      field_.Add(a.value_share, b.value_share),
      malicious_security_ ? field_.Add(a.mac_share, b.mac_share)
                          : Fp256::Zero(),
  };
}

SecretShare SpdzMpcSystem::Sub(const SecretShare& a,
                               const SecretShare& b) const {
  return {
      field_.Sub(a.value_share, b.value_share),
      malicious_security_ ? field_.Sub(a.mac_share, b.mac_share)
                          : Fp256::Zero(),
  };
}

SecretShare SpdzMpcSystem::AddPlain(const SecretShare& a,
                                    const Fp256& c) const {
  Fp256 c_mod = field_.Reduce256(c);
  SecretShare out = a;
  if (rank_ == 0) {
    out.value_share = field_.Add(out.value_share, c_mod);
  }
  if (malicious_security_) {
    out.mac_share = field_.Add(out.mac_share, field_.Mul(alpha_i_, c_mod));
  }
  return out;
}

SecretShare SpdzMpcSystem::SubPlain(const SecretShare& a,
                                    const Fp256& c) const {
  return AddPlain(a, field_.Neg(field_.Reduce256(c)));
}

SecretShare SpdzMpcSystem::MulPlain(const SecretShare& a,
                                    const Fp256& k) const {
  Fp256 k_mod = field_.Reduce256(k);
  return {
      field_.Mul(k_mod, a.value_share),
      malicious_security_ ? field_.Mul(k_mod, a.mac_share) : Fp256::Zero(),
  };
}

std::vector<SecretShare> SpdzMpcSystem::AddBatch(
    std::span<const SecretShare> a, std::span<const SecretShare> b) const {
  if (a.size() != b.size()) {
    throw std::invalid_argument("AddBatch: size mismatch");
  }
  size_t n = a.size();
  std::vector<SecretShare> out(n);
  if (n < 8) {
    for (size_t i = 0; i < n; ++i) out[i] = Add(a[i], b[i]);
    return out;
  }
  std::vector<Fp256> va(n), vb(n), vo(n);
  for (size_t i = 0; i < n; ++i) {
    va[i] = a[i].value_share;
    vb[i] = b[i].value_share;
  }
  field_.AddBatch(va, vb, vo);
  for (size_t i = 0; i < n; ++i) out[i].value_share = vo[i];
  if (malicious_security_) {
    for (size_t i = 0; i < n; ++i) {
      va[i] = a[i].mac_share;
      vb[i] = b[i].mac_share;
    }
    field_.AddBatch(va, vb, vo);
    for (size_t i = 0; i < n; ++i) out[i].mac_share = vo[i];
  }
  return out;
}

std::vector<SecretShare> SpdzMpcSystem::SubBatch(
    std::span<const SecretShare> a, std::span<const SecretShare> b) const {
  if (a.size() != b.size()) {
    throw std::invalid_argument("SubBatch: size mismatch");
  }
  size_t n = a.size();
  std::vector<SecretShare> out(n);
  if (n < 8) {
    for (size_t i = 0; i < n; ++i) out[i] = Sub(a[i], b[i]);
    return out;
  }
  std::vector<Fp256> va(n), vb(n), vo(n);
  for (size_t i = 0; i < n; ++i) {
    va[i] = a[i].value_share;
    vb[i] = b[i].value_share;
  }
  field_.SubBatch(va, vb, vo);
  for (size_t i = 0; i < n; ++i) out[i].value_share = vo[i];
  if (malicious_security_) {
    for (size_t i = 0; i < n; ++i) {
      va[i] = a[i].mac_share;
      vb[i] = b[i].mac_share;
    }
    field_.SubBatch(va, vb, vo);
    for (size_t i = 0; i < n; ++i) out[i].mac_share = vo[i];
  }
  return out;
}

std::vector<SecretShare> SpdzMpcSystem::MulPlainBatch(
    std::span<const SecretShare> a, std::span<const Fp256> k) const {
  if (a.size() != k.size()) {
    throw std::invalid_argument("MulPlainBatch: size mismatch");
  }
  size_t n = a.size();
  std::vector<SecretShare> out(n);
  if (n < 8) {
    for (size_t i = 0; i < n; ++i) out[i] = MulPlain(a[i], k[i]);
    return out;
  }
  std::vector<Fp256> va(n), vo(n);
  for (size_t i = 0; i < n; ++i) va[i] = a[i].value_share;
  field_.MulBatch(va, k, vo);
  for (size_t i = 0; i < n; ++i) out[i].value_share = vo[i];
  if (malicious_security_) {
    for (size_t i = 0; i < n; ++i) va[i] = a[i].mac_share;
    field_.MulBatch(va, k, vo);
    for (size_t i = 0; i < n; ++i) out[i].mac_share = vo[i];
  }
  return out;
}

// ========== MAC Authentication via libOTe SilentVole ==========

coproto::task<std::vector<SecretShare>>
SpdzMpcSystem::AsyncAuthenticateLocalShares(std::span<const Fp256> my_values) {
  size_t count = my_values.size();
  std::vector<SecretShare> out(count);
  for (size_t k = 0; k < count; ++k) {
    out[k].value_share = field_.Reduce256(my_values[k]);
  }
  if (!malicious_security_ || count == 0) {
    co_return out;
  }

  if (mode_ == PreprocMode::TrustedDealer) {
    // Benchmark-only correlated-PRNG offline mode (simulates ideal dealer).
    Fp256 alpha_global = Fp256::Zero();
    oc::PRNG alpha_prng(kDealerSeed);
    for (size_t p = 0; p < world_size_; ++p) {
      alpha_global = field_.Add(alpha_global, field_.Random(alpha_prng));
    }
    for (size_t k = 0; k < count; ++k) {
      // Zero-sum MAC shares for each party's value_share: sum_j m_j = alpha_global * x_i
      Fp256 mac_total = field_.Mul(alpha_global, out[k].value_share);
      out[k].mac_share = mac_total;
    }
    co_return out;
  }

  // Real libOTe SilentVole MAC authentication:
  // For each peer j != rank_:
  //   - As Receiver against j's alpha_j: pop (c_k, a_k) with a_k = b_k + c_k * alpha_j,
  //     send shift d_k = my_values[k] - c_k to j; my MAC share gets +a_k.
  //   - As Sender with my alpha_i: pop b_k, recv d_k from j; my MAC share gets +(d_k * alpha_i - b_k).
  co_await impl_->EnsureMalBaseOts(prng_);
  std::vector<Fp256> vals(count), self_macs(count);
  for (size_t k = 0; k < count; ++k) vals[k] = out[k].value_share;
  field_.MulConstBatch(vals, alpha_i_, self_macs);
  for (size_t k = 0; k < count; ++k) out[k].mac_share = self_macs[k];

  size_t processed = 0;
  while (processed < count) {
    // Check if any peer's VOLE buffer is exhausted; refill in lockstep across all peers.
    size_t avail = count - processed;
    bool need_refill = false;
    for (size_t j = 0; j < world_size_; ++j) {
      if (j == rank_) continue;
      size_t rem_send =
          impl_->peers[j]->send_b.size() - impl_->peers[j]->send_pos;
      size_t rem_recv =
          impl_->peers[j]->recv_a.size() - impl_->peers[j]->recv_pos;
      if (rem_send == 0 || rem_recv == 0) {
        need_refill = true;
        break;
      }
      avail = std::min({avail, rem_send, rem_recv});
    }

    if (need_refill) {
      std::vector<coproto::task<void>> refill_tasks;
      refill_tasks.reserve((world_size_ - 1) * 2);
      for (size_t j = 0; j < world_size_; ++j) {
        if (j == rank_) continue;
        if (impl_->peers[j]->send_pos >= impl_->peers[j]->send_b.size()) {
          refill_tasks.push_back(
              impl_->RefillVoleSend(j, alpha_i_, field_, prng_));
        }
        if (impl_->peers[j]->recv_pos >= impl_->peers[j]->recv_a.size()) {
          refill_tasks.push_back(impl_->RefillVoleRecv(j, field_, prng_));
        }
      }
      auto res = co_await macoro::when_all_ready(std::move(refill_tasks));
      for (auto& r : res) {
        r.result();
      }
      continue;
    }

    // Exchange masked shifts d_k = my_values[k] - c_k concurrently across all peers!
    std::vector<coproto::task<void>> exch_tasks;
    exch_tasks.reserve(world_size_ - 1);
    std::vector<std::vector<uint8_t>> recv_shifts(world_size_);

    for (size_t j = 0; j < world_size_; ++j) {
      if (j == rank_) continue;
      auto& p = *impl_->peers[j];
      std::vector<uint8_t> send_shift(avail * 32);
      for (size_t t = 0; t < avail; ++t) {
        Fp256 d = field_.Sub(out[processed + t].value_share,
                             p.recv_c[p.recv_pos + t]);
        d.ToLittleEndian(std::span<uint8_t>(send_shift.data() + t * 32, 32));
        out[processed + t].mac_share =
            field_.Add(out[processed + t].mac_share, p.recv_a[p.recv_pos + t]);
      }
      p.recv_pos += avail;
      recv_shifts[j].resize(avail * 32);
      exch_tasks.push_back(
          net_->ExchangeWithPeer(j, std::move(send_shift), recv_shifts[j]));
    }

    auto res = co_await macoro::when_all_ready(std::move(exch_tasks));
    for (auto& r : res) {
      r.result();
    }

    for (size_t j = 0; j < world_size_; ++j) {
      if (j == rank_) continue;
      auto& p = *impl_->peers[j];
      for (size_t t = 0; t < avail; ++t) {
        Fp256 d = Fp256::FromLittleEndian(
            std::span<const uint8_t>(recv_shifts[j].data() + t * 32, 32));
        Fp256 term =
            field_.Sub(field_.Mul(d, alpha_i_), p.send_b[p.send_pos + t]);
        out[processed + t].mac_share =
            field_.Add(out[processed + t].mac_share, term);
      }
      p.send_pos += avail;
    }

    processed += avail;
  }

  co_return out;
}

// ========== Random Shares ==========

coproto::task<std::vector<SecretShare>> SpdzMpcSystem::AsyncRandomShares(
    size_t count) {
  std::vector<Fp256> local_r(count);
  for (size_t i = 0; i < count; ++i) {
    local_r[i] = field_.Random(prng_);
  }
  co_return co_await AsyncAuthenticateLocalShares(local_r);
}

coproto::task<SecretShare> SpdzMpcSystem::AsyncRandomShare() {
  auto v = co_await AsyncRandomShares(1);
  co_return v[0];
}

// ========== Input Sharing ==========

coproto::task<std::vector<SecretShare>> SpdzMpcSystem::AsyncShareMyValues(
    std::span<const Fp256> values) {
  co_return co_await AsyncShareValues(values, values.size(), rank_);
}

coproto::task<SecretShare> SpdzMpcSystem::AsyncShareMyValue(
    const Fp256& value) {
  std::array<Fp256, 1> v{value};
  auto res = co_await AsyncShareMyValues(v);
  co_return res[0];
}

coproto::task<std::vector<SecretShare>> SpdzMpcSystem::AsyncShareValues(
    std::span<const Fp256> values, size_t count, size_t sharer_rank) {
  if (sharer_rank >= world_size_) {
    throw std::invalid_argument("AsyncShareValues: invalid sharer_rank");
  }
  std::vector<SecretShare> out(count);
  if (count == 0) co_return out;

  if (rank_ == sharer_rank) {
    if (values.size() != count) {
      throw std::invalid_argument("AsyncShareValues: values.size() != count");
    }
    // Split each secret x_k into uniform additive shares x_{k,0..n-1}
    std::vector<std::vector<uint8_t>> per_peer(world_size_);
    for (size_t j = 0; j < world_size_; ++j) {
      if (j != rank_) per_peer[j].resize(count * 32);
    }

    std::vector<Fp256> reduced_vals(count);
    for (size_t k = 0; k < count; ++k) {
      reduced_vals[k] = field_.Reduce256(values[k]);
      Fp256 sum = Fp256::Zero();
      for (size_t j = 0; j < world_size_; ++j) {
        if (j == rank_) continue;
        Fp256 rj = field_.Random(prng_);
        sum = field_.Add(sum, rj);
        rj.ToLittleEndian(std::span<uint8_t>(per_peer[j].data() + k * 32, 32));
      }
      out[k].value_share = field_.Sub(reduced_vals[k], sum);
    }

    // Scatter each peer's value share in 1 concurrent round
    co_await net_->ScatterFixed(sharer_rank, per_peer, count * 32);

    if (malicious_security_) {
      // Authenticate reduced_vals against every peer j != sharer_rank using SilentVole
      if (mode_ == PreprocMode::TrustedDealer) {
        Fp256 alpha_global = Fp256::Zero();
        oc::PRNG alpha_prng(kDealerSeed);
        for (size_t p = 0; p < world_size_; ++p) {
          alpha_global = field_.Add(alpha_global, field_.Random(alpha_prng));
        }
        std::vector<std::vector<uint8_t>> mac_shares(world_size_);
        for (size_t j = 0; j < world_size_; ++j) {
          if (j != rank_) mac_shares[j].resize(count * 32);
        }
        for (size_t k = 0; k < count; ++k) {
          Fp256 mac_total = field_.Mul(alpha_global, reduced_vals[k]);
          Fp256 sum = Fp256::Zero();
          for (size_t j = 0; j < world_size_; ++j) {
            if (j == rank_) continue;
            Fp256 mj = field_.Random(prng_);
            sum = field_.Add(sum, mj);
            mj.ToLittleEndian(
                std::span<uint8_t>(mac_shares[j].data() + k * 32, 32));
          }
          out[k].mac_share = field_.Sub(mac_total, sum);
        }
        co_await net_->ScatterFixed(sharer_rank, mac_shares, count * 32);
      } else {
        for (size_t k = 0; k < count; ++k) {
          out[k].mac_share = field_.Mul(alpha_i_, reduced_vals[k]);
        }
        size_t processed = 0;
        while (processed < count) {
          size_t avail = count - processed;
          bool need_refill = false;
          for (size_t j = 0; j < world_size_; ++j) {
            if (j == rank_) continue;
            size_t rem =
                impl_->peers[j]->recv_a.size() - impl_->peers[j]->recv_pos;
            if (rem == 0) {
              need_refill = true;
              break;
            }
            avail = std::min(avail, rem);
          }
          if (need_refill) {
            std::vector<coproto::task<void>> tasks;
            for (size_t j = 0; j < world_size_; ++j) {
              if (j != rank_ &&
                  impl_->peers[j]->recv_pos >= impl_->peers[j]->recv_a.size()) {
                tasks.push_back(impl_->RefillVoleRecv(j, field_, prng_));
              }
            }
            auto res = co_await macoro::when_all_ready(std::move(tasks));
            for (auto& r : res) r.result();
            continue;
          }

          std::vector<std::vector<uint8_t>> shifts(world_size_);
          for (size_t j = 0; j < world_size_; ++j) {
            if (j == rank_) continue;
            auto& p = *impl_->peers[j];
            shifts[j].resize(avail * 32);
            for (size_t t = 0; t < avail; ++t) {
              Fp256 d = field_.Sub(reduced_vals[processed + t],
                                   p.recv_c[p.recv_pos + t]);
              d.ToLittleEndian(
                  std::span<uint8_t>(shifts[j].data() + t * 32, 32));
              out[processed + t].mac_share = field_.Add(
                  out[processed + t].mac_share, p.recv_a[p.recv_pos + t]);
            }
            p.recv_pos += avail;
          }
          co_await net_->ScatterFixed(sharer_rank, shifts, avail * 32);
          processed += avail;
        }
      }
    }
  } else {
    auto my_share_bytes =
        co_await net_->ScatterFixed(sharer_rank, {}, count * 32);
    auto my_shares = UnpackFpVec(my_share_bytes);
    for (size_t k = 0; k < count; ++k) {
      out[k].value_share = my_shares[k];
    }

    if (malicious_security_) {
      if (mode_ == PreprocMode::TrustedDealer) {
        auto mac_bytes =
            co_await net_->ScatterFixed(sharer_rank, {}, count * 32);
        auto macs = UnpackFpVec(mac_bytes);
        for (size_t k = 0; k < count; ++k) {
          out[k].mac_share = macs[k];
        }
      } else {
        auto& p = *impl_->peers[sharer_rank];
        size_t processed = 0;
        while (processed < count) {
          size_t rem = p.send_b.size() - p.send_pos;
          if (rem == 0) {
            co_await impl_->RefillVoleSend(sharer_rank, alpha_i_, field_,
                                           prng_);
            continue;
          }
          size_t avail = std::min(count - processed, rem);
          auto shift_bytes =
              co_await net_->ScatterFixed(sharer_rank, {}, avail * 32);
          auto shifts = UnpackFpVec(shift_bytes);
          for (size_t t = 0; t < avail; ++t) {
            out[processed + t].mac_share = field_.Sub(
                field_.Mul(shifts[t], alpha_i_), p.send_b[p.send_pos + t]);
          }
          p.send_pos += avail;
          processed += avail;
        }
      }
    }
  }

  co_return out;
}

coproto::task<SecretShare> SpdzMpcSystem::AsyncShareValue(const Fp256& value,
                                                          size_t sharer_rank) {
  if (rank_ == sharer_rank) {
    std::array<Fp256, 1> v{value};
    auto res = co_await AsyncShareValues(v, 1, sharer_rank);
    co_return res[0];
  } else {
    auto res = co_await AsyncShareValues({}, 1, sharer_rank);
    co_return res[0];
  }
}

// ========== Beaver Triple Generation (libOTe SoftSpokenOT + SilentVole + Sacrifice) ==========

coproto::task<std::vector<BeaverTriple>> SpdzMpcSystem::AsyncGenerateRawTriples(
    size_t count) {
  std::vector<BeaverTriple> triples(count);
  if (count == 0) co_return triples;

  if (mode_ == PreprocMode::TrustedDealer) {
    // Fast correlated-PRNG Beaver triple provider (optional benchmark mode)
    std::vector<Fp256> u_shares(count), v_shares(count), w_shares(count);
    for (size_t k = 0; k < count; ++k) {
      std::vector<Fp256> us(world_size_), vs(world_size_), ws(world_size_);
      Fp256 u_sum = Fp256::Zero(), v_sum = Fp256::Zero(), w_sum = Fp256::Zero();
      for (size_t p = 0; p < world_size_; ++p) {
        us[p] = field_.Random(dealer_prng_);
        vs[p] = field_.Random(dealer_prng_);
        u_sum = field_.Add(u_sum, us[p]);
        v_sum = field_.Add(v_sum, vs[p]);
      }
      Fp256 w_total = field_.Mul(u_sum, v_sum);
      for (size_t p = 0; p < world_size_ - 1; ++p) {
        ws[p] = field_.Random(dealer_prng_);
        w_sum = field_.Add(w_sum, ws[p]);
      }
      ws[world_size_ - 1] = field_.Sub(w_total, w_sum);
      u_shares[k] = us[rank_];
      v_shares[k] = vs[rank_];
      w_shares[k] = ws[rank_];
    }
    if (!malicious_security_) {
      for (size_t k = 0; k < count; ++k) {
        triples[k].a.value_share = u_shares[k];
        triples[k].b.value_share = v_shares[k];
        triples[k].c.value_share = w_shares[k];
      }
      co_return triples;
    }
    std::vector<Fp256> flat(3 * count);
    for (size_t k = 0; k < count; ++k) {
      flat[k] = u_shares[k];
      flat[count + k] = v_shares[k];
      flat[2 * count + k] = w_shares[k];
    }
    auto auth = co_await AsyncAuthenticateLocalShares(flat);
    for (size_t k = 0; k < count; ++k) {
      triples[k].a = auth[k];
      triples[k].b = auth[count + k];
      triples[k].c = auth[2 * count + k];
    }
    co_return triples;
  }

  // Genuine libOTe protocol:
  if (malicious_security_) {
    co_await impl_->EnsureMalBaseOts(prng_);
  }

  // 1. Sample random u_i, v_i per party
  std::vector<Fp256> u_i(count), v_i(count), w_i(count);
  for (size_t k = 0; k < count; ++k) {
    u_i[k] = field_.Random(prng_);
    v_i[k] = field_.Random(prng_);
  }
  field_.MulBatch(u_i, v_i, w_i);

  // 2. Pairwise bidirectional Gilboa OLE over F_p using SoftSpokenOT:
  //    For every peer j != rank_:
  //      - Direction rank_ -> j: u_rank * v_j (rank_ is OT Receiver, j is OT Sender)
  //      - Direction j -> rank_: u_j * v_rank (j is OT Receiver, rank_ is OT Sender)
  //    All peer pairs execute concurrently via macoro::when_all_ready!
  std::vector<coproto::task<std::vector<Fp256>>> ole_send_tasks;
  std::vector<coproto::task<std::vector<Fp256>>> ole_recv_tasks;
  ole_send_tasks.reserve(world_size_ - 1);
  ole_recv_tasks.reserve(world_size_ - 1);

  for (size_t j = 0; j < world_size_; ++j) {
    if (j == rank_) continue;
    ole_send_tasks.push_back(impl_->GilboaOleSend(
        j, v_i, field_, malicious_security_, prng_));
    ole_recv_tasks.push_back(impl_->GilboaOleRecv(
        j, u_i, field_, malicious_security_, prng_));
  }

  auto both = co_await macoro::when_all_ready(
      macoro::when_all_ready(std::move(ole_send_tasks)),
      macoro::when_all_ready(std::move(ole_recv_tasks)));

  auto send_res = std::move(std::get<0>(both)).result();
  auto recv_res = std::move(std::get<1>(both)).result();
  for (auto& task_res : send_res) {
    auto shares = std::move(task_res).result();
    for (size_t k = 0; k < count; ++k) {
      w_i[k] = field_.Add(w_i[k], shares[k]);
    }
  }
  for (auto& task_res : recv_res) {
    auto shares = std::move(task_res).result();
    for (size_t k = 0; k < count; ++k) {
      w_i[k] = field_.Add(w_i[k], shares[k]);
    }
  }

  if (!malicious_security_) {
    for (size_t k = 0; k < count; ++k) {
      triples[k].a.value_share = u_i[k];
      triples[k].b.value_share = v_i[k];
      triples[k].c.value_share = w_i[k];
    }
    co_return triples;
  }

  // 3. Authenticate all (u_i, v_i, w_i) in one batched SilentVole pass!
  std::vector<Fp256> flat(3 * count);
  for (size_t k = 0; k < count; ++k) {
    flat[k] = u_i[k];
    flat[count + k] = v_i[k];
    flat[2 * count + k] = w_i[k];
  }
  auto auth = co_await AsyncAuthenticateLocalShares(flat);
  for (size_t k = 0; k < count; ++k) {
    triples[k].a = auth[k];
    triples[k].b = auth[count + k];
    triples[k].c = auth[2 * count + k];
  }
  co_return triples;
}

coproto::task<Fp256> SpdzMpcSystem::AsyncCoinFlip() {
  Fp256 r_i = field_.Random(prng_);
  oc::block nonce = prng_.get<oc::block>();
  auto r_bytes = r_i.ToLittleEndianArray();
  auto commit = HashCommit(r_bytes, nonce);

  auto commits = co_await net_->ExchangeAllFixed(commit);
  std::array<uint8_t, 48> reveal{};
  std::memcpy(reveal.data(), r_bytes.data(), 32);
  std::memcpy(reveal.data() + 32, &nonce, 16);
  auto reveals = co_await net_->ExchangeAllFixed(reveal);

  Fp256 sum = r_i;
  for (size_t j = 0; j < world_size_; ++j) {
    if (j == rank_) continue;
    std::span<const uint8_t> r_j(reveals[j].data(), 32);
    oc::block n_j;
    std::memcpy(&n_j, reveals[j].data() + 32, 16);
    auto expected = HashCommit(r_j, n_j);
    if (!std::equal(expected.begin(), expected.end(), commits[j].begin())) {
      throw std::runtime_error("CoinFlip commitment verification failed");
    }
    sum = field_.Add(sum, Fp256::FromLittleEndian(r_j));
  }
  co_return sum;
}

coproto::task<std::vector<BeaverTriple>>
SpdzMpcSystem::AsyncGenerateBeaverTriples(size_t count) {
  if (count == 0) co_return std::vector<BeaverTriple>{};

  if (!malicious_security_ || mode_ == PreprocMode::TrustedDealer) {
    co_return co_await AsyncGenerateRawTriples(count);
  }

  // Malicious SPDZ Triple Sacrifice:
  // Generate 2*count raw triples, coin-flip challenge rho, and sacrifice the
  // second half against the first half in O(1) rounds.
  auto raw = co_await AsyncGenerateRawTriples(2 * count);
  Fp256 rho_seed = co_await AsyncCoinFlip();

  std::vector<Fp256> rhos(count);
  std::vector<SecretShare> to_open(2 * count);
  Fp256 cur_rho = rho_seed;
  for (size_t k = 0; k < count; ++k) {
    rhos[k] = cur_rho;
    // sigma_k = rho_k * u_k - u'_k
    to_open[k] = Sub(MulPlain(raw[k].a, rhos[k]), raw[count + k].a);
    // tau_k = v_k - v'_k
    to_open[count + k] = Sub(raw[k].b, raw[count + k].b);
    cur_rho = field_.Mul(cur_rho, rho_seed);
    if (cur_rho.IsZero()) cur_rho = Fp256::One();
  }

  auto opened = co_await AsyncPartialOpenBatch(to_open);

  std::vector<SecretShare> checks(count);
  for (size_t k = 0; k < count; ++k) {
    const Fp256& sigma = opened[k];
    const Fp256& tau = opened[count + k];
    // chk_k = rho_k * w_k - w'_k - sigma * v'_k - tau * u'_k - sigma * tau
    SecretShare chk = Sub(MulPlain(raw[k].c, rhos[k]), raw[count + k].c);
    chk = Sub(chk, MulPlain(raw[count + k].b, sigma));
    chk = Sub(chk, MulPlain(raw[count + k].a, tau));
    chk = SubPlain(chk, field_.Mul(sigma, tau));
    checks[k] = chk;
  }

  auto chk_opened = co_await AsyncOpenBatch(checks);
  for (size_t k = 0; k < count; ++k) {
    if (!chk_opened[k].IsZero()) {
      throw std::runtime_error(
          "SPDZ Beaver triple sacrifice failed: cheating detected");
    }
  }

  raw.resize(count);
  co_return raw;
}

coproto::task<std::vector<BeaverTriple>> SpdzMpcSystem::AsyncPopTriples(
    size_t count) {
  std::vector<BeaverTriple> out;
  out.reserve(count);

  if (impl_->triple_cache.size() < count) {
    size_t needed = count - impl_->triple_cache.size();
    size_t batch = std::max(needed, kTripleCacheBatch);
    auto fresh = co_await AsyncGenerateBeaverTriples(batch);
    impl_->triple_cache.insert(impl_->triple_cache.end(), fresh.begin(),
                               fresh.end());
  }

  size_t start = impl_->triple_cache.size() - count;
  out.insert(out.end(), impl_->triple_cache.begin() + start,
             impl_->triple_cache.end());
  impl_->triple_cache.resize(start);
  co_return out;
}

// ========== Multiplication ==========

coproto::task<std::vector<SecretShare>> SpdzMpcSystem::AsyncMulBatch(
    std::span<const SecretShare> a, std::span<const SecretShare> b) {
  if (a.size() != b.size()) {
    throw std::invalid_argument("AsyncMulBatch: size mismatch");
  }
  size_t count = a.size();
  if (count == 0) co_return std::vector<SecretShare>{};

  auto triples = co_await AsyncPopTriples(count);

  // Coalesce all (a - u) and (b - v) openings into 1 single communication round!
  std::vector<SecretShare> masks(2 * count);
  for (size_t k = 0; k < count; ++k) {
    masks[k] = Sub(a[k], triples[k].a);
    masks[count + k] = Sub(b[k], triples[k].b);
  }
  auto opened = co_await AsyncPartialOpenBatch(masks);

  std::vector<SecretShare> out(count);
  if (count < 8) {
    for (size_t k = 0; k < count; ++k) {
      const Fp256& eps = opened[k];
      const Fp256& delta = opened[count + k];
      SecretShare c = Add(triples[k].c, MulPlain(triples[k].b, eps));
      c = Add(c, MulPlain(triples[k].a, delta));
      out[k] = AddPlain(c, field_.Mul(eps, delta));
    }
    co_return out;
  }

  std::vector<SecretShare> tb(count), ta(count), tc(count);
  for (size_t k = 0; k < count; ++k) {
    ta[k] = triples[k].a;
    tb[k] = triples[k].b;
    tc[k] = triples[k].c;
  }
  auto eps_span = std::span<const Fp256>(opened.data(), count);
  auto delta_span = std::span<const Fp256>(opened.data() + count, count);
  auto term_eb = MulPlainBatch(tb, eps_span);
  auto term_da = MulPlainBatch(ta, delta_span);
  out = AddBatch(tc, term_eb);
  out = AddBatch(out, term_da);
  std::vector<Fp256> ed(count);
  field_.MulBatch(eps_span, delta_span, ed);
  for (size_t k = 0; k < count; ++k) {
    out[k] = AddPlain(out[k], ed[k]);
  }
  co_return out;
}

coproto::task<SecretShare> SpdzMpcSystem::AsyncMul(const SecretShare& a,
                                                   const SecretShare& b) {
  std::array<SecretShare, 1> va{a}, vb{b};
  auto res = co_await AsyncMulBatch(va, vb);
  co_return res[0];
}

// ========== Open & Commit-Open MAC Verification ==========

coproto::task<std::vector<Fp256>> SpdzMpcSystem::AsyncPartialOpenBatch(
    std::span<const SecretShare> shares) {
  size_t count = shares.size();
  std::vector<Fp256> out(count);
  if (count == 0) co_return out;

  std::vector<uint8_t> send_buf(count * 32);
  for (size_t k = 0; k < count; ++k) {
    out[k] = shares[k].value_share;
  }
  std::memcpy(send_buf.data(), out.data(), count * 32);

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  std::vector<Fp256> other(count);
  for (size_t j = 0; j < world_size_; ++j) {
    if (j == rank_) continue;
    std::memcpy(other.data(), recvs[j].data(), count * 32);
    field_.AddBatch(out, other, out);
  }
  co_return out;
}

coproto::task<Fp256> SpdzMpcSystem::AsyncPartialOpen(const SecretShare& share) {
  std::array<SecretShare, 1> v{share};
  auto res = co_await AsyncPartialOpenBatch(v);
  co_return res[0];
}

coproto::task<void> SpdzMpcSystem::AsyncVerifyMacBatch(
    std::span<const SecretShare> shares, std::span<const Fp256> opened_values) {
  if (!malicious_security_ || shares.empty()) co_return;
  if (shares.size() != opened_values.size()) {
    throw std::invalid_argument("AsyncVerifyMacBatch: size mismatch");
  }

  // Batched SPDZ MAC Check with random linear combination:
  // Derive public challenge coefficients chi_k from opened values, compute
  //   t_i = sum_k chi_k * (m_i(x_k) - alpha_i * x_k) mod p,
  // then Commit-and-Open t_i across all parties and verify sum_i t_i == 0.
  std::vector<uint8_t> opened_bytes(opened_values.size() * 32);
  for (size_t k = 0; k < opened_values.size(); ++k) {
    opened_values[k].ToLittleEndian(
        std::span<uint8_t>(opened_bytes.data() + k * 32, 32));
  }
  Fp256 chi = field_.FromHash(opened_bytes);
  if (chi.IsZero()) chi = Fp256::One();

  size_t n = shares.size();
  std::vector<Fp256> expected(n), macs(n), diffs(n), chi_pows(n);
  field_.MulConstBatch(opened_values, alpha_i_, expected);
  for (size_t k = 0; k < n; ++k) macs[k] = shares[k].mac_share;
  field_.SubBatch(macs, expected, diffs);
  Fp256 chi_pow = Fp256::One();
  for (size_t k = 0; k < n; ++k) {
    chi_pows[k] = chi_pow;
    chi_pow = field_.Mul(chi_pow, chi);
  }
  Fp256 ti = field_.InnerProduct(chi_pows, diffs);

  auto ti_bytes = ti.ToLittleEndianArray();
  oc::block nonce = prng_.get<oc::block>();
  auto commit = HashCommit(ti_bytes, nonce);

  auto commits = co_await net_->ExchangeAllFixed(commit);
  std::array<uint8_t, 48> reveal{};
  std::memcpy(reveal.data(), ti_bytes.data(), 32);
  std::memcpy(reveal.data() + 32, &nonce, 16);
  auto reveals = co_await net_->ExchangeAllFixed(reveal);

  Fp256 sum_ti = ti;
  for (size_t j = 0; j < world_size_; ++j) {
    if (j == rank_) continue;
    std::span<const uint8_t> tj_bytes(reveals[j].data(), 32);
    oc::block nj;
    std::memcpy(&nj, reveals[j].data() + 32, 16);
    auto expected_commit = HashCommit(tj_bytes, nj);
    if (!std::equal(expected_commit.begin(), expected_commit.end(),
                    commits[j].begin())) {
      throw std::runtime_error("MAC verification failed: commitment mismatch");
    }
    sum_ti = field_.Add(sum_ti, Fp256::FromLittleEndian(tj_bytes));
  }

  if (!sum_ti.IsZero()) {
    throw std::runtime_error("MAC verification failed: aborting protocol");
  }
}

coproto::task<std::vector<Fp256>> SpdzMpcSystem::AsyncOpenBatch(
    std::span<const SecretShare> shares) {
  auto opened = co_await AsyncPartialOpenBatch(shares);
  if (malicious_security_) {
    co_await AsyncVerifyMacBatch(shares, opened);
  }
  co_return opened;
}

coproto::task<Fp256> SpdzMpcSystem::AsyncOpen(const SecretShare& share) {
  std::array<SecretShare, 1> v{share};
  auto res = co_await AsyncOpenBatch(v);
  co_return res[0];
}

// ========== Synchronous Wrappers ==========

std::vector<SecretShare> SpdzMpcSystem::RandomShares(size_t count) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncRandomShares(count));
}

SecretShare SpdzMpcSystem::RandomShare() {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncRandomShare());
}

std::vector<SecretShare> SpdzMpcSystem::ShareMyValues(
    std::span<const Fp256> values) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncShareMyValues(values));
}

SecretShare SpdzMpcSystem::ShareMyValue(const Fp256& value) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncShareMyValue(value));
}

std::vector<SecretShare> SpdzMpcSystem::ShareValues(
    std::span<const Fp256> values, size_t count, size_t sharer_rank) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncShareValues(values, count, sharer_rank));
}

SecretShare SpdzMpcSystem::ShareValue(const Fp256& value, size_t sharer_rank) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncShareValue(value, sharer_rank));
}

void SpdzMpcSystem::ReserveTriples(size_t count) {
  if (impl_->triple_cache.size() >= count) return;
  ScopedPrimeField scope(field_);
  size_t needed = count - impl_->triple_cache.size();
  auto fresh = macoro::sync_wait(AsyncGenerateBeaverTriples(needed));
  impl_->triple_cache.insert(impl_->triple_cache.end(), fresh.begin(),
                             fresh.end());
}

std::vector<BeaverTriple> SpdzMpcSystem::GenerateBeaverTriples(size_t count) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncGenerateBeaverTriples(count));
}

std::tuple<SecretShare, SecretShare, SecretShare>
SpdzMpcSystem::GenerateBeaverTriple() {
  ScopedPrimeField scope(field_);
  auto v = macoro::sync_wait(AsyncPopTriples(1));
  return {v[0].a, v[0].b, v[0].c};
}

std::vector<SecretShare> SpdzMpcSystem::MulBatch(
    std::span<const SecretShare> a, std::span<const SecretShare> b) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncMulBatch(a, b));
}

SecretShare SpdzMpcSystem::Mul(const SecretShare& a, const SecretShare& b) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncMul(a, b));
}

std::vector<Fp256> SpdzMpcSystem::PartialOpenBatch(
    std::span<const SecretShare> shares) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncPartialOpenBatch(shares));
}

Fp256 SpdzMpcSystem::PartialOpen(const SecretShare& share) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncPartialOpen(share));
}

std::vector<Fp256> SpdzMpcSystem::OpenBatch(
    std::span<const SecretShare> shares) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncOpenBatch(shares));
}

Fp256 SpdzMpcSystem::Open(const SecretShare& share) {
  ScopedPrimeField scope(field_);
  return macoro::sync_wait(AsyncOpen(share));
}

}  // namespace oryxcpp
