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

#include "oryxcpp/ec_mpc.h"

#include <cryptoTools/Crypto/RandomOracle.h>
#include <macoro/sync_wait.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace oryxcpp {

namespace {

inline std::array<uint8_t, 32> HashPointCommit(std::span<const uint8_t> payload,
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

}  // namespace

EcMpcSystem::EcMpcSystem(std::shared_ptr<MpcNetwork> net, CurveType curve,
                         bool malicious_security,
                         std::shared_ptr<SpdzMpcSystem> fp_mpc,
                         PreprocMode mode)
    : net_(std::move(net)),
      group_(curve),
      malicious_security_(malicious_security),
      fp_mpc_(std::move(fp_mpc)),
      prng_(oc::sysRandomSeed()) {
  if (!net_) {
    throw std::invalid_argument("EcMpcSystem: net cannot be null");
  }
  if (!fp_mpc_) {
    fp_mpc_ = std::make_shared<SpdzMpcSystem>(net_, malicious_security_,
                                              group_.ScalarField(), mode);
  } else if (fp_mpc_->Prime() != group_.Order()) {
    throw std::invalid_argument(
        "EcMpcSystem: fp_mpc prime modulus must match EC group order");
  }
}

EcPointShare EcMpcSystem::SharePublic(const EcPoint& point) const {
  EcPointShare s;
  s.point_share = (Rank() == 0) ? point : group_.Infinity();
  s.mac_share = malicious_security_
                    ? group_.Mul(point, fp_mpc_->MacKeyShare())
                    : group_.Infinity();
  return s;
}

EcPointShare EcMpcSystem::Add(const EcPointShare& a,
                              const EcPointShare& b) const {
  return {
      group_.Add(a.point_share, b.point_share),
      malicious_security_ ? group_.Add(a.mac_share, b.mac_share)
                          : group_.Infinity(),
  };
}

EcPointShare EcMpcSystem::Sub(const EcPointShare& a,
                              const EcPointShare& b) const {
  return {
      group_.Sub(a.point_share, b.point_share),
      malicious_security_ ? group_.Sub(a.mac_share, b.mac_share)
                          : group_.Infinity(),
  };
}

EcPointShare EcMpcSystem::AddPublic(const EcPointShare& a,
                                    const EcPoint& pub) const {
  EcPointShare out = a;
  if (Rank() == 0) {
    out.point_share = group_.Add(out.point_share, pub);
  }
  if (malicious_security_) {
    out.mac_share =
        group_.Add(out.mac_share, group_.Mul(pub, fp_mpc_->MacKeyShare()));
  }
  return out;
}

EcPointShare EcMpcSystem::MulScalar(const Fp256& scalar,
                                    const EcPointShare& point) const {
  Fp256 k = group_.ScalarField().Reduce256(scalar);
  return {
      group_.Mul(point.point_share, k),
      malicious_security_ ? group_.Mul(point.mac_share, k) : group_.Infinity(),
  };
}

EcPointShare EcMpcSystem::MulSecretScalarPublicPoint(
    const SecretShare& k_share, const EcPoint& public_point) const {
  return {
      group_.Mul(public_point, k_share.value_share),
      malicious_security_ ? group_.Mul(public_point, k_share.mac_share)
                          : group_.Infinity(),
  };
}

// ========== Async Protocols ==========

coproto::task<std::vector<EcPointShare>> EcMpcSystem::AsyncRandomShares(
    size_t count) {
  auto scalars = co_await fp_mpc_->AsyncRandomShares(count);
  std::vector<EcPointShare> out(count);
  for (size_t i = 0; i < count; ++i) {
    out[i].point_share = group_.MulBase(scalars[i].value_share);
    out[i].mac_share = malicious_security_
                           ? group_.MulBase(scalars[i].mac_share)
                           : group_.Infinity();
  }
  co_return out;
}

coproto::task<EcPointShare> EcMpcSystem::AsyncRandomShare() {
  auto v = co_await AsyncRandomShares(1);
  co_return v[0];
}

coproto::task<std::vector<EcPointShare>> EcMpcSystem::AsyncShareValues(
    std::span<const EcPoint> points, size_t count, size_t sharer_rank) {
  if (count == 0) co_return std::vector<EcPointShare>{};

  if (Rank() == sharer_rank) {
    if (points.size() != count) {
      throw std::invalid_argument("AsyncShareValues: points.size() != count");
    }
    // Mask each arbitrary EC point P_k with R_k = r_k * G using authenticated
    // scalar shares [r_k], then broadcast D_k = P_k - R_k and add D_k locally.
    std::vector<Fp256> r(count);
    std::vector<uint8_t> d_buf(count * EcPoint::kWireSize);
    for (size_t k = 0; k < count; ++k) {
      r[k] = group_.ScalarField().Random(prng_);
      EcPoint rk = group_.MulBase(r[k]);
      EcPoint dk = group_.Sub(points[k], rk);
      group_.SerializeFixed(
          dk, std::span<uint8_t>(d_buf.data() + k * EcPoint::kWireSize,
                                 EcPoint::kWireSize));
    }
    auto r_shares = co_await fp_mpc_->AsyncShareValues(r, count, sharer_rank);
    co_await net_->BroadcastFixed(sharer_rank, d_buf,
                                  count * EcPoint::kWireSize);

    std::vector<EcPointShare> out(count);
    for (size_t k = 0; k < count; ++k) {
      EcPointShare r_pt{
          group_.MulBase(r_shares[k].value_share),
          malicious_security_ ? group_.MulBase(r_shares[k].mac_share)
                              : group_.Infinity(),
      };
      EcPoint dk = group_.DeserializeFixed(std::span<const uint8_t>(
          d_buf.data() + k * EcPoint::kWireSize, EcPoint::kWireSize));
      out[k] = AddPublic(r_pt, dk);
    }
    co_return out;
  } else {
    auto r_shares = co_await fp_mpc_->AsyncShareValues({}, count, sharer_rank);
    auto d_buf = co_await net_->BroadcastFixed(sharer_rank, {},
                                               count * EcPoint::kWireSize);
    std::vector<EcPointShare> out(count);
    for (size_t k = 0; k < count; ++k) {
      EcPointShare r_pt{
          group_.MulBase(r_shares[k].value_share),
          malicious_security_ ? group_.MulBase(r_shares[k].mac_share)
                              : group_.Infinity(),
      };
      EcPoint dk = group_.DeserializeFixed(std::span<const uint8_t>(
          d_buf.data() + k * EcPoint::kWireSize, EcPoint::kWireSize));
      out[k] = AddPublic(r_pt, dk);
    }
    co_return out;
  }
}

coproto::task<EcPointShare> EcMpcSystem::AsyncShareMyValue(
    const EcPoint& point) {
  std::array<EcPoint, 1> v{point};
  auto res = co_await AsyncShareValues(v, 1, Rank());
  co_return res[0];
}

coproto::task<EcPointShare> EcMpcSystem::AsyncShareValue(const EcPoint& point,
                                                         size_t sharer_rank) {
  if (Rank() == sharer_rank) {
    std::array<EcPoint, 1> v{point};
    auto res = co_await AsyncShareValues(v, 1, sharer_rank);
    co_return res[0];
  } else {
    auto res = co_await AsyncShareValues({}, 1, sharer_rank);
    co_return res[0];
  }
}

coproto::task<std::vector<EcPointShare>> EcMpcSystem::AsyncMulSecretScalarBatch(
    std::span<const SecretShare> k_shares,
    std::span<const EcPointShare> point_shares) {
  if (k_shares.size() != point_shares.size()) {
    throw std::invalid_argument("AsyncMulSecretScalarBatch: size mismatch");
  }
  size_t count = k_shares.size();
  if (count == 0) co_return std::vector<EcPointShare>{};

  // SecSarMul3_G using Beaver triples over F_p in 1 coalesced online round:
  //   1. ([a], [b], [c]) <- BeaverTriples
  //   2. [B] = [b]*G, [C] = [c]*G  (0 comm)
  //   3. [u] = [k] - [a], [T] = [P] - [B]  (0 comm)
  //   4. PartialOpen u and T together in 1 single round-trip!
  //   5. [k*P] = [C] + [k]*T + u*[B]  (0 comm)
  auto triples = co_await fp_mpc_->AsyncPopTriples(count);

  std::vector<EcPointShare> b_pts(count), c_pts(count);
  constexpr size_t kStride = 32 + EcPoint::kWireSize;
  std::vector<uint8_t> send_buf(count * kStride);

  std::vector<Fp256> u_acc(count);
  std::vector<EcPoint> t_acc(count);

  for (size_t i = 0; i < count; ++i) {
    b_pts[i] = {
        group_.MulBase(triples[i].b.value_share),
        malicious_security_ ? group_.MulBase(triples[i].b.mac_share)
                            : group_.Infinity(),
    };
    c_pts[i] = {
        group_.MulBase(triples[i].c.value_share),
        malicious_security_ ? group_.MulBase(triples[i].c.mac_share)
                            : group_.Infinity(),
    };
    SecretShare u_share = fp_mpc_->Sub(k_shares[i], triples[i].a);
    EcPointShare t_share = Sub(point_shares[i], b_pts[i]);

    u_acc[i] = u_share.value_share;
    t_acc[i] = t_share.point_share;

    u_share.value_share.ToLittleEndian(
        std::span<uint8_t>(send_buf.data() + i * kStride, 32));
    group_.SerializeFixed(
        t_share.point_share,
        std::span<uint8_t>(send_buf.data() + i * kStride + 32,
                           EcPoint::kWireSize));
  }

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    for (size_t i = 0; i < count; ++i) {
      Fp256 uj = Fp256::FromLittleEndian(
          std::span<const uint8_t>(recvs[j].data() + i * kStride, 32));
      EcPoint tj = group_.DeserializeFixed(std::span<const uint8_t>(
          recvs[j].data() + i * kStride + 32, EcPoint::kWireSize));
      u_acc[i] = group_.ScalarField().Add(u_acc[i], uj);
      t_acc[i] = group_.Add(t_acc[i], tj);
    }
  }

  std::vector<EcPointShare> out(count);
  for (size_t i = 0; i < count; ++i) {
    EcPointShare k_t = MulSecretScalarPublicPoint(k_shares[i], t_acc[i]);
    EcPointShare u_b = MulScalar(u_acc[i], b_pts[i]);
    out[i] = Add(Add(c_pts[i], k_t), u_b);
  }
  co_return out;
}

coproto::task<EcPointShare> EcMpcSystem::AsyncMulSecretScalar(
    const SecretShare& k_share, const EcPointShare& point_share) {
  std::array<SecretShare, 1> vk{k_share};
  std::array<EcPointShare, 1> vp{point_share};
  auto res = co_await AsyncMulSecretScalarBatch(vk, vp);
  co_return res[0];
}

coproto::task<std::vector<EcPoint>> EcMpcSystem::AsyncPartialOpenBatch(
    std::span<const EcPointShare> shares) {
  size_t count = shares.size();
  std::vector<EcPoint> out(count);
  if (count == 0) co_return out;

  std::vector<uint8_t> send_buf(count * EcPoint::kWireSize);
  for (size_t k = 0; k < count; ++k) {
    out[k] = shares[k].point_share;
    group_.SerializeFixed(
        shares[k].point_share,
        std::span<uint8_t>(send_buf.data() + k * EcPoint::kWireSize,
                           EcPoint::kWireSize));
  }

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    for (size_t k = 0; k < count; ++k) {
      EcPoint other = group_.DeserializeFixed(std::span<const uint8_t>(
          recvs[j].data() + k * EcPoint::kWireSize, EcPoint::kWireSize));
      out[k] = group_.Add(out[k], other);
    }
  }
  co_return out;
}

coproto::task<EcPoint> EcMpcSystem::AsyncPartialOpen(
    const EcPointShare& share) {
  std::array<EcPointShare, 1> v{share};
  auto res = co_await AsyncPartialOpenBatch(v);
  co_return res[0];
}

coproto::task<void> EcMpcSystem::AsyncVerifyMacBatch(
    std::span<const EcPointShare> shares,
    std::span<const EcPoint> opened_points) {
  if (!malicious_security_ || shares.empty()) co_return;
  if (shares.size() != opened_points.size()) {
    throw std::invalid_argument("EcMpcSystem::AsyncVerifyMacBatch: size mismatch");
  }

  std::vector<uint8_t> hash_in(opened_points.size() * EcPoint::kWireSize);
  for (size_t k = 0; k < opened_points.size(); ++k) {
    group_.SerializeFixed(
        opened_points[k],
        std::span<uint8_t>(hash_in.data() + k * EcPoint::kWireSize,
                           EcPoint::kWireSize));
  }
  const PrimeField& field = group_.ScalarField();
  Fp256 chi = field.FromHash(hash_in);
  if (chi.IsZero()) chi = Fp256::One();

  const Fp256& alpha_i = fp_mpc_->MacKeyShare();
  EcPoint ti = group_.Infinity();
  Fp256 chi_pow = Fp256::One();
  for (size_t k = 0; k < shares.size(); ++k) {
    EcPoint expected_i = group_.Mul(opened_points[k], alpha_i);
    EcPoint diff_i = group_.Sub(shares[k].mac_share, expected_i);
    ti = group_.Add(ti, group_.Mul(diff_i, chi_pow));
    chi_pow = field.Mul(chi_pow, chi);
  }

  auto ti_bytes = group_.Serialize(ti);
  oc::block nonce = prng_.get<oc::block>();
  auto commit = HashPointCommit(ti_bytes, nonce);

  auto commits = co_await net_->ExchangeAllFixed(commit);
  std::array<uint8_t, EcPoint::kWireSize + 16> reveal{};
  std::memcpy(reveal.data(), ti_bytes.data(), EcPoint::kWireSize);
  std::memcpy(reveal.data() + EcPoint::kWireSize, &nonce, 16);
  auto reveals = co_await net_->ExchangeAllFixed(reveal);

  EcPoint sum_ti = ti;
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    std::span<const uint8_t> tj_bytes(reveals[j].data(), EcPoint::kWireSize);
    oc::block nj;
    std::memcpy(&nj, reveals[j].data() + EcPoint::kWireSize, 16);
    auto expected_commit = HashPointCommit(tj_bytes, nj);
    if (!std::equal(expected_commit.begin(), expected_commit.end(),
                    commits[j].begin())) {
      throw std::runtime_error(
          "EC MAC verification failed: commitment mismatch");
    }
    sum_ti = group_.Add(sum_ti, group_.DeserializeFixed(tj_bytes));
  }

  if (!group_.IsInfinity(sum_ti)) {
    throw std::runtime_error("EC MAC verification failed: aborting protocol");
  }
}

coproto::task<std::vector<EcPoint>> EcMpcSystem::AsyncOpenBatch(
    std::span<const EcPointShare> shares) {
  auto opened = co_await AsyncPartialOpenBatch(shares);
  if (malicious_security_) {
    co_await AsyncVerifyMacBatch(shares, opened);
  }
  co_return opened;
}

coproto::task<EcPoint> EcMpcSystem::AsyncOpen(const EcPointShare& share) {
  std::array<EcPointShare, 1> v{share};
  auto res = co_await AsyncOpenBatch(v);
  co_return res[0];
}

// ========== Synchronous Wrappers ==========

std::vector<EcPointShare> EcMpcSystem::RandomShares(size_t count) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncRandomShares(count));
}

EcPointShare EcMpcSystem::RandomShare() {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncRandomShare());
}

std::vector<EcPointShare> EcMpcSystem::ShareValues(
    std::span<const EcPoint> points, size_t count, size_t sharer_rank) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncShareValues(points, count, sharer_rank));
}

EcPointShare EcMpcSystem::ShareMyValue(const EcPoint& point) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncShareMyValue(point));
}

EcPointShare EcMpcSystem::ShareValue(const EcPoint& point, size_t sharer_rank) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncShareValue(point, sharer_rank));
}

std::vector<EcPointShare> EcMpcSystem::MulSecretScalarBatch(
    std::span<const SecretShare> k_shares,
    std::span<const EcPointShare> point_shares) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncMulSecretScalarBatch(k_shares, point_shares));
}

EcPointShare EcMpcSystem::MulSecretScalar(const SecretShare& k_share,
                                          const EcPointShare& point_share) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncMulSecretScalar(k_share, point_share));
}

std::vector<EcPoint> EcMpcSystem::PartialOpenBatch(
    std::span<const EcPointShare> shares) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncPartialOpenBatch(shares));
}

EcPoint EcMpcSystem::PartialOpen(const EcPointShare& share) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncPartialOpen(share));
}

std::vector<EcPoint> EcMpcSystem::OpenBatch(
    std::span<const EcPointShare> shares) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncOpenBatch(shares));
}

EcPoint EcMpcSystem::Open(const EcPointShare& share) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncOpen(share));
}

}  // namespace oryxcpp
