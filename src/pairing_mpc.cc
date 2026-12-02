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

#include "oryxcpp/pairing_mpc.h"

#include <cryptoTools/Crypto/RandomOracle.h>
#include <macoro/sync_wait.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace oryxcpp {

namespace {

inline std::array<uint8_t, 32> HashGroupCommit(std::span<const uint8_t> payload,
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

PairingMpcSystem::PairingMpcSystem(std::shared_ptr<MpcNetwork> net,
                                   bool malicious_security,
                                   std::shared_ptr<SpdzMpcSystem> fp_mpc,
                                   PreprocMode mode)
    : net_(std::move(net)),
      group_(),
      malicious_security_(malicious_security),
      fp_mpc_(std::move(fp_mpc)),
      prng_(oc::sysRandomSeed()) {
  if (!net_) {
    throw std::invalid_argument("PairingMpcSystem: net cannot be null");
  }
  if (!fp_mpc_) {
    fp_mpc_ = std::make_shared<SpdzMpcSystem>(net_, malicious_security_,
                                              group_.ScalarField(), mode);
  } else if (fp_mpc_->Prime() != group_.Order()) {
    throw std::invalid_argument(
        "PairingMpcSystem: fp_mpc prime modulus must match pairing order");
  }
  g1_mpc_ = std::make_unique<EcMpcSystem>(net_, CurveType::BnP254,
                                          malicious_security_, fp_mpc_, mode);
}

// ========== G1 Operations ==========

EcPointShare PairingMpcSystem::RandomShareG1() {
  return g1_mpc_->RandomShare();
}

EcPointShare PairingMpcSystem::ShareMyValueG1(const EcPoint& point) {
  return g1_mpc_->ShareMyValue(point);
}

EcPointShare PairingMpcSystem::ShareValueG1(const EcPoint& point,
                                            size_t sharer_rank) {
  return g1_mpc_->ShareValue(point, sharer_rank);
}

EcPointShare PairingMpcSystem::AddG1(const EcPointShare& a,
                                     const EcPointShare& b) const {
  return g1_mpc_->Add(a, b);
}

EcPointShare PairingMpcSystem::SubG1(const EcPointShare& a,
                                     const EcPointShare& b) const {
  return g1_mpc_->Sub(a, b);
}

EcPointShare PairingMpcSystem::MulScalarG1(const Fp256& scalar,
                                           const EcPointShare& point) const {
  return g1_mpc_->MulScalar(scalar, point);
}

EcPointShare PairingMpcSystem::MulSecretScalarPublicPointG1(
    const SecretShare& k_share, const EcPoint& public_point) const {
  return g1_mpc_->MulSecretScalarPublicPoint(k_share, public_point);
}

EcPointShare PairingMpcSystem::MulSecretScalarG1(
    const SecretShare& k_share, const EcPointShare& point_share) {
  return g1_mpc_->MulSecretScalar(k_share, point_share);
}

EcPoint PairingMpcSystem::OpenG1(const EcPointShare& share) {
  return g1_mpc_->Open(share);
}

EcPoint PairingMpcSystem::PartialOpenG1(const EcPointShare& share) {
  return g1_mpc_->PartialOpen(share);
}

// ========== G2 Operations ==========

G2PointShare PairingMpcSystem::SharePublicG2(const G2Point& point) const {
  return {
      (Rank() == 0) ? point : group_.G2Infinity(),
      malicious_security_ ? group_.G2Mul(point, fp_mpc_->MacKeyShare())
                          : group_.G2Infinity(),
  };
}

G2PointShare PairingMpcSystem::AddG2(const G2PointShare& a,
                                     const G2PointShare& b) const {
  return {
      group_.G2Add(a.point_share, b.point_share),
      malicious_security_ ? group_.G2Add(a.mac_share, b.mac_share)
                          : group_.G2Infinity(),
  };
}

G2PointShare PairingMpcSystem::SubG2(const G2PointShare& a,
                                     const G2PointShare& b) const {
  return {
      group_.G2Sub(a.point_share, b.point_share),
      malicious_security_ ? group_.G2Sub(a.mac_share, b.mac_share)
                          : group_.G2Infinity(),
  };
}

G2PointShare PairingMpcSystem::AddPublicG2(const G2PointShare& a,
                                           const G2Point& pub) const {
  G2PointShare out = a;
  if (Rank() == 0) {
    out.point_share = group_.G2Add(out.point_share, pub);
  }
  if (malicious_security_) {
    out.mac_share = group_.G2Add(out.mac_share,
                                 group_.G2Mul(pub, fp_mpc_->MacKeyShare()));
  }
  return out;
}

G2PointShare PairingMpcSystem::MulScalarG2(const Fp256& scalar,
                                           const G2PointShare& point) const {
  Fp256 k = group_.ScalarField().Reduce256(scalar);
  return {
      group_.G2Mul(point.point_share, k),
      malicious_security_ ? group_.G2Mul(point.mac_share, k)
                          : group_.G2Infinity(),
  };
}

G2PointShare PairingMpcSystem::MulSecretScalarPublicPointG2(
    const SecretShare& k_share, const G2Point& public_point) const {
  return {
      group_.G2Mul(public_point, k_share.value_share),
      malicious_security_ ? group_.G2Mul(public_point, k_share.mac_share)
                          : group_.G2Infinity(),
  };
}

coproto::task<std::vector<G2PointShare>> PairingMpcSystem::AsyncRandomSharesG2(
    size_t count) {
  auto scalars = co_await fp_mpc_->AsyncRandomShares(count);
  std::vector<G2PointShare> out(count);
  for (size_t i = 0; i < count; ++i) {
    out[i].point_share = group_.G2MulBase(scalars[i].value_share);
    out[i].mac_share = malicious_security_
                           ? group_.G2MulBase(scalars[i].mac_share)
                           : group_.G2Infinity();
  }
  co_return out;
}

coproto::task<std::vector<G2PointShare>> PairingMpcSystem::AsyncShareValuesG2(
    std::span<const G2Point> points, size_t count, size_t sharer_rank) {
  if (count == 0) co_return std::vector<G2PointShare>{};

  if (Rank() == sharer_rank) {
    if (points.size() != count) {
      throw std::invalid_argument("AsyncShareValuesG2: points.size() != count");
    }
    std::vector<Fp256> r(count);
    std::vector<uint8_t> d_buf(count * G2Point::kWireSize);
    for (size_t k = 0; k < count; ++k) {
      r[k] = group_.ScalarField().Random(prng_);
      G2Point rk = group_.G2MulBase(r[k]);
      G2Point dk = group_.G2Sub(points[k], rk);
      group_.SerializeG2Fixed(
          dk, std::span<uint8_t>(d_buf.data() + k * G2Point::kWireSize,
                                 G2Point::kWireSize));
    }
    auto r_shares = co_await fp_mpc_->AsyncShareValues(r, count, sharer_rank);
    co_await net_->BroadcastFixed(sharer_rank, d_buf,
                                  count * G2Point::kWireSize);

    std::vector<G2PointShare> out(count);
    for (size_t k = 0; k < count; ++k) {
      G2PointShare r_pt{
          group_.G2MulBase(r_shares[k].value_share),
          malicious_security_ ? group_.G2MulBase(r_shares[k].mac_share)
                              : group_.G2Infinity(),
      };
      G2Point dk = group_.DeserializeG2Fixed(std::span<const uint8_t>(
          d_buf.data() + k * G2Point::kWireSize, G2Point::kWireSize));
      out[k] = AddPublicG2(r_pt, dk);
    }
    co_return out;
  } else {
    auto r_shares = co_await fp_mpc_->AsyncShareValues({}, count, sharer_rank);
    auto d_buf = co_await net_->BroadcastFixed(sharer_rank, {},
                                               count * G2Point::kWireSize);
    std::vector<G2PointShare> out(count);
    for (size_t k = 0; k < count; ++k) {
      G2PointShare r_pt{
          group_.G2MulBase(r_shares[k].value_share),
          malicious_security_ ? group_.G2MulBase(r_shares[k].mac_share)
                              : group_.G2Infinity(),
      };
      G2Point dk = group_.DeserializeG2Fixed(std::span<const uint8_t>(
          d_buf.data() + k * G2Point::kWireSize, G2Point::kWireSize));
      out[k] = AddPublicG2(r_pt, dk);
    }
    co_return out;
  }
}

coproto::task<std::vector<G2PointShare>>
PairingMpcSystem::AsyncMulSecretScalarBatchG2(
    std::span<const SecretShare> k_shares,
    std::span<const G2PointShare> point_shares) {
  if (k_shares.size() != point_shares.size()) {
    throw std::invalid_argument("AsyncMulSecretScalarBatchG2: size mismatch");
  }
  size_t count = k_shares.size();
  if (count == 0) co_return std::vector<G2PointShare>{};

  auto triples = co_await fp_mpc_->AsyncPopTriples(count);

  std::vector<G2PointShare> b_pts(count), c_pts(count);
  constexpr size_t kStride = 32 + G2Point::kWireSize;
  std::vector<uint8_t> send_buf(count * kStride);
  std::vector<Fp256> u_acc(count);
  std::vector<G2Point> t_acc(count);

  for (size_t i = 0; i < count; ++i) {
    b_pts[i] = {
        group_.G2MulBase(triples[i].b.value_share),
        malicious_security_ ? group_.G2MulBase(triples[i].b.mac_share)
                            : group_.G2Infinity(),
    };
    c_pts[i] = {
        group_.G2MulBase(triples[i].c.value_share),
        malicious_security_ ? group_.G2MulBase(triples[i].c.mac_share)
                            : group_.G2Infinity(),
    };
    SecretShare u_share = fp_mpc_->Sub(k_shares[i], triples[i].a);
    G2PointShare t_share = SubG2(point_shares[i], b_pts[i]);

    u_acc[i] = u_share.value_share;
    t_acc[i] = t_share.point_share;

    u_share.value_share.ToLittleEndian(
        std::span<uint8_t>(send_buf.data() + i * kStride, 32));
    group_.SerializeG2Fixed(
        t_share.point_share,
        std::span<uint8_t>(send_buf.data() + i * kStride + 32,
                           G2Point::kWireSize));
  }

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    for (size_t i = 0; i < count; ++i) {
      Fp256 uj = Fp256::FromLittleEndian(
          std::span<const uint8_t>(recvs[j].data() + i * kStride, 32));
      G2Point tj = group_.DeserializeG2Fixed(std::span<const uint8_t>(
          recvs[j].data() + i * kStride + 32, G2Point::kWireSize));
      u_acc[i] = group_.ScalarField().Add(u_acc[i], uj);
      t_acc[i] = group_.G2Add(t_acc[i], tj);
    }
  }

  std::vector<G2PointShare> out(count);
  for (size_t i = 0; i < count; ++i) {
    G2PointShare k_t = MulSecretScalarPublicPointG2(k_shares[i], t_acc[i]);
    G2PointShare u_b = MulScalarG2(u_acc[i], b_pts[i]);
    out[i] = AddG2(AddG2(c_pts[i], k_t), u_b);
  }
  co_return out;
}

coproto::task<std::vector<G2Point>> PairingMpcSystem::AsyncPartialOpenBatchG2(
    std::span<const G2PointShare> shares) {
  size_t count = shares.size();
  std::vector<G2Point> out(count);
  if (count == 0) co_return out;

  std::vector<uint8_t> send_buf(count * G2Point::kWireSize);
  for (size_t k = 0; k < count; ++k) {
    out[k] = shares[k].point_share;
    group_.SerializeG2Fixed(
        shares[k].point_share,
        std::span<uint8_t>(send_buf.data() + k * G2Point::kWireSize,
                           G2Point::kWireSize));
  }

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    for (size_t k = 0; k < count; ++k) {
      G2Point other = group_.DeserializeG2Fixed(std::span<const uint8_t>(
          recvs[j].data() + k * G2Point::kWireSize, G2Point::kWireSize));
      out[k] = group_.G2Add(out[k], other);
    }
  }
  co_return out;
}

coproto::task<void> PairingMpcSystem::AsyncVerifyMacBatchG2(
    std::span<const G2PointShare> shares,
    std::span<const G2Point> opened_points) {
  if (!malicious_security_ || shares.empty()) co_return;
  std::vector<uint8_t> hash_in(opened_points.size() * G2Point::kWireSize);
  for (size_t k = 0; k < opened_points.size(); ++k) {
    group_.SerializeG2Fixed(
        opened_points[k],
        std::span<uint8_t>(hash_in.data() + k * G2Point::kWireSize,
                           G2Point::kWireSize));
  }
  const PrimeField& field = group_.ScalarField();
  Fp256 chi = field.FromHash(hash_in);
  if (chi.IsZero()) chi = Fp256::One();

  const Fp256& alpha_i = fp_mpc_->MacKeyShare();
  G2Point ti = group_.G2Infinity();
  Fp256 chi_pow = Fp256::One();
  for (size_t k = 0; k < shares.size(); ++k) {
    G2Point expected_i = group_.G2Mul(opened_points[k], alpha_i);
    G2Point diff_i = group_.G2Sub(shares[k].mac_share, expected_i);
    ti = group_.G2Add(ti, group_.G2Mul(diff_i, chi_pow));
    chi_pow = field.Mul(chi_pow, chi);
  }

  auto ti_bytes = group_.SerializeG2(ti);
  oc::block nonce = prng_.get<oc::block>();
  auto commit = HashGroupCommit(ti_bytes, nonce);

  auto commits = co_await net_->ExchangeAllFixed(commit);
  std::array<uint8_t, G2Point::kWireSize + 16> reveal{};
  std::memcpy(reveal.data(), ti_bytes.data(), G2Point::kWireSize);
  std::memcpy(reveal.data() + G2Point::kWireSize, &nonce, 16);
  auto reveals = co_await net_->ExchangeAllFixed(reveal);

  G2Point sum_ti = ti;
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    std::span<const uint8_t> tj_bytes(reveals[j].data(), G2Point::kWireSize);
    oc::block nj;
    std::memcpy(&nj, reveals[j].data() + G2Point::kWireSize, 16);
    auto expected_commit = HashGroupCommit(tj_bytes, nj);
    if (!std::equal(expected_commit.begin(), expected_commit.end(),
                    commits[j].begin())) {
      throw std::runtime_error(
          "G2 MAC verification failed: commitment mismatch");
    }
    sum_ti = group_.G2Add(sum_ti, group_.DeserializeG2Fixed(tj_bytes));
  }

  if (!group_.G2IsInfinity(sum_ti)) {
    throw std::runtime_error("G2 MAC verification failed: aborting protocol");
  }
}

coproto::task<std::vector<G2Point>> PairingMpcSystem::AsyncOpenBatchG2(
    std::span<const G2PointShare> shares) {
  auto opened = co_await AsyncPartialOpenBatchG2(shares);
  if (malicious_security_) {
    co_await AsyncVerifyMacBatchG2(shares, opened);
  }
  co_return opened;
}

G2PointShare PairingMpcSystem::RandomShareG2() {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncRandomSharesG2(1))[0];
}

G2PointShare PairingMpcSystem::ShareMyValueG2(const G2Point& point) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<G2Point, 1> v{point};
  return macoro::sync_wait(AsyncShareValuesG2(v, 1, Rank()))[0];
}

G2PointShare PairingMpcSystem::ShareValueG2(const G2Point& point,
                                            size_t sharer_rank) {
  ScopedPrimeField scope(group_.ScalarField());
  if (Rank() == sharer_rank) {
    std::array<G2Point, 1> v{point};
    return macoro::sync_wait(AsyncShareValuesG2(v, 1, sharer_rank))[0];
  }
  return macoro::sync_wait(AsyncShareValuesG2({}, 1, sharer_rank))[0];
}

G2PointShare PairingMpcSystem::MulSecretScalarG2(
    const SecretShare& k_share, const G2PointShare& point_share) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<SecretShare, 1> vk{k_share};
  std::array<G2PointShare, 1> vp{point_share};
  return macoro::sync_wait(AsyncMulSecretScalarBatchG2(vk, vp))[0];
}

G2Point PairingMpcSystem::OpenG2(const G2PointShare& share) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<G2PointShare, 1> v{share};
  return macoro::sync_wait(AsyncOpenBatchG2(v))[0];
}

G2Point PairingMpcSystem::PartialOpenG2(const G2PointShare& share) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<G2PointShare, 1> v{share};
  return macoro::sync_wait(AsyncPartialOpenBatchG2(v))[0];
}

// ========== GT Operations (Multiplicative Group) ==========

GtElementShare PairingMpcSystem::SharePublicGT(const GtElement& element) const {
  return {
      (Rank() == 0) ? element : group_.GtIdentity(),
      malicious_security_ ? group_.GtPow(element, fp_mpc_->MacKeyShare())
                          : group_.GtIdentity(),
  };
}

GtElementShare PairingMpcSystem::MulGT(const GtElementShare& a,
                                       const GtElementShare& b) const {
  return {
      group_.GtMul(a.element_share, b.element_share),
      malicious_security_ ? group_.GtMul(a.mac_share, b.mac_share)
                          : group_.GtIdentity(),
  };
}

GtElementShare PairingMpcSystem::DivGT(const GtElementShare& a,
                                       const GtElementShare& b) const {
  return {
      group_.GtDiv(a.element_share, b.element_share),
      malicious_security_ ? group_.GtDiv(a.mac_share, b.mac_share)
                          : group_.GtIdentity(),
  };
}

GtElementShare PairingMpcSystem::MulPublicGT(const GtElementShare& a,
                                             const GtElement& pub) const {
  GtElementShare out = a;
  if (Rank() == 0) {
    out.element_share = group_.GtMul(out.element_share, pub);
  }
  if (malicious_security_) {
    out.mac_share = group_.GtMul(out.mac_share,
                                 group_.GtPow(pub, fp_mpc_->MacKeyShare()));
  }
  return out;
}

GtElementShare PairingMpcSystem::PowGT(const Fp256& exponent,
                                       const GtElementShare& element) const {
  Fp256 k = group_.ScalarField().Reduce256(exponent);
  return {
      group_.GtPow(element.element_share, k),
      malicious_security_ ? group_.GtPow(element.mac_share, k)
                          : group_.GtIdentity(),
  };
}

GtElementShare PairingMpcSystem::MulSecretScalarPublicElementGT(
    const SecretShare& k_share, const GtElement& public_element) const {
  return {
      group_.GtPow(public_element, k_share.value_share),
      malicious_security_ ? group_.GtPow(public_element, k_share.mac_share)
                          : group_.GtIdentity(),
  };
}

coproto::task<std::vector<GtElementShare>> PairingMpcSystem::AsyncRandomSharesGT(
    size_t count) {
  auto scalars = co_await fp_mpc_->AsyncRandomShares(count);
  GtElement gen = group_.GtGenerator();
  std::vector<GtElementShare> out(count);
  for (size_t i = 0; i < count; ++i) {
    out[i].element_share = group_.GtPow(gen, scalars[i].value_share);
    out[i].mac_share = malicious_security_
                           ? group_.GtPow(gen, scalars[i].mac_share)
                           : group_.GtIdentity();
  }
  co_return out;
}

coproto::task<std::vector<GtElementShare>> PairingMpcSystem::AsyncShareValuesGT(
    std::span<const GtElement> elements, size_t count, size_t sharer_rank) {
  if (count == 0) co_return std::vector<GtElementShare>{};

  GtElement gen = group_.GtGenerator();
  if (Rank() == sharer_rank) {
    if (elements.size() != count) {
      throw std::invalid_argument(
          "AsyncShareValuesGT: elements.size() != count");
    }
    std::vector<Fp256> r(count);
    std::vector<uint8_t> d_buf(count * GtElement::kWireSize);
    for (size_t k = 0; k < count; ++k) {
      r[k] = group_.ScalarField().Random(prng_);
      GtElement rk = group_.GtPow(gen, r[k]);
      GtElement dk = group_.GtDiv(elements[k], rk);
      group_.SerializeGtFixed(
          dk, std::span<uint8_t>(d_buf.data() + k * GtElement::kWireSize,
                                 GtElement::kWireSize));
    }
    auto r_shares = co_await fp_mpc_->AsyncShareValues(r, count, sharer_rank);
    co_await net_->BroadcastFixed(sharer_rank, d_buf,
                                  count * GtElement::kWireSize);

    std::vector<GtElementShare> out(count);
    for (size_t k = 0; k < count; ++k) {
      GtElementShare r_el{
          group_.GtPow(gen, r_shares[k].value_share),
          malicious_security_ ? group_.GtPow(gen, r_shares[k].mac_share)
                              : group_.GtIdentity(),
      };
      GtElement dk = group_.DeserializeGtFixed(std::span<const uint8_t>(
          d_buf.data() + k * GtElement::kWireSize, GtElement::kWireSize));
      out[k] = MulPublicGT(r_el, dk);
    }
    co_return out;
  } else {
    auto r_shares = co_await fp_mpc_->AsyncShareValues({}, count, sharer_rank);
    auto d_buf = co_await net_->BroadcastFixed(sharer_rank, {},
                                               count * GtElement::kWireSize);
    std::vector<GtElementShare> out(count);
    for (size_t k = 0; k < count; ++k) {
      GtElementShare r_el{
          group_.GtPow(gen, r_shares[k].value_share),
          malicious_security_ ? group_.GtPow(gen, r_shares[k].mac_share)
                              : group_.GtIdentity(),
      };
      GtElement dk = group_.DeserializeGtFixed(std::span<const uint8_t>(
          d_buf.data() + k * GtElement::kWireSize, GtElement::kWireSize));
      out[k] = MulPublicGT(r_el, dk);
    }
    co_return out;
  }
}

coproto::task<std::vector<GtElementShare>>
PairingMpcSystem::AsyncMulSecretScalarBatchGT(
    std::span<const SecretShare> k_shares,
    std::span<const GtElementShare> element_shares) {
  if (k_shares.size() != element_shares.size()) {
    throw std::invalid_argument("AsyncMulSecretScalarBatchGT: size mismatch");
  }
  size_t count = k_shares.size();
  if (count == 0) co_return std::vector<GtElementShare>{};

  // Real privacy-preserving [g]^[k] protocol (no leakage of k or g):
  //   1. ([a], [b], [c]) <- BeaverTriples over F_p
  //   2. [B] = g0^[b], [C] = g0^[c]  (0 comm)
  //   3. [u] = [k] - [a], [T] = [g] / [B]  (0 comm)
  //   4. PartialOpen u in F_p and T in GT together in 1 round-trip!
  //   5. [g^k] = [C] * T^[k] * [B]^u  (0 comm!)
  auto triples = co_await fp_mpc_->AsyncPopTriples(count);
  GtElement gen = group_.GtGenerator();

  std::vector<GtElementShare> b_els(count), c_els(count);
  constexpr size_t kStride = 32 + GtElement::kWireSize;
  std::vector<uint8_t> send_buf(count * kStride);
  std::vector<Fp256> u_acc(count);
  std::vector<GtElement> t_acc(count);

  for (size_t i = 0; i < count; ++i) {
    b_els[i] = {
        group_.GtPow(gen, triples[i].b.value_share),
        malicious_security_ ? group_.GtPow(gen, triples[i].b.mac_share)
                            : group_.GtIdentity(),
    };
    c_els[i] = {
        group_.GtPow(gen, triples[i].c.value_share),
        malicious_security_ ? group_.GtPow(gen, triples[i].c.mac_share)
                            : group_.GtIdentity(),
    };
    SecretShare u_share = fp_mpc_->Sub(k_shares[i], triples[i].a);
    GtElementShare t_share = DivGT(element_shares[i], b_els[i]);

    u_acc[i] = u_share.value_share;
    t_acc[i] = t_share.element_share;

    u_share.value_share.ToLittleEndian(
        std::span<uint8_t>(send_buf.data() + i * kStride, 32));
    group_.SerializeGtFixed(
        t_share.element_share,
        std::span<uint8_t>(send_buf.data() + i * kStride + 32,
                           GtElement::kWireSize));
  }

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    for (size_t i = 0; i < count; ++i) {
      Fp256 uj = Fp256::FromLittleEndian(
          std::span<const uint8_t>(recvs[j].data() + i * kStride, 32));
      GtElement tj = group_.DeserializeGtFixed(std::span<const uint8_t>(
          recvs[j].data() + i * kStride + 32, GtElement::kWireSize));
      u_acc[i] = group_.ScalarField().Add(u_acc[i], uj);
      t_acc[i] = group_.GtMul(t_acc[i], tj);
    }
  }

  std::vector<GtElementShare> out(count);
  for (size_t i = 0; i < count; ++i) {
    GtElementShare t_k = MulSecretScalarPublicElementGT(k_shares[i], t_acc[i]);
    GtElementShare b_u = PowGT(u_acc[i], b_els[i]);
    out[i] = MulGT(MulGT(c_els[i], t_k), b_u);
  }
  co_return out;
}

coproto::task<std::vector<GtElement>> PairingMpcSystem::AsyncPartialOpenBatchGT(
    std::span<const GtElementShare> shares) {
  size_t count = shares.size();
  std::vector<GtElement> out(count);
  if (count == 0) co_return out;

  std::vector<uint8_t> send_buf(count * GtElement::kWireSize);
  for (size_t k = 0; k < count; ++k) {
    out[k] = shares[k].element_share;
    group_.SerializeGtFixed(
        shares[k].element_share,
        std::span<uint8_t>(send_buf.data() + k * GtElement::kWireSize,
                           GtElement::kWireSize));
  }

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    for (size_t k = 0; k < count; ++k) {
      GtElement other = group_.DeserializeGtFixed(std::span<const uint8_t>(
          recvs[j].data() + k * GtElement::kWireSize, GtElement::kWireSize));
      out[k] = group_.GtMul(out[k], other);
    }
  }
  co_return out;
}

coproto::task<void> PairingMpcSystem::AsyncVerifyMacBatchGT(
    std::span<const GtElementShare> shares,
    std::span<const GtElement> opened_elements) {
  if (!malicious_security_ || shares.empty()) co_return;
  std::vector<uint8_t> hash_in(opened_elements.size() * GtElement::kWireSize);
  for (size_t k = 0; k < opened_elements.size(); ++k) {
    group_.SerializeGtFixed(
        opened_elements[k],
        std::span<uint8_t>(hash_in.data() + k * GtElement::kWireSize,
                           GtElement::kWireSize));
  }
  const PrimeField& field = group_.ScalarField();
  Fp256 chi = field.FromHash(hash_in);
  if (chi.IsZero()) chi = Fp256::One();

  const Fp256& alpha_i = fp_mpc_->MacKeyShare();
  GtElement ti = group_.GtIdentity();
  Fp256 chi_pow = Fp256::One();
  for (size_t k = 0; k < shares.size(); ++k) {
    GtElement expected_i = group_.GtPow(opened_elements[k], alpha_i);
    GtElement diff_i = group_.GtDiv(shares[k].mac_share, expected_i);
    ti = group_.GtMul(ti, group_.GtPow(diff_i, chi_pow));
    chi_pow = field.Mul(chi_pow, chi);
  }

  auto ti_bytes = group_.SerializeGt(ti);
  oc::block nonce = prng_.get<oc::block>();
  auto commit = HashGroupCommit(ti_bytes, nonce);

  auto commits = co_await net_->ExchangeAllFixed(commit);
  std::array<uint8_t, GtElement::kWireSize + 16> reveal{};
  std::memcpy(reveal.data(), ti_bytes.data(), GtElement::kWireSize);
  std::memcpy(reveal.data() + GtElement::kWireSize, &nonce, 16);
  auto reveals = co_await net_->ExchangeAllFixed(reveal);

  GtElement prod_ti = ti;
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    std::span<const uint8_t> tj_bytes(reveals[j].data(), GtElement::kWireSize);
    oc::block nj;
    std::memcpy(&nj, reveals[j].data() + GtElement::kWireSize, 16);
    auto expected_commit = HashGroupCommit(tj_bytes, nj);
    if (!std::equal(expected_commit.begin(), expected_commit.end(),
                    commits[j].begin())) {
      throw std::runtime_error(
          "GT MAC verification failed: commitment mismatch");
    }
    prod_ti = group_.GtMul(prod_ti, group_.DeserializeGtFixed(tj_bytes));
  }

  if (!group_.GtIsIdentity(prod_ti)) {
    throw std::runtime_error("GT MAC verification failed: aborting protocol");
  }
}

coproto::task<std::vector<GtElement>> PairingMpcSystem::AsyncOpenBatchGT(
    std::span<const GtElementShare> shares) {
  auto opened = co_await AsyncPartialOpenBatchGT(shares);
  if (malicious_security_) {
    co_await AsyncVerifyMacBatchGT(shares, opened);
  }
  co_return opened;
}

GtElementShare PairingMpcSystem::RandomShareGT() {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncRandomSharesGT(1))[0];
}

GtElementShare PairingMpcSystem::ShareMyValueGT(const GtElement& element) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<GtElement, 1> v{element};
  return macoro::sync_wait(AsyncShareValuesGT(v, 1, Rank()))[0];
}

GtElementShare PairingMpcSystem::ShareValueGT(const GtElement& element,
                                              size_t sharer_rank) {
  ScopedPrimeField scope(group_.ScalarField());
  if (Rank() == sharer_rank) {
    std::array<GtElement, 1> v{element};
    return macoro::sync_wait(AsyncShareValuesGT(v, 1, sharer_rank))[0];
  }
  return macoro::sync_wait(AsyncShareValuesGT({}, 1, sharer_rank))[0];
}

GtElementShare PairingMpcSystem::MulSecretScalarGT(
    const SecretShare& k_share, const GtElementShare& element_share) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<SecretShare, 1> vk{k_share};
  std::array<GtElementShare, 1> vg{element_share};
  return macoro::sync_wait(AsyncMulSecretScalarBatchGT(vk, vg))[0];
}

GtElement PairingMpcSystem::OpenGT(const GtElementShare& share) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<GtElementShare, 1> v{share};
  return macoro::sync_wait(AsyncOpenBatchGT(v))[0];
}

GtElement PairingMpcSystem::PartialOpenGT(const GtElementShare& share) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<GtElementShare, 1> v{share};
  return macoro::sync_wait(AsyncPartialOpenBatchGT(v))[0];
}

// ========== Bilinear Pairing Protocols ==========

GtElementShare PairingMpcSystem::PairingSecretG1(
    const EcPointShare& g1_share, const G2Point& g2_public) const {
  return {
      group_.Pairing(g1_share.point_share, g2_public),
      malicious_security_ ? group_.Pairing(g1_share.mac_share, g2_public)
                          : group_.GtIdentity(),
  };
}

GtElementShare PairingMpcSystem::PairingSecretG2(
    const EcPoint& g1_public, const G2PointShare& g2_share) const {
  return {
      group_.Pairing(g1_public, g2_share.point_share),
      malicious_security_ ? group_.Pairing(g1_public, g2_share.mac_share)
                          : group_.GtIdentity(),
  };
}

coproto::task<std::vector<GtElementShare>>
PairingMpcSystem::AsyncPairingSecretBatch(
    std::span<const EcPointShare> g1_shares,
    std::span<const G2PointShare> g2_shares) {
  if (g1_shares.size() != g2_shares.size()) {
    throw std::invalid_argument("AsyncPairingSecretBatch: size mismatch");
  }
  size_t count = g1_shares.size();
  if (count == 0) co_return std::vector<GtElementShare>{};

  // SecPair3: e([P], [Q]) in 1 coalesced online round + RELIC multi-pairing:
  //   1. ([a], [b], [c]) <- BeaverTriples over F_p
  //   2. [A] = [a]*G1, [B] = [b]*G2, [C] = [c]*G1  (0 comm)
  //   3. [V] = [P] - [A], [W] = [Q] - [B]  (0 comm)
  //   4. PartialOpen V in G1 and W in G2 together in 1 round-trip!
  //   5. [e(P, Q)] = e(V, W) * e([C], G2) * e([A], W) * e(V, [B])
  //      computed via RELIC pc_map_sim (single final exponentiation!).
  auto triples = co_await fp_mpc_->AsyncPopTriples(count);

  std::vector<EcPointShare> a_pts(count), c_pts(count);
  std::vector<G2PointShare> b_pts(count);

  constexpr size_t kStride = EcPoint::kWireSize + G2Point::kWireSize;
  std::vector<uint8_t> send_buf(count * kStride);
  std::vector<EcPoint> v_acc(count);
  std::vector<G2Point> w_acc(count);

  for (size_t i = 0; i < count; ++i) {
    a_pts[i] = {
        group_.G1MulBase(triples[i].a.value_share),
        malicious_security_ ? group_.G1MulBase(triples[i].a.mac_share)
                            : group_.G1Infinity(),
    };
    b_pts[i] = {
        group_.G2MulBase(triples[i].b.value_share),
        malicious_security_ ? group_.G2MulBase(triples[i].b.mac_share)
                            : group_.G2Infinity(),
    };
    c_pts[i] = {
        group_.G1MulBase(triples[i].c.value_share),
        malicious_security_ ? group_.G1MulBase(triples[i].c.mac_share)
                            : group_.G1Infinity(),
    };

    EcPointShare v_share = g1_mpc_->Sub(g1_shares[i], a_pts[i]);
    G2PointShare w_share = SubG2(g2_shares[i], b_pts[i]);

    v_acc[i] = v_share.point_share;
    w_acc[i] = w_share.point_share;

    group_.Group1().SerializeFixed(
        v_share.point_share,
        std::span<uint8_t>(send_buf.data() + i * kStride, EcPoint::kWireSize));
    group_.SerializeG2Fixed(
        w_share.point_share,
        std::span<uint8_t>(send_buf.data() + i * kStride + EcPoint::kWireSize,
                           G2Point::kWireSize));
  }

  auto recvs = co_await net_->ExchangeAllFixed(send_buf);
  for (size_t j = 0; j < WorldSize(); ++j) {
    if (j == Rank()) continue;
    for (size_t i = 0; i < count; ++i) {
      EcPoint vj = group_.Group1().DeserializeFixed(std::span<const uint8_t>(
          recvs[j].data() + i * kStride, EcPoint::kWireSize));
      G2Point wj = group_.DeserializeG2Fixed(std::span<const uint8_t>(
          recvs[j].data() + i * kStride + EcPoint::kWireSize,
          G2Point::kWireSize));
      v_acc[i] = group_.G1Add(v_acc[i], vj);
      w_acc[i] = group_.G2Add(w_acc[i], wj);
    }
  }

  G2Point g2_gen = group_.G2Generator();
  std::vector<GtElementShare> out;
  out.reserve(count);

  for (size_t i = 0; i < count; ++i) {
    std::array<EcPoint, 3> p_vec{c_pts[i].point_share, a_pts[i].point_share,
                                 v_acc[i]};
    std::array<G2Point, 3> q_vec{g2_gen, w_acc[i], b_pts[i].point_share};
    GtElement elem_i = group_.PairingSim(p_vec, q_vec);

    GtElement mac_i = group_.GtIdentity();
    if (malicious_security_) {
      std::array<EcPoint, 3> mp_vec{c_pts[i].mac_share, a_pts[i].mac_share,
                                    v_acc[i]};
      std::array<G2Point, 3> mq_vec{g2_gen, w_acc[i], b_pts[i].mac_share};
      mac_i = group_.PairingSim(mp_vec, mq_vec);
    }

    GtElement evw = group_.Pairing(v_acc[i], w_acc[i]);
    out.push_back(MulPublicGT(GtElementShare{elem_i, mac_i}, evw));
  }
  co_return out;
}

std::vector<GtElementShare> PairingMpcSystem::PairingSecretBatch(
    std::span<const EcPointShare> g1_shares,
    std::span<const G2PointShare> g2_shares) {
  ScopedPrimeField scope(group_.ScalarField());
  return macoro::sync_wait(AsyncPairingSecretBatch(g1_shares, g2_shares));
}

GtElementShare PairingMpcSystem::PairingSecret(const EcPointShare& g1_share,
                                               const G2PointShare& g2_share) {
  ScopedPrimeField scope(group_.ScalarField());
  std::array<EcPointShare, 1> v1{g1_share};
  std::array<G2PointShare, 1> v2{g2_share};
  return macoro::sync_wait(AsyncPairingSecretBatch(v1, v2))[0];
}

}  // namespace oryxcpp
