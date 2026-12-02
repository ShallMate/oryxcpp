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

#pragma once

#include <cryptoTools/Crypto/PRNG.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "oryxcpp/fp256.h"

namespace oryxcpp {

// Elliptic curves supported via RELIC.
enum class CurveType {
  BnP254,     // Barreto-Naehrig 254-bit pairing curve (G1, G2, GT)
  Secp256k1,  // SECG secp256k1 (EC-only, no pairing)
};

// Ensures RELIC is initialized on the calling thread for the requested curve.
void EnsureRelicContext(CurveType curve = CurveType::BnP254);

// Opaque value-type wrapper for RELIC ep_st / g1_st (zero heap allocations,
// zero RELIC header macro leakage).
struct EcPoint {
  static constexpr size_t kWireSize = 34;  // 1-byte len + up to 33-byte compressed point
  alignas(8) std::array<uint8_t, 128> raw{};
};

// Opaque value-type wrapper for RELIC ep2_st / g2_st.
struct G2Point {
  static constexpr size_t kWireSize = 66;  // 1-byte len + up to 65-byte compressed point
  alignas(8) std::array<uint8_t, 256> raw{};
};

// Opaque value-type wrapper for RELIC fp12_t / gt_t.
struct GtElement {
  static constexpr size_t kWireSize = 386;  // 2-byte len + up to 384-byte GT element
  alignas(8) std::array<uint8_t, 512> raw{};
};

// Thread-safe wrapper around RELIC prime elliptic curve group (G1 or Secp256k1).
class EcGroup {
 public:
  explicit EcGroup(CurveType curve = CurveType::BnP254);

  CurveType Curve() const { return curve_; }
  const Fp256& Order() const { return order_; }
  const PrimeField& ScalarField() const { return scalar_field_; }

  EcPoint Infinity() const;
  EcPoint Generator() const;
  EcPoint Random(oc::PRNG& prng) const;

  bool IsInfinity(const EcPoint& p) const;
  bool Equal(const EcPoint& a, const EcPoint& b) const;

  EcPoint Neg(const EcPoint& a) const;
  EcPoint Add(const EcPoint& a, const EcPoint& b) const;
  EcPoint Sub(const EcPoint& a, const EcPoint& b) const;
  EcPoint Mul(const EcPoint& p, const Fp256& k) const;
  EcPoint MulBase(const Fp256& k) const;
  EcPoint MulSim(const EcPoint& p, const Fp256& k, const EcPoint& q,
                 const Fp256& l) const;
  EcPoint HashToPoint(std::span<const uint8_t> msg) const;

  void SerializeFixed(const EcPoint& p, std::span<uint8_t> out34) const;
  EcPoint DeserializeFixed(std::span<const uint8_t> in34) const;
  std::array<uint8_t, EcPoint::kWireSize> Serialize(const EcPoint& p) const;

 private:
  void Activate() const { EnsureRelicContext(curve_); }

  CurveType curve_;
  Fp256 order_;
  PrimeField scalar_field_;
};

// Thread-safe wrapper around RELIC Type-3 Bilinear Pairing (BN_P254: G1 x G2 -> GT).
class PairingGroup {
 public:
  PairingGroup();

  const Fp256& Order() const { return order_; }
  const PrimeField& ScalarField() const { return scalar_field_; }
  const EcGroup& Group1() const { return g1_; }

  // G1 operations (delegates to EcGroup(BnP254))
  EcPoint G1Infinity() const { return g1_.Infinity(); }
  EcPoint G1Generator() const { return g1_.Generator(); }
  EcPoint G1Random(oc::PRNG& prng) const { return g1_.Random(prng); }
  bool G1IsInfinity(const EcPoint& p) const { return g1_.IsInfinity(p); }
  bool G1Equal(const EcPoint& a, const EcPoint& b) const {
    return g1_.Equal(a, b);
  }
  EcPoint G1Add(const EcPoint& a, const EcPoint& b) const {
    return g1_.Add(a, b);
  }
  EcPoint G1Sub(const EcPoint& a, const EcPoint& b) const {
    return g1_.Sub(a, b);
  }
  EcPoint G1Mul(const EcPoint& p, const Fp256& k) const {
    return g1_.Mul(p, k);
  }
  EcPoint G1MulBase(const Fp256& k) const { return g1_.MulBase(k); }

  // G2 operations
  G2Point G2Infinity() const;
  G2Point G2Generator() const;
  G2Point G2Random(oc::PRNG& prng) const;
  bool G2IsInfinity(const G2Point& p) const;
  bool G2Equal(const G2Point& a, const G2Point& b) const;
  G2Point G2Neg(const G2Point& a) const;
  G2Point G2Add(const G2Point& a, const G2Point& b) const;
  G2Point G2Sub(const G2Point& a, const G2Point& b) const;
  G2Point G2Mul(const G2Point& p, const Fp256& k) const;
  G2Point G2MulBase(const Fp256& k) const;
  G2Point G2HashToPoint(std::span<const uint8_t> msg) const;
  void SerializeG2Fixed(const G2Point& p, std::span<uint8_t> out66) const;
  G2Point DeserializeG2Fixed(std::span<const uint8_t> in66) const;
  std::array<uint8_t, G2Point::kWireSize> SerializeG2(const G2Point& p) const;

  // GT operations (multiplicative group of order p)
  GtElement GtIdentity() const;
  GtElement GtGenerator() const;
  GtElement GtRandom(oc::PRNG& prng) const;
  bool GtIsIdentity(const GtElement& a) const;
  bool GtEqual(const GtElement& a, const GtElement& b) const;
  GtElement GtInv(const GtElement& a) const;
  GtElement GtMul(const GtElement& a, const GtElement& b) const;
  GtElement GtDiv(const GtElement& a, const GtElement& b) const;
  GtElement GtPow(const GtElement& base, const Fp256& exp) const;
  GtElement GtPowSim(const GtElement& a, const Fp256& e1, const GtElement& b,
                     const Fp256& e2) const;
  void SerializeGtFixed(const GtElement& a, std::span<uint8_t> out386) const;
  GtElement DeserializeGtFixed(std::span<const uint8_t> in386) const;
  std::array<uint8_t, GtElement::kWireSize> SerializeGt(
      const GtElement& a) const;

  // Bilinear pairing e: G1 x G2 -> GT
  GtElement Pairing(const EcPoint& p, const G2Point& q) const;

  // Multi-pairing product: prod_i e(P_i, Q_i) using a single final exponentiation.
  GtElement PairingSim(std::span<const EcPoint> p,
                       std::span<const G2Point> q) const;

 private:
  void Activate() const { EnsureRelicContext(CurveType::BnP254); }

  EcGroup g1_;
  Fp256 order_;
  PrimeField scalar_field_;
};

}  // namespace oryxcpp
