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

#include <cstddef>
#include <memory>

#include "oryxcpp/ec_mpc.h"
#include "oryxcpp/fp256.h"
#include "oryxcpp/net_channel.h"
#include "oryxcpp/pairing_mpc.h"
#include "oryxcpp/relic_context.h"
#include "oryxcpp/spdz_mpc.h"

namespace oryxcpp {

// Unified Oryx MPC framework supporting secure computation over:
//   - Prime field Fp (scalar field of BN_P254 or Secp256k1)
//   - Elliptic curve group G1
//   - Bilinear pairing groups G1, G2, GT
//   - Secure pairing operations e([P],[Q]), e(P,[Q]), e([P],Q)
// All layers share the same coproto MpcNetwork, libOTe preprocessing, and
// global MAC key alpha = sum_i alpha_i.
class OryxMpcSystem {
 public:
  explicit OryxMpcSystem(std::shared_ptr<MpcNetwork> net,
                         bool malicious_security = true,
                         PreprocMode mode = PreprocMode::LibOTe);

  size_t Rank() const { return net_->Rank(); }
  size_t WorldSize() const { return net_->WorldSize(); }
  bool IsMaliciousSecurity() const { return malicious_security_; }
  const Fp256& Prime() const { return pairing_->Order(); }
  const PairingGroup& Group() const { return pairing_->Group(); }
  const std::shared_ptr<SpdzMpcSystem>& FpMpc() const { return fp_; }
  const std::shared_ptr<EcMpcSystem>& EcMpc() const { return ec_; }
  const std::shared_ptr<PairingMpcSystem>& PairingMpc() const {
    return pairing_;
  }
  const std::shared_ptr<MpcNetwork>& Network() const { return net_; }

  // ========== Fp Operations ==========
  SecretShare FpRandom() { return fp_->RandomShare(); }
  SecretShare FpShare(const Fp256& value, size_t sharer_rank = 0) {
    return fp_->ShareValue(value, sharer_rank);
  }
  SecretShare FpAdd(const SecretShare& a, const SecretShare& b) const {
    return fp_->Add(a, b);
  }
  SecretShare FpSub(const SecretShare& a, const SecretShare& b) const {
    return fp_->Sub(a, b);
  }
  SecretShare FpMul(const SecretShare& a, const SecretShare& b) {
    return fp_->Mul(a, b);
  }
  Fp256 FpOpen(const SecretShare& share) { return fp_->Open(share); }

  // ========== EC / G1 Operations ==========
  EcPointShare EcShare(const EcPoint& point, size_t sharer_rank = 0) {
    return ec_->ShareValue(point, sharer_rank);
  }
  EcPointShare EcAdd(const EcPointShare& a, const EcPointShare& b) const {
    return ec_->Add(a, b);
  }
  EcPointShare EcMul(const SecretShare& scalar, const EcPointShare& point) {
    return ec_->MulSecretScalar(scalar, point);
  }
  EcPointShare EcMulPublic(const Fp256& scalar,
                           const EcPointShare& point) const {
    return ec_->MulScalar(scalar, point);
  }
  EcPoint EcOpen(const EcPointShare& share) { return ec_->Open(share); }

  EcPointShare G1Share(const EcPoint& point, size_t sharer_rank = 0) {
    return pairing_->ShareValueG1(point, sharer_rank);
  }
  EcPointShare G1Add(const EcPointShare& a, const EcPointShare& b) const {
    return pairing_->AddG1(a, b);
  }
  EcPointShare G1Mul(const SecretShare& scalar, const EcPointShare& point) {
    return pairing_->MulSecretScalarG1(scalar, point);
  }
  EcPoint G1Open(const EcPointShare& share) { return pairing_->OpenG1(share); }

  // ========== G2 Operations ==========
  G2PointShare G2Share(const G2Point& point, size_t sharer_rank = 0) {
    return pairing_->ShareValueG2(point, sharer_rank);
  }
  G2PointShare G2Add(const G2PointShare& a, const G2PointShare& b) const {
    return pairing_->AddG2(a, b);
  }
  G2PointShare G2Mul(const SecretShare& scalar, const G2PointShare& point) {
    return pairing_->MulSecretScalarG2(scalar, point);
  }
  G2Point G2Open(const G2PointShare& share) { return pairing_->OpenG2(share); }

  // ========== GT Operations ==========
  GtElementShare GTShare(const GtElement& element, size_t sharer_rank = 0) {
    return pairing_->ShareValueGT(element, sharer_rank);
  }
  GtElementShare GTMul(const GtElementShare& a, const GtElementShare& b) const {
    return pairing_->MulGT(a, b);
  }
  GtElementShare GTPow(const GtElementShare& base,
                       const SecretShare& exponent) {
    return pairing_->MulSecretScalarGT(exponent, base);
  }
  GtElement GTOpen(const GtElementShare& share) {
    return pairing_->OpenGT(share);
  }

  // ========== Pairing Operations ==========
  GtElementShare Pairing(const EcPointShare& g1_point,
                         const G2PointShare& g2_point) {
    return pairing_->PairingSecret(g1_point, g2_point);
  }
  GtElementShare PairingPublicG1(const EcPoint& g1_point,
                                 const G2PointShare& g2_point) const {
    return pairing_->PairingSecretG2(g1_point, g2_point);
  }
  GtElementShare PairingPublicG2(const EcPointShare& g1_point,
                                 const G2Point& g2_point) const {
    return pairing_->PairingSecretG1(g1_point, g2_point);
  }

 private:
  std::shared_ptr<MpcNetwork> net_;
  bool malicious_security_;
  std::shared_ptr<PairingMpcSystem> pairing_;
  std::shared_ptr<SpdzMpcSystem> fp_;
  std::shared_ptr<EcMpcSystem> ec_;
};

}  // namespace oryxcpp
