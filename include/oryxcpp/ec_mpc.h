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

#include <coproto/Common/macoro.h>

#include <cstddef>
#include <memory>
#include <span>
#include <vector>

#include "oryxcpp/fp256.h"
#include "oryxcpp/net_channel.h"
#include "oryxcpp/relic_context.h"
#include "oryxcpp/spdz_mpc.h"

namespace oryxcpp {

// SPDZ additive secret share on an elliptic curve group G:
//   P = sum_i point_share_i
//   alpha * P = sum_i mac_share_i
struct EcPointShare {
  EcPoint point_share;
  EcPoint mac_share;
};

// N-party SPDZ MPC over prime-order elliptic curve group G (RELIC).
class EcMpcSystem {
 public:
  // If fp_mpc is provided, it must use group.ScalarField() and share the
  // same network/security mode so scalar-point operations and MACs compose
  // with zero extra synchronization.
  explicit EcMpcSystem(std::shared_ptr<MpcNetwork> net,
                       CurveType curve = CurveType::BnP254,
                       bool malicious_security = true,
                       std::shared_ptr<SpdzMpcSystem> fp_mpc = nullptr,
                       PreprocMode mode = PreprocMode::LibOTe);

  size_t Rank() const { return net_->Rank(); }
  size_t WorldSize() const { return net_->WorldSize(); }
  bool IsMaliciousSecurity() const { return malicious_security_; }
  const EcGroup& Group() const { return group_; }
  const std::shared_ptr<SpdzMpcSystem>& ScalarMpc() const { return fp_mpc_; }
  const std::shared_ptr<MpcNetwork>& Network() const { return net_; }

  // ========== Local Operations (0 communication) ==========
  EcPointShare SharePublic(const EcPoint& point) const;
  EcPointShare Add(const EcPointShare& a, const EcPointShare& b) const;
  EcPointShare Sub(const EcPointShare& a, const EcPointShare& b) const;
  EcPointShare AddPublic(const EcPointShare& a, const EcPoint& pub) const;
  EcPointShare MulScalar(const Fp256& scalar, const EcPointShare& point) const;

  // [k] * P = [k*P] (0 communication! Homomorphic in [k]'s value & MAC share)
  EcPointShare MulSecretScalarPublicPoint(const SecretShare& k_share,
                                          const EcPoint& public_point) const;

  // ========== Asynchronous Protocols ==========
  coproto::task<std::vector<EcPointShare>> AsyncRandomShares(size_t count);
  coproto::task<EcPointShare> AsyncRandomShare();

  coproto::task<std::vector<EcPointShare>> AsyncShareValues(
      std::span<const EcPoint> points, size_t count, size_t sharer_rank);
  coproto::task<EcPointShare> AsyncShareMyValue(const EcPoint& point);
  coproto::task<EcPointShare> AsyncShareValue(const EcPoint& point,
                                              size_t sharer_rank);

  // [k] * [P] = [k*P] (SecSarMul3_G: 1 coalesced online round-trip)
  coproto::task<std::vector<EcPointShare>> AsyncMulSecretScalarBatch(
      std::span<const SecretShare> k_shares,
      std::span<const EcPointShare> point_shares);
  coproto::task<EcPointShare> AsyncMulSecretScalar(
      const SecretShare& k_share, const EcPointShare& point_share);

  coproto::task<std::vector<EcPoint>> AsyncPartialOpenBatch(
      std::span<const EcPointShare> shares);
  coproto::task<EcPoint> AsyncPartialOpen(const EcPointShare& share);

  coproto::task<std::vector<EcPoint>> AsyncOpenBatch(
      std::span<const EcPointShare> shares);
  coproto::task<EcPoint> AsyncOpen(const EcPointShare& share);

  // ========== Synchronous Wrappers ==========
  std::vector<EcPointShare> RandomShares(size_t count);
  EcPointShare RandomShare();

  std::vector<EcPointShare> ShareValues(std::span<const EcPoint> points,
                                        size_t count, size_t sharer_rank);
  EcPointShare ShareMyValue(const EcPoint& point);
  EcPointShare ShareValue(const EcPoint& point, size_t sharer_rank = 0);

  std::vector<EcPointShare> MulSecretScalarBatch(
      std::span<const SecretShare> k_shares,
      std::span<const EcPointShare> point_shares);
  EcPointShare MulSecretScalar(const SecretShare& k_share,
                               const EcPointShare& point_share);

  std::vector<EcPoint> PartialOpenBatch(std::span<const EcPointShare> shares);
  EcPoint PartialOpen(const EcPointShare& share);

  std::vector<EcPoint> OpenBatch(std::span<const EcPointShare> shares);
  EcPoint Open(const EcPointShare& share);

 private:
  coproto::task<void> AsyncVerifyMacBatch(
      std::span<const EcPointShare> shares,
      std::span<const EcPoint> opened_points);

  std::shared_ptr<MpcNetwork> net_;
  EcGroup group_;
  bool malicious_security_;
  std::shared_ptr<SpdzMpcSystem> fp_mpc_;
  oc::PRNG prng_;
};

}  // namespace oryxcpp
