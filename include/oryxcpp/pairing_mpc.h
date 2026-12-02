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

#include "oryxcpp/ec_mpc.h"
#include "oryxcpp/fp256.h"
#include "oryxcpp/net_channel.h"
#include "oryxcpp/relic_context.h"
#include "oryxcpp/spdz_mpc.h"

namespace oryxcpp {

// SPDZ additive secret share on G2:
//   Q = sum_i point_share_i,  alpha * Q = sum_i mac_share_i
struct G2PointShare {
  G2Point point_share;
  G2Point mac_share;
};

// SPDZ multiplicative secret share on GT:
//   g = prod_i element_share_i,  g^alpha = prod_i mac_share_i
struct GtElementShare {
  GtElement element_share;
  GtElement mac_share;
};

// N-party SPDZ MPC for bilinear pairing groups (G1, G2, GT) on BN_P254.
// All three groups and scalar field F_p share the same MAC key alpha = sum_i alpha_i
// and libOTe preprocessing engine, enabling:
//   - 0-comm [k]*P (G1/G2), [k]*g (GT), e([P], Q), e(P, [Q])
//   - 1-round [k]*[P] (G1/G2), [g]^[k] (GT), and e([P], [Q]) with multi-pairing!
class PairingMpcSystem {
 public:
  explicit PairingMpcSystem(std::shared_ptr<MpcNetwork> net,
                            bool malicious_security = true,
                            std::shared_ptr<SpdzMpcSystem> fp_mpc = nullptr,
                            PreprocMode mode = PreprocMode::LibOTe);

  size_t Rank() const { return net_->Rank(); }
  size_t WorldSize() const { return net_->WorldSize(); }
  bool IsMaliciousSecurity() const { return malicious_security_; }
  const PairingGroup& Group() const { return group_; }
  const Fp256& Order() const { return group_.Order(); }
  const std::shared_ptr<SpdzMpcSystem>& ScalarMpc() const { return fp_mpc_; }
  const std::shared_ptr<MpcNetwork>& Network() const { return net_; }

  // ========== G1 Operations ==========
  EcPointShare RandomShareG1();
  EcPointShare ShareMyValueG1(const EcPoint& point);
  EcPointShare ShareValueG1(const EcPoint& point, size_t sharer_rank = 0);
  EcPointShare AddG1(const EcPointShare& a, const EcPointShare& b) const;
  EcPointShare SubG1(const EcPointShare& a, const EcPointShare& b) const;
  EcPointShare MulScalarG1(const Fp256& scalar,
                           const EcPointShare& point) const;
  EcPointShare MulSecretScalarPublicPointG1(const SecretShare& k_share,
                                            const EcPoint& public_point) const;
  EcPointShare MulSecretScalarG1(const SecretShare& k_share,
                                 const EcPointShare& point_share);
  EcPoint OpenG1(const EcPointShare& share);
  EcPoint PartialOpenG1(const EcPointShare& share);

  // ========== G2 Operations ==========
  G2PointShare SharePublicG2(const G2Point& point) const;
  G2PointShare AddG2(const G2PointShare& a, const G2PointShare& b) const;
  G2PointShare SubG2(const G2PointShare& a, const G2PointShare& b) const;
  G2PointShare AddPublicG2(const G2PointShare& a, const G2Point& pub) const;
  G2PointShare MulScalarG2(const Fp256& scalar,
                           const G2PointShare& point) const;
  G2PointShare MulSecretScalarPublicPointG2(const SecretShare& k_share,
                                            const G2Point& public_point) const;

  coproto::task<std::vector<G2PointShare>> AsyncRandomSharesG2(size_t count);
  coproto::task<std::vector<G2PointShare>> AsyncShareValuesG2(
      std::span<const G2Point> points, size_t count, size_t sharer_rank);
  coproto::task<std::vector<G2PointShare>> AsyncMulSecretScalarBatchG2(
      std::span<const SecretShare> k_shares,
      std::span<const G2PointShare> point_shares);
  coproto::task<std::vector<G2Point>> AsyncPartialOpenBatchG2(
      std::span<const G2PointShare> shares);
  coproto::task<std::vector<G2Point>> AsyncOpenBatchG2(
      std::span<const G2PointShare> shares);

  G2PointShare RandomShareG2();
  G2PointShare ShareMyValueG2(const G2Point& point);
  G2PointShare ShareValueG2(const G2Point& point, size_t sharer_rank = 0);
  G2PointShare MulSecretScalarG2(const SecretShare& k_share,
                                 const G2PointShare& point_share);
  G2Point OpenG2(const G2PointShare& share);
  G2Point PartialOpenG2(const G2PointShare& share);

  // ========== GT Operations (multiplicative) ==========
  GtElementShare SharePublicGT(const GtElement& element) const;
  GtElementShare MulGT(const GtElementShare& a, const GtElementShare& b) const;
  GtElementShare DivGT(const GtElementShare& a, const GtElementShare& b) const;
  GtElementShare MulPublicGT(const GtElementShare& a,
                             const GtElement& pub) const;
  GtElementShare PowGT(const Fp256& exponent,
                       const GtElementShare& element) const;
  GtElementShare MulSecretScalarPublicElementGT(
      const SecretShare& k_share, const GtElement& public_element) const;

  coproto::task<std::vector<GtElementShare>> AsyncRandomSharesGT(size_t count);
  coproto::task<std::vector<GtElementShare>> AsyncShareValuesGT(
      std::span<const GtElement> elements, size_t count, size_t sharer_rank);
  // Privacy-preserving [g]^[k] in 1 coalesced online round (never reveals k or g).
  coproto::task<std::vector<GtElementShare>> AsyncMulSecretScalarBatchGT(
      std::span<const SecretShare> k_shares,
      std::span<const GtElementShare> element_shares);
  coproto::task<std::vector<GtElement>> AsyncPartialOpenBatchGT(
      std::span<const GtElementShare> shares);
  coproto::task<std::vector<GtElement>> AsyncOpenBatchGT(
      std::span<const GtElementShare> shares);

  GtElementShare RandomShareGT();
  GtElementShare ShareMyValueGT(const GtElement& element);
  GtElementShare ShareValueGT(const GtElement& element, size_t sharer_rank = 0);
  GtElementShare MulSecretScalarGT(const SecretShare& k_share,
                                   const GtElementShare& element_share);
  GtElement OpenGT(const GtElementShare& share);
  GtElement PartialOpenGT(const GtElementShare& share);

  // ========== Bilinear Pairing Protocols ==========
  // SecPair1: e([P], Q) = [e(P, Q)] (0 communication!)
  GtElementShare PairingSecretG1(const EcPointShare& g1_share,
                                 const G2Point& g2_public) const;

  // SecPair2: e(P, [Q]) = [e(P, Q)] (0 communication!)
  GtElementShare PairingSecretG2(const EcPoint& g1_public,
                                 const G2PointShare& g2_share) const;

  // SecPair3: e([P], [Q]) = [e(P, Q)] (1 coalesced round + RELIC multi-pairing)
  coproto::task<std::vector<GtElementShare>> AsyncPairingSecretBatch(
      std::span<const EcPointShare> g1_shares,
      std::span<const G2PointShare> g2_shares);
  std::vector<GtElementShare> PairingSecretBatch(
      std::span<const EcPointShare> g1_shares,
      std::span<const G2PointShare> g2_shares);
  GtElementShare PairingSecret(const EcPointShare& g1_share,
                               const G2PointShare& g2_share);

 private:
  coproto::task<void> AsyncVerifyMacBatchG2(
      std::span<const G2PointShare> shares,
      std::span<const G2Point> opened_points);
  coproto::task<void> AsyncVerifyMacBatchGT(
      std::span<const GtElementShare> shares,
      std::span<const GtElement> opened_elements);

  std::shared_ptr<MpcNetwork> net_;
  PairingGroup group_;
  bool malicious_security_;
  std::shared_ptr<SpdzMpcSystem> fp_mpc_;
  std::unique_ptr<EcMpcSystem> g1_mpc_;
  oc::PRNG prng_;
};

}  // namespace oryxcpp
