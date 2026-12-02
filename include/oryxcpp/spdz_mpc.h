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
#include <cryptoTools/Crypto/PRNG.h>

#include <cstddef>
#include <memory>
#include <span>
#include <tuple>
#include <vector>

#include "oryxcpp/fp256.h"
#include "oryxcpp/net_channel.h"

namespace oryxcpp {

// Offline preprocessing backend for SPDZ over F_p.
enum class PreprocMode {
  // Real libOTe protocols: SilentVole (for SPDZ MAC authentication) +
  // SoftSpokenOT Gilboa OLE + triple sacrifice (for Beaver triples).
  LibOTe,
  // Fast correlated-PRNG offline mode for online-phase benchmarking.
  TrustedDealer,
};

// SPDZ additive secret share over F_p:
//   x = sum_i value_share_i mod p
//   alpha * x = sum_i mac_share_i mod p, where alpha = sum_i alpha_i mod p.
struct SecretShare {
  Fp256 value_share = Fp256::Zero();
  Fp256 mac_share = Fp256::Zero();
};

struct BeaverTriple {
  SecretShare a;
  SecretShare b;
  SecretShare c;
};

// N-party SPDZ MPC engine over prime field F_p built on libOTe + coproto.
class SpdzMpcSystem {
 public:
  SpdzMpcSystem(std::shared_ptr<MpcNetwork> net,
                bool malicious_security = true,
                const PrimeField& field = PrimeField::Default256(),
                PreprocMode mode = PreprocMode::LibOTe,
                oc::block prng_seed = oc::sysRandomSeed());

  ~SpdzMpcSystem();
  SpdzMpcSystem(SpdzMpcSystem&&) noexcept;
  SpdzMpcSystem& operator=(SpdzMpcSystem&&) noexcept;
  SpdzMpcSystem(const SpdzMpcSystem&) = delete;
  SpdzMpcSystem& operator=(const SpdzMpcSystem&) = delete;

  // ========== Configuration & Accessors ==========
  size_t Rank() const { return rank_; }
  size_t WorldSize() const { return world_size_; }
  bool IsMaliciousSecurity() const { return malicious_security_; }
  PreprocMode Mode() const { return mode_; }
  const PrimeField& Field() const { return field_; }
  const Fp256& Prime() const { return field_.Modulus(); }
  const Fp256& MacKeyShare() const { return alpha_i_; }
  const std::shared_ptr<MpcNetwork>& Network() const { return net_; }

  // ========== Local Operations (0 communication) ==========
  SecretShare SharePublic(const Fp256& value) const;
  SecretShare Add(const SecretShare& a, const SecretShare& b) const;
  SecretShare Sub(const SecretShare& a, const SecretShare& b) const;
  SecretShare AddPlain(const SecretShare& a, const Fp256& c) const;
  SecretShare SubPlain(const SecretShare& a, const Fp256& c) const;
  SecretShare MulPlain(const SecretShare& a, const Fp256& k) const;

  std::vector<SecretShare> AddBatch(std::span<const SecretShare> a,
                                    std::span<const SecretShare> b) const;
  std::vector<SecretShare> SubBatch(std::span<const SecretShare> a,
                                    std::span<const SecretShare> b) const;
  std::vector<SecretShare> MulPlainBatch(std::span<const SecretShare> a,
                                         std::span<const Fp256> k) const;

  // ========== Asynchronous Coroutine Protocols ==========
  coproto::task<std::vector<SecretShare>> AsyncRandomShares(size_t count);
  coproto::task<SecretShare> AsyncRandomShare();

  coproto::task<std::vector<SecretShare>> AsyncShareMyValues(
      std::span<const Fp256> values);
  coproto::task<SecretShare> AsyncShareMyValue(const Fp256& value);

  coproto::task<std::vector<SecretShare>> AsyncShareValues(
      std::span<const Fp256> values, size_t count, size_t sharer_rank);
  coproto::task<SecretShare> AsyncShareValue(const Fp256& value,
                                             size_t sharer_rank);

  coproto::task<std::vector<BeaverTriple>> AsyncGenerateBeaverTriples(
      size_t count);
  // Draws from the precomputed Beaver triple pool (refilling in batches).
  coproto::task<std::vector<BeaverTriple>> AsyncPopTriples(size_t count);

  coproto::task<std::vector<SecretShare>> AsyncMulBatch(
      std::span<const SecretShare> a, std::span<const SecretShare> b);
  coproto::task<SecretShare> AsyncMul(const SecretShare& a,
                                      const SecretShare& b);

  coproto::task<std::vector<Fp256>> AsyncPartialOpenBatch(
      std::span<const SecretShare> shares);
  coproto::task<Fp256> AsyncPartialOpen(const SecretShare& share);

  coproto::task<std::vector<Fp256>> AsyncOpenBatch(
      std::span<const SecretShare> shares);
  coproto::task<Fp256> AsyncOpen(const SecretShare& share);

  // ========== Synchronous Blocking Convenience Wrappers ==========
  std::vector<SecretShare> RandomShares(size_t count);
  SecretShare RandomShare();

  std::vector<SecretShare> ShareMyValues(std::span<const Fp256> values);
  SecretShare ShareMyValue(const Fp256& value);

  std::vector<SecretShare> ShareValues(std::span<const Fp256> values,
                                       size_t count, size_t sharer_rank);
  SecretShare ShareValue(const Fp256& value, size_t sharer_rank = 0);

  void ReserveTriples(size_t count);
  std::vector<BeaverTriple> GenerateBeaverTriples(size_t count);
  std::tuple<SecretShare, SecretShare, SecretShare> GenerateBeaverTriple();

  std::vector<SecretShare> MulBatch(std::span<const SecretShare> a,
                                    std::span<const SecretShare> b);
  SecretShare Mul(const SecretShare& a, const SecretShare& b);

  std::vector<Fp256> PartialOpenBatch(std::span<const SecretShare> shares);
  Fp256 PartialOpen(const SecretShare& share);

  std::vector<Fp256> OpenBatch(std::span<const SecretShare> shares);
  Fp256 Open(const SecretShare& share);

  // Coin-flip a public random field element across all parties (commit-open).
  coproto::task<Fp256> AsyncCoinFlip();

  // Verify MACs on opened values via commit-then-open random linear combination.
  coproto::task<void> AsyncVerifyMacBatch(std::span<const SecretShare> shares,
                                          std::span<const Fp256> opened_values);

 private:
  struct Impl;

  coproto::task<std::vector<SecretShare>> AsyncAuthenticateLocalShares(
      std::span<const Fp256> my_values);
  coproto::task<std::vector<BeaverTriple>> AsyncGenerateRawTriples(
      size_t count);

  std::shared_ptr<MpcNetwork> net_;
  size_t rank_;
  size_t world_size_;
  bool malicious_security_;
  PrimeField field_;
  PreprocMode mode_;
  oc::PRNG prng_;
  oc::PRNG dealer_prng_;
  Fp256 alpha_i_ = Fp256::Zero();
  std::unique_ptr<Impl> impl_;
};

}  // namespace oryxcpp
