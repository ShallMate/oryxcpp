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

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "oryxcpp/net_channel.h"
#include "oryxcpp/spdz_mpc.h"

namespace oryxcpp {

struct PiiInput {
  std::string identifier;
  std::string message;
  std::vector<uint8_t> signature;
};

struct PiiOutput {
  std::vector<std::string> intersection;
  std::vector<bool> verification_results;
};

// Demo credential signature generator/verifier using Blake2b.
std::vector<uint8_t> GenerateDemoSignature(const std::string& identifier,
                                           const std::string& message);

bool VerifyDemoSignature(const std::string& identifier,
                         const std::string& message,
                         const std::vector<uint8_t>& signature);

// Privacy-preserving Two-Party PII over libOTe + coproto SPDZ:
//   - Only verified elements are entered as SPDZ secret shares
//   - Non-matching identifiers are never revealed
//   - All pairwise equality checks ([id1_i] - [id2_j]) * [r_{i,j}] are
//     evaluated in a single batched MulBatch + OpenBatch!
PiiOutput Pii2Party(const std::shared_ptr<MpcNetwork>& net,
                    const std::vector<PiiInput>& my_inputs,
                    bool malicious_security = true,
                    PreprocMode mode = PreprocMode::LibOTe);

// Privacy-preserving N-Party PII over libOTe + coproto SPDZ.
PiiOutput PiiMultiParty(const std::shared_ptr<MpcNetwork>& net,
                        const std::vector<PiiInput>& my_inputs,
                        bool malicious_security = true,
                        PreprocMode mode = PreprocMode::LibOTe);

}  // namespace oryxcpp
