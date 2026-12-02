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

#include "oryxcpp/pii.h"

#include <cryptoTools/Crypto/RandomOracle.h>
#include <macoro/sync_wait.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <unordered_map>

namespace oryxcpp {

namespace {

Fp256 HashIdentifierToFp(const std::string& id, const PrimeField& field) {
  return field.FromHash(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(id.data()), id.size()));
}

}  // namespace

std::vector<uint8_t> GenerateDemoSignature(const std::string& identifier,
                                           const std::string& message) {
  std::string combined = identifier + "|" + message;
  std::vector<uint8_t> digest(32);
  oc::RandomOracle ro(32);
  ro.Update(reinterpret_cast<const uint8_t*>(combined.data()), combined.size());
  ro.Final(digest.data());
  return digest;
}

bool VerifyDemoSignature(const std::string& identifier,
                         const std::string& message,
                         const std::vector<uint8_t>& signature) {
  auto expected = GenerateDemoSignature(identifier, message);
  return signature.size() == expected.size() &&
         std::equal(signature.begin(), signature.end(), expected.begin());
}

PiiOutput Pii2Party(const std::shared_ptr<MpcNetwork>& net,
                    const std::vector<PiiInput>& my_inputs,
                    bool malicious_security, PreprocMode mode) {
  return PiiMultiParty(net, my_inputs, malicious_security, mode);
}

PiiOutput PiiMultiParty(const std::shared_ptr<MpcNetwork>& net,
                        const std::vector<PiiInput>& my_inputs,
                        bool malicious_security, PreprocMode mode) {
  if (!net) {
    throw std::invalid_argument("PiiMultiParty: net cannot be null");
  }
  size_t rank = net->Rank();
  size_t world_size = net->WorldSize();

  SpdzMpcSystem mpc(net, malicious_security, PrimeField::Default256(), mode);
  const PrimeField& field = mpc.Field();

  // 1. Verify input credentials locally without exposing unverified items.
  PiiOutput output;
  output.verification_results.reserve(my_inputs.size());
  std::vector<std::string> valid_ids;
  std::vector<Fp256> valid_fps;
  std::unordered_map<std::string, std::string> hex_to_id;

  for (const auto& item : my_inputs) {
    bool valid =
        VerifyDemoSignature(item.identifier, item.message, item.signature);
    output.verification_results.push_back(valid);
    if (valid) {
      Fp256 id_fp = HashIdentifierToFp(item.identifier, field);
      valid_ids.push_back(item.identifier);
      valid_fps.push_back(id_fp);
      hex_to_id[id_fp.ToHex()] = item.identifier;
    }
  }

  // 2. Exchange only valid set counts (4 bytes) so parties can size SPDZ batches.
  uint32_t my_count = static_cast<uint32_t>(valid_fps.size());
  std::array<uint8_t, 4> count_bytes{};
  std::memcpy(count_bytes.data(), &my_count, sizeof(my_count));
  auto count_recvs =
      macoro::sync_wait(net->ExchangeAllFixed(count_bytes));

  std::vector<size_t> party_counts(world_size, 0);
  party_counts[rank] = my_count;
  for (size_t p = 0; p < world_size; ++p) {
    if (p == rank) continue;
    uint32_t c = 0;
    std::memcpy(&c, count_recvs[p].data(), sizeof(c));
    party_counts[p] = c;
  }

  for (size_t p = 0; p < world_size; ++p) {
    if (party_counts[p] == 0) {
      return output;
    }
  }

  // 3. Each party secret-shares its valid identifier hashes via SPDZ.
  std::vector<std::vector<SecretShare>> all_id_shares(world_size);
  for (size_t p = 0; p < world_size; ++p) {
    if (p == rank) {
      all_id_shares[p] = mpc.ShareValues(valid_fps, party_counts[p], p);
    } else {
      all_id_shares[p] = mpc.ShareValues({}, party_counts[p], p);
    }
  }

  // 4. Batched randomized equality test against Party 0's items:
  //    For every party p >= 1 and every (i, j), compute
  //      [w_{p,i,j}] = ([id_{0,i}] - [id_{p,j}]) * [r_{p,i,j}]
  //    in ONE batched MulBatch + OpenBatch!
  size_t n0 = party_counts[0];
  size_t total_pairs = 0;
  for (size_t p = 1; p < world_size; ++p) {
    total_pairs += n0 * party_counts[p];
  }

  auto rand_masks = mpc.RandomShares(total_pairs);
  std::vector<SecretShare> diffs;
  diffs.reserve(total_pairs);
  for (size_t p = 1; p < world_size; ++p) {
    for (size_t i = 0; i < n0; ++i) {
      for (size_t j = 0; j < party_counts[p]; ++j) {
        diffs.push_back(mpc.Sub(all_id_shares[0][i], all_id_shares[p][j]));
      }
    }
  }

  auto masked = mpc.MulBatch(diffs, rand_masks);
  auto opened_w = mpc.OpenBatch(masked);

  // 5. Identify indices i in Party 0's set that matched at least one item in
  //    every other party's set, then open ONLY the intersecting identifiers!
  std::vector<bool> in_all(n0, true);
  size_t offset = 0;
  for (size_t p = 1; p < world_size; ++p) {
    size_t np = party_counts[p];
    for (size_t i = 0; i < n0; ++i) {
      bool matched_p = false;
      for (size_t j = 0; j < np; ++j) {
        if (opened_w[offset + i * np + j].IsZero()) {
          matched_p = true;
        }
      }
      if (!matched_p) {
        in_all[i] = false;
      }
    }
    offset += n0 * np;
  }

  std::vector<SecretShare> intersect_shares;
  for (size_t i = 0; i < n0; ++i) {
    if (in_all[i]) {
      intersect_shares.push_back(all_id_shares[0][i]);
    }
  }

  if (!intersect_shares.empty()) {
    auto opened_ids = mpc.OpenBatch(intersect_shares);
    // Party 0 holds the mapping from id_fp -> string; broadcast matched strings
    // so all parties receive identical PiiOutput.intersection.
    std::string packed;
    if (rank == 0) {
      for (const auto& fp : opened_ids) {
        auto it = hex_to_id.find(fp.ToHex());
        if (it != hex_to_id.end()) {
          packed += it->second;
          packed.push_back('\n');
        }
      }
    }
    auto bcast = macoro::sync_wait(net->BroadcastVariable(
        0, std::span<const uint8_t>(
               reinterpret_cast<const uint8_t*>(packed.data()), packed.size())));
    std::string all_str(reinterpret_cast<const char*>(bcast.data()),
                        bcast.size());
    size_t start = 0;
    while (start < all_str.size()) {
      size_t end = all_str.find('\n', start);
      if (end == std::string::npos) break;
      if (end > start) {
        output.intersection.emplace_back(all_str.substr(start, end - start));
      }
      start = end + 1;
    }
  }

  return output;
}

}  // namespace oryxcpp
