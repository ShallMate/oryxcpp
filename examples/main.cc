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

#include <algorithm>
#include <future>
#include <iostream>
#include <stdexcept>
#include <vector>

#include "oryxcpp/net_channel.h"
#include "oryxcpp/pii.h"

int main() {
  std::cout << "=== Privacy-Preserving PII Demo (libOTe + coproto) ==="
            << std::endl;

  // 1. Two-Party PII Demo (including an invalid signature that must be excluded)
  {
    auto nets = oryxcpp::MpcNetwork::SetupLocalNetworks(2);

    std::vector<oryxcpp::PiiInput> party0_inputs = {
        {"alice@example.com", "claim1",
         oryxcpp::GenerateDemoSignature("alice@example.com", "claim1")},
        {"bob@example.com", "claim2",
         oryxcpp::GenerateDemoSignature("bob@example.com", "claim2")},
        {"charlie@example.com", "claim3",
         oryxcpp::GenerateDemoSignature("charlie@example.com", "claim3")},
        {"forged@example.com", "claimX", {0xde, 0xad, 0xbe, 0xef}},
    };

    std::vector<oryxcpp::PiiInput> party1_inputs = {
        {"bob@example.com", "claim2",
         oryxcpp::GenerateDemoSignature("bob@example.com", "claim2")},
        {"charlie@example.com", "claim3",
         oryxcpp::GenerateDemoSignature("charlie@example.com", "claim3")},
        {"david@example.com", "claim4",
         oryxcpp::GenerateDemoSignature("david@example.com", "claim4")},
        {"forged@example.com", "claimX",
         oryxcpp::GenerateDemoSignature("forged@example.com", "claimX")},
    };

    auto f0 = std::async(std::launch::async, [&]() {
      return oryxcpp::Pii2Party(nets[0], party0_inputs, true);
    });
    auto f1 = std::async(std::launch::async, [&]() {
      return oryxcpp::Pii2Party(nets[1], party1_inputs, true);
    });

    auto r0 = f0.get();
    auto r1 = f1.get();

    std::sort(r0.intersection.begin(), r0.intersection.end());
    std::sort(r1.intersection.begin(), r1.intersection.end());
    std::vector<std::string> expected{"bob@example.com", "charlie@example.com"};
    if (r0.intersection != expected || r1.intersection != expected) {
      std::cerr << "2-Party PII mismatch!\n";
      return 1;
    }

    auto stats = oryxcpp::MpcNetwork::GetTotalStats(nets);
    std::cout << "2-Party PII Intersection (" << r0.intersection.size()
              << " items): ";
    for (const auto& id : r0.intersection) std::cout << id << " ";
    std::cout << "| Total Comm: " << stats.sent_bytes << " B\n";
  }

  // 2. Three-Party PII Demo
  {
    auto nets = oryxcpp::MpcNetwork::SetupLocalNetworks(3);
    auto make_item = [](const std::string& id, const std::string& msg) {
      return oryxcpp::PiiInput{id, msg,
                               oryxcpp::GenerateDemoSignature(id, msg)};
    };

    std::vector<std::vector<oryxcpp::PiiInput>> inputs = {
        {make_item("alice@example.com", "m1"),
         make_item("bob@example.com", "m2"),
         make_item("charlie@example.com", "m3")},
        {make_item("bob@example.com", "m2"),
         make_item("charlie@example.com", "m3"),
         make_item("eve@example.com", "m5")},
        {make_item("bob@example.com", "m2"),
         make_item("frank@example.com", "m6")},
    };

    std::vector<std::future<oryxcpp::PiiOutput>> futs;
    for (size_t i = 0; i < 3; ++i) {
      futs.push_back(std::async(std::launch::async, [&, i]() {
        return oryxcpp::PiiMultiParty(nets[i], inputs[i], true);
      }));
    }
    std::vector<oryxcpp::PiiOutput> outs;
    for (auto& f : futs) outs.push_back(f.get());

    std::vector<std::string> expected{"bob@example.com"};
    for (size_t i = 0; i < 3; ++i) {
      if (outs[i].intersection != expected) {
        std::cerr << "3-Party PII mismatch on party " << i << "\n";
        return 1;
      }
    }

    auto stats = oryxcpp::MpcNetwork::GetTotalStats(nets);
    std::cout << "3-Party PII Intersection (" << outs[0].intersection.size()
              << " item): " << outs[0].intersection[0]
              << " | Total Comm: " << stats.sent_bytes << " B\n";
  }

  std::cout << "PII demo completed successfully!" << std::endl;
  return 0;
}
