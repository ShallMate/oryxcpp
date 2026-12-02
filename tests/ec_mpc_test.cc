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

#include <chrono>
#include <iostream>
#include <memory>
#include <vector>

#include "oryxcpp/net_channel.h"
#include "oryxcpp/relic_context.h"
#include "test_utils.h"

namespace oryxcpp {
namespace {

using testing::PrintStats;
using testing::Require;
using testing::RunParties;

void TestEcOperations(CurveType curve, bool malicious, size_t world_size) {
  std::string curve_name =
      (curve == CurveType::Secp256k1) ? "Secp256k1" : "BN_P254";
  EcGroup group(curve);

  Fp256 scalar_a = Fp256::FromU64(100);
  Fp256 scalar_b = Fp256::FromU64(200);
  Fp256 scalar_k = Fp256::FromU64(123);

  EcPoint point_a = group.MulBase(scalar_a);
  EcPoint point_b = group.MulBase(scalar_b);
  EcPoint expected_add = group.Add(point_a, point_b);
  EcPoint expected_sub = group.Sub(point_a, point_b);
  EcPoint expected_mul_pub = group.Mul(point_a, scalar_k);
  EcPoint expected_sec_pub = group.Mul(point_b, scalar_k);
  EcPoint expected_sec_sec = group.Mul(point_b, scalar_k);

  auto nets = MpcNetwork::SetupLocalNetworks(world_size);
  auto t0 = std::chrono::high_resolution_clock::now();
  auto s0 = MpcNetwork::GetTotalStats(nets);

  std::vector<EcPoint> out_rand(world_size), out_add(world_size),
      out_sub(world_size), out_mul_pub(world_size), out_sec_pub(world_size),
      out_sec_sec(world_size);

  RunParties(world_size, [&](size_t i) {
    EcMpcSystem ec(nets[i], curve, malicious);
    auto fp = ec.ScalarMpc();

    auto r = ec.RandomShare();
    auto sa = (i == 0) ? ec.ShareMyValue(point_a)
                       : ec.ShareValue(group.Infinity(), 0);
    auto sb = (i == 1) ? ec.ShareMyValue(point_b)
                       : ec.ShareValue(group.Infinity(), 1);
    auto sk = (i == 0) ? fp->ShareMyValue(scalar_k)
                       : fp->ShareValue(Fp256::Zero(), 0);

    auto sum = ec.Add(sa, sb);
    auto diff = ec.Sub(sa, sb);
    auto mul_pub = ec.MulScalar(scalar_k, sa);
    auto sec_pub = ec.MulSecretScalarPublicPoint(sk, point_b);
    auto sec_sec = ec.MulSecretScalar(sk, sb);

    std::array<EcPointShare, 6> batch{r, sum, diff, mul_pub, sec_pub, sec_sec};
    auto opened = ec.OpenBatch(batch);
    out_rand[i] = opened[0];
    out_add[i] = opened[1];
    out_sub[i] = opened[2];
    out_mul_pub[i] = opened[3];
    out_sec_pub[i] = opened[4];
    out_sec_sec[i] = opened[5];
  });

  auto s1 = MpcNetwork::GetTotalStats(nets);
  auto t1 = std::chrono::high_resolution_clock::now();

  for (size_t i = 0; i < world_size; ++i) {
    Require(group.Equal(out_rand[i], out_rand[0]), "RandomShare mismatch");
    Require(group.Equal(out_add[i], expected_add), "Add mismatch");
    Require(group.Equal(out_sub[i], expected_sub), "Sub mismatch");
    Require(group.Equal(out_mul_pub[i], expected_mul_pub),
            "MulScalar mismatch");
    Require(group.Equal(out_sec_pub[i], expected_sec_pub),
            "[k]*P mismatch");
    Require(group.Equal(out_sec_sec[i], expected_sec_sec),
            "[k]*[P] mismatch");
  }

  PrintStats(s0, s1, t0, t1,
             curve_name + " " + (malicious ? "Malicious " : "SemiHonest ") +
                 std::to_string(world_size) + "P");
}

void TestEcTamperDetection() {
  std::cout << "Testing EC Malicious MAC Tamper Detection..." << std::endl;
  auto nets = MpcNetwork::SetupLocalNetworks(2);
  EcGroup group(CurveType::BnP254);
  EcPoint secret_pt = group.MulBase(Fp256::FromU64(999));

  std::vector<bool> caught(2, false);
  RunParties(2, [&](size_t i) {
    EcMpcSystem ec(nets[i], CurveType::BnP254, true);
    auto s = (i == 0) ? ec.ShareMyValue(secret_pt)
                      : ec.ShareValue(group.Infinity(), 0);
    if (i == 1) {
      s.point_share = group.Add(s.point_share, group.Generator());
    }
    try {
      (void)ec.Open(s);
    } catch (const std::exception&) {
      caught[i] = true;
    }
  });

  Require(caught[0] && caught[1], "EC MAC tampering was NOT detected!");
  std::cout << "  EC Malicious MAC Tamper Detection PASSED\n";
}

}  // namespace
}  // namespace oryxcpp

int main() {
  std::cout << "=== EC Group MPC Tests (RELIC + libOTe + coproto) ==="
            << std::endl;
  try {
    for (oryxcpp::CurveType curve : {oryxcpp::CurveType::Secp256k1,
                                     oryxcpp::CurveType::BnP254}) {
      for (size_t world_size : {2, 3, 4}) {
        for (bool mal : {false, true}) {
          oryxcpp::TestEcOperations(curve, mal, world_size);
        }
      }
    }
    oryxcpp::TestEcTamperDetection();
    std::cout << "\n=== All EC Group MPC Tests PASSED ===" << std::endl;
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Test FAILED: " << e.what() << std::endl;
    return 1;
  }
}
