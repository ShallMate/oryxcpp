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

#include <chrono>
#include <iostream>
#include <vector>

#include "oryxcpp/net_channel.h"
#include "test_utils.h"

namespace oryxcpp {
namespace {

using testing::PrintStats;
using testing::Require;
using testing::RunParties;

void TestPairingSuite(bool malicious, size_t world_size) {
  PairingGroup pg;
  Fp256 sk_val = Fp256::FromU64(123);
  Fp256 p_val = Fp256::FromU64(100);
  Fp256 q_val = Fp256::FromU64(456);
  Fp256 pub_exp = Fp256::FromU64(5);

  EcPoint p1 = pg.G1MulBase(p_val);
  EcPoint p2 = pg.G1MulBase(Fp256::FromU64(200));
  G2Point q1 = pg.G2MulBase(q_val);
  G2Point q2 = pg.G2MulBase(Fp256::FromU64(200));
  GtElement g1_gt = pg.Pairing(p1, q1);
  GtElement g2_gt = pg.Pairing(p2, q2);

  EcPoint exp_g1_add = pg.G1Add(p1, p2);
  EcPoint exp_g1_sec = pg.G1Mul(p1, sk_val);
  G2Point exp_g2_add = pg.G2Add(q1, q2);
  G2Point exp_g2_sec = pg.G2Mul(q1, sk_val);
  GtElement exp_gt_mul = pg.GtMul(g1_gt, g2_gt);
  GtElement exp_gt_div = pg.GtDiv(g1_gt, g2_gt);
  GtElement exp_gt_pow = pg.GtPow(g1_gt, pub_exp);
  GtElement exp_gt_sec = pg.GtPow(g1_gt, sk_val);
  GtElement exp_pair = pg.Pairing(p1, q1);

  auto nets = MpcNetwork::SetupLocalNetworks(world_size);
  auto t0 = std::chrono::high_resolution_clock::now();
  auto s0 = MpcNetwork::GetTotalStats(nets);

  std::vector<EcPoint> res_g1_add(world_size), res_g1_sec(world_size);
  std::vector<G2Point> res_g2_add(world_size), res_g2_sec(world_size);
  std::vector<GtElement> res_gt_mul(world_size), res_gt_div(world_size),
      res_gt_pow(world_size), res_gt_sec_pub(world_size),
      res_gt_sec_sec(world_size), res_pair1(world_size), res_pair2(world_size),
      res_pair3(world_size);

  RunParties(world_size, [&](size_t i) {
    PairingMpcSystem mpc(nets[i], malicious);
    auto fp = mpc.ScalarMpc();

    auto sk = (i == 0) ? fp->ShareMyValue(sk_val)
                       : fp->ShareValue(Fp256::Zero(), 0);
    auto sp1 = (i == 0) ? mpc.ShareMyValueG1(p1)
                        : mpc.ShareValueG1(pg.G1Infinity(), 0);
    auto sp2 = (i == 1) ? mpc.ShareMyValueG1(p2)
                        : mpc.ShareValueG1(pg.G1Infinity(), 1);
    auto sq1 = (i == 1) ? mpc.ShareMyValueG2(q1)
                        : mpc.ShareValueG2(pg.G2Infinity(), 1);
    auto sq2 = (i == 0) ? mpc.ShareMyValueG2(q2)
                        : mpc.ShareValueG2(pg.G2Infinity(), 0);
    auto sg1 = (i == 0) ? mpc.ShareMyValueGT(g1_gt)
                        : mpc.ShareValueGT(pg.GtIdentity(), 0);
    auto sg2 = (i == 1) ? mpc.ShareMyValueGT(g2_gt)
                        : mpc.ShareValueGT(pg.GtIdentity(), 1);

    // G1 & G2
    auto g1_add = mpc.AddG1(sp1, sp2);
    auto g1_sec = mpc.MulSecretScalarG1(sk, sp1);
    auto g2_add = mpc.AddG2(sq1, sq2);
    auto g2_sec = mpc.MulSecretScalarG2(sk, sq1);

    // GT
    auto gt_mul = mpc.MulGT(sg1, sg2);
    auto gt_div = mpc.DivGT(sg1, sg2);
    auto gt_pow = mpc.PowGT(pub_exp, sg1);
    auto gt_sec_pub = mpc.MulSecretScalarPublicElementGT(sk, g1_gt);
    auto gt_sec_sec = mpc.MulSecretScalarGT(sk, sg1);

    // Pairings: SecPair1 e([P], Q), SecPair2 e(P, [Q]), SecPair3 e([P], [Q])
    auto pair1 = mpc.PairingSecretG1(sp1, q1);
    auto pair2 = mpc.PairingSecretG2(p1, sq1);
    auto pair3 = mpc.PairingSecret(sp1, sq1);

    res_g1_add[i] = mpc.OpenG1(g1_add);
    res_g1_sec[i] = mpc.OpenG1(g1_sec);
    std::array<G2PointShare, 2> g2_batch{g2_add, g2_sec};
    auto g2_opened = macoro::sync_wait(mpc.AsyncOpenBatchG2(g2_batch));
    res_g2_add[i] = g2_opened[0];
    res_g2_sec[i] = g2_opened[1];
    std::array<GtElementShare, 8> gt_batch{
        gt_mul, gt_div, gt_pow, gt_sec_pub, gt_sec_sec, pair1, pair2, pair3};
    auto gt_opened = macoro::sync_wait(mpc.AsyncOpenBatchGT(gt_batch));
    res_gt_mul[i] = gt_opened[0];
    res_gt_div[i] = gt_opened[1];
    res_gt_pow[i] = gt_opened[2];
    res_gt_sec_pub[i] = gt_opened[3];
    res_gt_sec_sec[i] = gt_opened[4];
    res_pair1[i] = gt_opened[5];
    res_pair2[i] = gt_opened[6];
    res_pair3[i] = gt_opened[7];
  });

  auto s1 = MpcNetwork::GetTotalStats(nets);
  auto t1 = std::chrono::high_resolution_clock::now();

  for (size_t i = 0; i < world_size; ++i) {
    Require(pg.G1Equal(res_g1_add[i], exp_g1_add), "G1 Add mismatch");
    Require(pg.G1Equal(res_g1_sec[i], exp_g1_sec), "G1 [k]*[P] mismatch");
    Require(pg.G2Equal(res_g2_add[i], exp_g2_add), "G2 Add mismatch");
    Require(pg.G2Equal(res_g2_sec[i], exp_g2_sec), "G2 [k]*[Q] mismatch");
    Require(pg.GtEqual(res_gt_mul[i], exp_gt_mul), "GT Mul mismatch");
    Require(pg.GtEqual(res_gt_div[i], exp_gt_div), "GT Div mismatch");
    Require(pg.GtEqual(res_gt_pow[i], exp_gt_pow), "GT Pow mismatch");
    Require(pg.GtEqual(res_gt_sec_pub[i], exp_gt_sec), "GT [k]*g mismatch");
    Require(pg.GtEqual(res_gt_sec_sec[i], exp_gt_sec), "GT [g]^[k] mismatch");
    Require(pg.GtEqual(res_pair1[i], exp_pair), "SecPair1 mismatch");
    Require(pg.GtEqual(res_pair2[i], exp_pair), "SecPair2 mismatch");
    Require(pg.GtEqual(res_pair3[i], exp_pair), "SecPair3 mismatch");
  }

  PrintStats(s0, s1, t0, t1,
             std::string("PairingFullSuite ") +
                 (malicious ? "Malicious " : "SemiHonest ") +
                 std::to_string(world_size) + "P");
}

void TestGtAndG2TamperDetection() {
  std::cout << "Testing G2 & GT Malicious MAC Tamper Detection..." << std::endl;
  PairingGroup pg;
  {
    auto nets = MpcNetwork::SetupLocalNetworks(2);
    std::vector<bool> caught(2, false);
    RunParties(2, [&](size_t i) {
      PairingMpcSystem mpc(nets[i], true);
      auto sq = (i == 0) ? mpc.ShareMyValueG2(pg.G2Generator())
                         : mpc.ShareValueG2(pg.G2Infinity(), 0);
      if (i == 1) {
        sq.point_share = pg.G2Add(sq.point_share, pg.G2Generator());
      }
      try {
        (void)mpc.OpenG2(sq);
      } catch (const std::exception&) {
        caught[i] = true;
      }
    });
    Require(caught[0] && caught[1], "G2 MAC tampering was NOT detected!");
  }
  {
    auto nets = MpcNetwork::SetupLocalNetworks(2);
    std::vector<bool> caught(2, false);
    RunParties(2, [&](size_t i) {
      PairingMpcSystem mpc(nets[i], true);
      auto sg = (i == 0) ? mpc.ShareMyValueGT(pg.GtGenerator())
                         : mpc.ShareValueGT(pg.GtIdentity(), 0);
      if (i == 1) {
        sg.element_share = pg.GtMul(sg.element_share, pg.GtGenerator());
      }
      try {
        (void)mpc.OpenGT(sg);
      } catch (const std::exception&) {
        caught[i] = true;
      }
    });
    Require(caught[0] && caught[1], "GT MAC tampering was NOT detected!");
  }
  std::cout << "  G2 & GT Malicious MAC Tamper Detection PASSED\n";
}

}  // namespace
}  // namespace oryxcpp

int main() {
  std::cout << "=== Pairing MPC Tests (BN_P254 + libOTe + coproto) ==="
            << std::endl;
  try {
    for (size_t world_size : {2, 3, 4}) {
      for (bool mal : {false, true}) {
        oryxcpp::TestPairingSuite(mal, world_size);
      }
    }
    oryxcpp::TestGtAndG2TamperDetection();
    std::cout << "\n=== All Pairing MPC Tests PASSED ===" << std::endl;
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Test FAILED: " << e.what() << std::endl;
    return 1;
  }
}
