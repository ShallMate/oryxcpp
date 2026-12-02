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

#include "oryxcpp/oryx_mpc.h"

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

void TestOryxFacade(PreprocMode mode, bool malicious, size_t world_size) {
  PairingGroup pg;
  Fp256 x = Fp256::FromU64(17);
  Fp256 y = Fp256::FromU64(29);
  EcPoint p = pg.G1MulBase(Fp256::FromU64(7));
  G2Point q = pg.G2MulBase(Fp256::FromU64(11));

  // Verify e(x*P, y*Q) == e(P, Q)^(x*y) via OryxMpcSystem!
  GtElement expected_pair = pg.Pairing(pg.G1Mul(p, x), pg.G2Mul(q, y));
  GtElement expected_pow = pg.GtPow(pg.Pairing(p, q),
                                    pg.ScalarField().Mul(x, y));
  Require(pg.GtEqual(expected_pair, expected_pow), "Plaintext sanity failed");

  auto nets = MpcNetwork::SetupLocalNetworks(world_size);
  auto t0 = std::chrono::high_resolution_clock::now();
  auto s0 = MpcNetwork::GetTotalStats(nets);

  std::vector<Fp256> out_xy(world_size);
  std::vector<GtElement> out_pair(world_size), out_pow(world_size);

  RunParties(world_size, [&](size_t i) {
    OryxMpcSystem oryx(nets[i], malicious, mode);

    auto sx = (i == 0) ? oryx.FpShare(x, 0) : oryx.FpShare(Fp256::Zero(), 0);
    auto sy = (i == 1) ? oryx.FpShare(y, 1) : oryx.FpShare(Fp256::Zero(), 1);
    auto sp = (i == 0) ? oryx.G1Share(p, 0)
                       : oryx.G1Share(pg.G1Infinity(), 0);
    auto sq = (i == 1) ? oryx.G2Share(q, 1)
                       : oryx.G2Share(pg.G2Infinity(), 1);

    auto sxy = oryx.FpMul(sx, sy);
    auto sxp = oryx.G1Mul(sx, sp);
    auto syq = oryx.G2Mul(sy, sq);
    auto spair = oryx.Pairing(sxp, syq);

    auto s_base_pair = oryx.PairingPublicG2(sp, q);
    auto spow = oryx.GTPow(s_base_pair, sxy);

    out_xy[i] = oryx.FpOpen(sxy);
    out_pair[i] = oryx.GTOpen(spair);
    out_pow[i] = oryx.GTOpen(spow);
  });

  auto s1 = MpcNetwork::GetTotalStats(nets);
  auto t1 = std::chrono::high_resolution_clock::now();

  for (size_t i = 0; i < world_size; ++i) {
    Require(out_xy[i] == Fp256::FromU64(17 * 29), "FpMul mismatch");
    Require(pg.GtEqual(out_pair[i], expected_pair), "Pairing mismatch");
    Require(pg.GtEqual(out_pow[i], expected_pow), "GTPow mismatch");
  }

  std::string mode_str =
      (mode == PreprocMode::LibOTe) ? "LibOTe " : "TrustedDealer ";
  PrintStats(s0, s1, t0, t1,
             std::string("OryxEndToEnd ") + mode_str +
                 (malicious ? "Malicious " : "SemiHonest ") +
                 std::to_string(world_size) + "P");
}

}  // namespace
}  // namespace oryxcpp

int main() {
  std::cout << "=== Oryx Unified MPC Tests ===" << std::endl;
  try {
    for (size_t world_size : {2, 3}) {
      for (bool mal : {false, true}) {
        oryxcpp::TestOryxFacade(oryxcpp::PreprocMode::LibOTe, mal, world_size);
        oryxcpp::TestOryxFacade(oryxcpp::PreprocMode::TrustedDealer, mal,
                                world_size);
      }
    }
    std::cout << "\n=== All Oryx Unified MPC Tests PASSED ===" << std::endl;
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Test FAILED: " << e.what() << std::endl;
    return 1;
  }
}
