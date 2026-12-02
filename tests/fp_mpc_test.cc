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

#include "oryxcpp/spdz_mpc.h"

#include <chrono>
#include <iostream>
#include <memory>
#include <vector>

#include "oryxcpp/fp256.h"
#include "oryxcpp/net_channel.h"
#include "test_utils.h"

namespace oryxcpp {
namespace {

using testing::PrintStats;
using testing::Require;
using testing::RunParties;

void TestFp256FieldArithmetic() {
  std::cout << "Testing Fp256 & PrimeField arithmetic..." << std::endl;
  const PrimeField& f = PrimeField::Default256();
  Fp256 a = Fp256::FromDec("123456789012345678901234567890");
  Fp256 b = Fp256::FromDec("987654321098765432109876543210");
  Fp256 sum = f.Add(a, b);
  Require(f.Sub(sum, b) == a, "Add/Sub roundtrip failed");

  Fp256 inv_a = f.Inv(a);
  Require(f.Mul(a, inv_a) == Fp256::One(), "Multiplicative inverse failed");

  Fp256 pow2 = f.Pow(Fp256::FromU64(2), Fp256::FromU64(255));
  Require(pow2 == f.PowerOfTwo(255), "Pow(2, 255) != PowerOfTwo(255)");

  Require(Fp256::FromHex(a.ToHex()) == a, "Hex roundtrip failed");
  Require(Fp256::FromDec(a.ToDec()) == a, "Dec roundtrip failed");
  std::cout << "  Fp256 & PrimeField arithmetic PASSED\n";
}

void TestSimdAvx512FieldKernels() {
  std::cout << "Testing AVX-512 IFMA & VAES batch field kernels..." << std::endl;
  const PrimeField bn254_r(Fp256::FromHex(
      "0x2523648240000001BA344D8000000007FF9F800000000010A10000000000000D"));
  std::array<const PrimeField*, 2> fields{&PrimeField::Default256(), &bn254_r};

  oc::PRNG prng(oc::block(0x12345678ULL, 0x9ABCDEF0ULL));
  constexpr size_t kN = 37;  // exercises 8-wide AVX-512 + scalar tail
  for (const PrimeField* pf : fields) {
    const PrimeField& f = *pf;
    std::vector<Fp256> a(kN), b(kN), out(kN);
    std::vector<oc::block> blks(kN);
    std::vector<std::array<oc::block, 2>> pairs(kN);
    for (size_t i = 0; i < kN; ++i) {
      a[i] = f.Random(prng);
      b[i] = f.Random(prng);
      blks[i] = prng.get<oc::block>();
      pairs[i][0] = prng.get<oc::block>();
      pairs[i][1] = prng.get<oc::block>();
    }
    a[0] = Fp256::Zero();
    b[0] = Fp256::Zero();
    a[1] = f.Sub(f.Modulus(), Fp256::One());
    b[1] = f.Sub(f.Modulus(), Fp256::One());
    Fp256 cnst = f.Random(prng);

    f.AddBatch(a, b, out);
    for (size_t i = 0; i < kN; ++i) Require(out[i] == f.Add(a[i], b[i]), "AddBatch mismatch");

    f.SubBatch(a, b, out);
    for (size_t i = 0; i < kN; ++i) Require(out[i] == f.Sub(a[i], b[i]), "SubBatch mismatch");

    f.NegBatch(a, out);
    for (size_t i = 0; i < kN; ++i) Require(out[i] == f.Neg(a[i]), "NegBatch mismatch");

    f.MulBatch(a, b, out);
    for (size_t i = 0; i < kN; ++i) Require(out[i] == f.Mul(a[i], b[i]), "MulBatch mismatch");

    f.MulConstBatch(a, cnst, out);
    for (size_t i = 0; i < kN; ++i) Require(out[i] == f.Mul(a[i], cnst), "MulConstBatch mismatch");

    Fp256 ip = f.InnerProduct(a, b);
    Fp256 ip_ref = Fp256::Zero();
    for (size_t i = 0; i < kN; ++i) ip_ref = f.Add(ip_ref, f.Mul(a[i], b[i]));
    Require(ip == ip_ref, "InnerProduct mismatch");

    Fp256 sum_v = f.Sum(a);
    Fp256 sum_ref = Fp256::Zero();
    for (size_t i = 0; i < kN; ++i) sum_ref = f.Add(sum_ref, a[i]);
    Require(sum_v == sum_ref, "Sum mismatch");

    std::array<uint8_t, 16> mask_bytes{};
    prng.get(mask_bytes.data(), mask_bytes.size());
    for (size_t bit_off : {size_t(0), size_t(6), size_t(13)}) {
      Fp256 sm = f.SumMaskedAdd(a, b, mask_bytes.data(), bit_off, 128);
      Fp256 sm_ref = Fp256::Zero();
      for (size_t i = 0; i < kN; ++i) {
        size_t idx = bit_off + i;
        bool bit = ((mask_bytes[idx >> 3] >> (idx & 7)) & 1U) != 0;
        sm_ref = f.Add(sm_ref, bit ? f.Add(a[i], b[i]) : a[i]);
      }
      Require(sm == sm_ref, "SumMaskedAdd mismatch");
    }

    std::vector<uint64_t> wide(kN * 8);
    prng.get(wide.data(), wide.size());
    f.Reduce512Batch(wide.data(), kN, out.data());
    for (size_t i = 0; i < kN; ++i) {
      std::array<uint64_t, 8> w{};
      std::memcpy(w.data(), wide.data() + i * 8, 64);
      Require(out[i] == f.Reduce512(w), "Reduce512Batch mismatch");
    }

    f.ExpandBlocksToFpBatch(blks.data(), kN, out.data());
    for (size_t i = 0; i < kN; ++i) {
      std::array<oc::block, 4> tmp;
      oc::mAesFixedKey.ecbEncCounterMode(blks[i], tmp);
      std::array<uint64_t, 8> w{};
      std::memcpy(w.data(), tmp.data(), 64);
      Require(out[i] == f.Reduce512(w), "ExpandBlocksToFpBatch mismatch");
    }

    std::vector<Fp256> o0(kN), o1(kN);
    f.ExpandBlockPairsToFpBatch(pairs.data(), kN, o0.data(), o1.data());
    for (size_t i = 0; i < kN; ++i) {
      std::array<oc::block, 4> tmp;
      std::array<uint64_t, 8> w{};
      oc::mAesFixedKey.ecbEncCounterMode(pairs[i][0], tmp);
      std::memcpy(w.data(), tmp.data(), 64);
      Require(o0[i] == f.Reduce512(w), "ExpandBlockPairsToFpBatch[0] mismatch");
      oc::mAesFixedKey.ecbEncCounterMode(pairs[i][1], tmp);
      std::memcpy(w.data(), tmp.data(), 64);
      Require(o1[i] == f.Reduce512(w), "ExpandBlockPairsToFpBatch[1] mismatch");
    }
  }

  // Microbenchmark: Scalar vs AVX-512 IFMA + VAES on 16384 elements (~64 Beaver triples)
  constexpr size_t kBench = 16384;
  const PrimeField& f = PrimeField::Default256();
  std::vector<Fp256> va(kBench), vb(kBench), vc(kBench), vd(kBench);
  std::vector<std::array<oc::block, 2>> bpairs(kBench);
  for (size_t i = 0; i < kBench; ++i) {
    va[i] = f.Random(prng);
    vb[i] = f.Random(prng);
    bpairs[i][0] = prng.get<oc::block>();
    bpairs[i][1] = prng.get<oc::block>();
  }

  auto t_m0 = std::chrono::high_resolution_clock::now();
  for (size_t i = 0; i < kBench; ++i) vc[i] = f.Mul(va[i], vb[i]);
  auto t_m1 = std::chrono::high_resolution_clock::now();
  f.MulBatch(va, vb, vd);
  auto t_m2 = std::chrono::high_resolution_clock::now();

  auto t_e0 = std::chrono::high_resolution_clock::now();
  for (size_t i = 0; i < kBench; ++i) {
    std::array<oc::block, 4> tmp;
    std::array<uint64_t, 8> w{};
    oc::mAesFixedKey.ecbEncCounterMode(bpairs[i][0], tmp);
    std::memcpy(w.data(), tmp.data(), 64);
    vc[i] = f.Reduce512(w);
    oc::mAesFixedKey.ecbEncCounterMode(bpairs[i][1], tmp);
    std::memcpy(w.data(), tmp.data(), 64);
    vd[i] = f.Reduce512(w);
  }
  auto t_e1 = std::chrono::high_resolution_clock::now();
  f.ExpandBlockPairsToFpBatch(bpairs.data(), kBench, vc.data(), vd.data());
  auto t_e2 = std::chrono::high_resolution_clock::now();

  double scalar_mul_us = std::chrono::duration<double, std::micro>(t_m1 - t_m0).count();
  double avx512_mul_us = std::chrono::duration<double, std::micro>(t_m2 - t_m1).count();
  double scalar_exp_us = std::chrono::duration<double, std::micro>(t_e1 - t_e0).count();
  double vaes_exp_us = std::chrono::duration<double, std::micro>(t_e2 - t_e1).count();
  std::cout << "  [Bench 16384 Fp256 Mul] Scalar: " << scalar_mul_us
            << " us vs AVX512-IFMA: " << avx512_mul_us << " us ("
            << (scalar_mul_us / avx512_mul_us) << "x)\n";
  std::cout << "  [Bench 16384 OT Expand] Scalar: " << scalar_exp_us
            << " us vs VAES+IFMA: " << vaes_exp_us << " us ("
            << (scalar_exp_us / vaes_exp_us) << "x)\n";
  std::cout << "  AVX-512 IFMA & VAES kernels PASSED\n";
}

void TestRandomShare(bool malicious, size_t world_size) {
  auto nets = MpcNetwork::SetupLocalNetworks(world_size);
  std::vector<std::unique_ptr<SpdzMpcSystem>> mpcs(world_size);
  auto t0 = std::chrono::high_resolution_clock::now();
  auto s0 = MpcNetwork::GetTotalStats(nets);

  std::vector<Fp256> opened(world_size);
  RunParties(world_size, [&](size_t i) {
    mpcs[i] = std::make_unique<SpdzMpcSystem>(nets[i], malicious);
    auto r = mpcs[i]->RandomShare();
    opened[i] = mpcs[i]->Open(r);
  });

  auto s1 = MpcNetwork::GetTotalStats(nets);
  auto t1 = std::chrono::high_resolution_clock::now();

  for (size_t i = 1; i < world_size; ++i) {
    Require(opened[i] == opened[0], "RandomShare: parties disagree");
  }
  PrintStats(s0, s1, t0, t1,
             std::string("RandomShare ") +
                 (malicious ? "Malicious " : "SemiHonest ") +
                 std::to_string(world_size) + "P");
}

void TestArithmeticOps(bool malicious, size_t world_size) {
  auto nets = MpcNetwork::SetupLocalNetworks(world_size);
  auto t0 = std::chrono::high_resolution_clock::now();
  auto s0 = MpcNetwork::GetTotalStats(nets);

  Fp256 a = Fp256::FromDec("100");
  Fp256 b = Fp256::FromDec("200");
  Fp256 k = Fp256::FromDec("5");
  Fp256 c = Fp256::FromDec("42");

  std::vector<Fp256> res_add(world_size), res_sub(world_size),
      res_plain(world_size), res_mul(world_size);

  RunParties(world_size, [&](size_t i) {
    SpdzMpcSystem mpc(nets[i], malicious);
    SecretShare sa =
        (i == 0) ? mpc.ShareMyValue(a) : mpc.ShareValue(Fp256::Zero(), 0);
    SecretShare sb =
        (i == 1) ? mpc.ShareMyValue(b) : mpc.ShareValue(Fp256::Zero(), 1);

    SecretShare sum = mpc.Add(sa, sb);
    SecretShare diff = mpc.Sub(sb, sa);
    SecretShare scaled = mpc.AddPlain(mpc.MulPlain(sa, k), c);
    SecretShare prod = mpc.Mul(sa, sb);

    std::array<SecretShare, 4> batch{sum, diff, scaled, prod};
    auto opened = mpc.OpenBatch(batch);
    res_add[i] = opened[0];
    res_sub[i] = opened[1];
    res_plain[i] = opened[2];
    res_mul[i] = opened[3];
  });

  auto s1 = MpcNetwork::GetTotalStats(nets);
  auto t1 = std::chrono::high_resolution_clock::now();

  for (size_t i = 0; i < world_size; ++i) {
    Require(res_add[i] == Fp256::FromU64(300), "Add != 300");
    Require(res_sub[i] == Fp256::FromU64(100), "Sub != 100");
    Require(res_plain[i] == Fp256::FromU64(542), "MulPlain+AddPlain != 542");
    Require(res_mul[i] == Fp256::FromU64(20000), "Mul != 20000");
  }

  PrintStats(s0, s1, t0, t1,
             std::string("FpOps(Add/Sub/MulPlain/Mul) ") +
                 (malicious ? "Malicious " : "SemiHonest ") +
                 std::to_string(world_size) + "P");
}

void TestMulBatch(bool malicious, size_t world_size) {
  auto nets = MpcNetwork::SetupLocalNetworks(world_size);
  constexpr size_t kBatch = 32;
  std::vector<Fp256> lhs(kBatch), rhs(kBatch);
  for (size_t idx = 0; idx < kBatch; ++idx) {
    lhs[idx] = Fp256::FromU64(idx + 3);
    rhs[idx] = Fp256::FromU64(idx * 7 + 11);
  }

  auto t0 = std::chrono::high_resolution_clock::now();
  auto s0 = MpcNetwork::GetTotalStats(nets);

  std::vector<std::vector<Fp256>> results(world_size);
  RunParties(world_size, [&](size_t i) {
    SpdzMpcSystem mpc(nets[i], malicious);
    auto sa = (i == 0) ? mpc.ShareValues(lhs, kBatch, 0)
                       : mpc.ShareValues({}, kBatch, 0);
    auto sb = (i == 1) ? mpc.ShareValues(rhs, kBatch, 1)
                       : mpc.ShareValues({}, kBatch, 1);
    auto prod = mpc.MulBatch(sa, sb);
    results[i] = mpc.OpenBatch(prod);
  });

  auto s1 = MpcNetwork::GetTotalStats(nets);
  auto t1 = std::chrono::high_resolution_clock::now();

  for (size_t i = 0; i < world_size; ++i) {
    for (size_t idx = 0; idx < kBatch; ++idx) {
      Fp256 expected = Fp256::FromU64((idx + 3) * (idx * 7 + 11));
      Require(results[i][idx] == expected, "MulBatch mismatch");
    }
  }
  PrintStats(s0, s1, t0, t1,
             std::string("MulBatch(32) ") +
                 (malicious ? "Malicious " : "SemiHonest ") +
                 std::to_string(world_size) + "P");
}

void TestMaliciousTamperDetection() {
  std::cout << "Testing Malicious MAC Tamper Detection..." << std::endl;
  auto nets = MpcNetwork::SetupLocalNetworks(2);
  std::vector<bool> caught(2, false);

  RunParties(2, [&](size_t i) {
    SpdzMpcSystem mpc(nets[i], true);
    SecretShare s = (i == 0) ? mpc.ShareMyValue(Fp256::FromU64(12345))
                             : mpc.ShareValue(Fp256::Zero(), 0);
    // Party 1 tampers with its share!
    if (i == 1) {
      s.value_share = mpc.Field().Add(s.value_share, Fp256::One());
    }
    try {
      (void)mpc.Open(s);
    } catch (const std::exception&) {
      caught[i] = true;
    }
  });

  Require(caught[0] && caught[1],
          "Malicious tampering was NOT detected by SPDZ MAC check!");
  std::cout << "  Malicious MAC Tamper Detection PASSED\n";
}

}  // namespace
}  // namespace oryxcpp

int main() {
  std::cout << "=== Fp SPDZ MPC Tests (libOTe + coproto) ===" << std::endl;
  try {
    oryxcpp::TestFp256FieldArithmetic();
    oryxcpp::TestSimdAvx512FieldKernels();
    for (size_t world_size : {2, 3, 4}) {
      std::cout << "\n--- " << world_size << " parties ---\n";
      for (bool mal : {false, true}) {
        oryxcpp::TestRandomShare(mal, world_size);
        oryxcpp::TestArithmeticOps(mal, world_size);
        oryxcpp::TestMulBatch(mal, world_size);
      }
    }
    std::cout << "\n";
    oryxcpp::TestMaliciousTamperDetection();
    std::cout << "\n=== All Fp MPC Tests PASSED ===" << std::endl;
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Test FAILED: " << e.what() << std::endl;
    return 1;
  }
}
