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

#include "oryxcpp/fp256.h"

#include <cryptoTools/Crypto/RandomOracle.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#include <x86intrin.h>
#endif

#include <algorithm>
#include <bit>
#include <ostream>
#include <stdexcept>

namespace oryxcpp {

namespace {

thread_local const PrimeField* g_active_prime_field = nullptr;

inline bool AddWithCarry(uint64_t a, uint64_t b, uint64_t& carry,
                         uint64_t& out) {
#if defined(__ADX__) || defined(__x86_64__)
  unsigned long long tmp = 0;
  carry = _addcarry_u64(static_cast<unsigned char>(carry), a, b, &tmp);
  out = static_cast<uint64_t>(tmp);
  return carry != 0;
#else
  __uint128_t sum = static_cast<__uint128_t>(a) + b + carry;
  out = static_cast<uint64_t>(sum);
  carry = static_cast<uint64_t>(sum >> 64);
  return carry != 0;
#endif
}

inline Fp256 SubRaw(const Fp256& a, const Fp256& b, uint64_t& borrow_out) {
  Fp256 res;
#if defined(__x86_64__)
  unsigned long long d0, d1, d2, d3;
  unsigned char br = 0;
  br = _subborrow_u64(br, a.limbs[0], b.limbs[0], &d0);
  br = _subborrow_u64(br, a.limbs[1], b.limbs[1], &d1);
  br = _subborrow_u64(br, a.limbs[2], b.limbs[2], &d2);
  br = _subborrow_u64(br, a.limbs[3], b.limbs[3], &d3);
  res.limbs[0] = static_cast<uint64_t>(d0);
  res.limbs[1] = static_cast<uint64_t>(d1);
  res.limbs[2] = static_cast<uint64_t>(d2);
  res.limbs[3] = static_cast<uint64_t>(d3);
  borrow_out = br;
#else
  uint64_t borrow = 0;
  for (size_t i = 0; i < 4; ++i) {
    __uint128_t lhs = a.limbs[i];
    __uint128_t rhs = static_cast<__uint128_t>(b.limbs[i]) + borrow;
    if (lhs >= rhs) {
      res.limbs[i] = static_cast<uint64_t>(lhs - rhs);
      borrow = 0;
    } else {
      res.limbs[i] = static_cast<uint64_t>((__uint128_t(1) << 64) + lhs - rhs);
      borrow = 1;
    }
  }
  borrow_out = borrow;
#endif
  return res;
}

inline Fp256 AddRaw(const Fp256& a, const Fp256& b, uint64_t& carry_out) {
  Fp256 res;
#if defined(__x86_64__)
  unsigned long long s0, s1, s2, s3;
  unsigned char c = 0;
  c = _addcarry_u64(c, a.limbs[0], b.limbs[0], &s0);
  c = _addcarry_u64(c, a.limbs[1], b.limbs[1], &s1);
  c = _addcarry_u64(c, a.limbs[2], b.limbs[2], &s2);
  c = _addcarry_u64(c, a.limbs[3], b.limbs[3], &s3);
  res.limbs[0] = static_cast<uint64_t>(s0);
  res.limbs[1] = static_cast<uint64_t>(s1);
  res.limbs[2] = static_cast<uint64_t>(s2);
  res.limbs[3] = static_cast<uint64_t>(s3);
  carry_out = c;
#else
  uint64_t carry = 0;
  for (size_t i = 0; i < 4; ++i) {
    AddWithCarry(a.limbs[i], b.limbs[i], carry, res.limbs[i]);
  }
  carry_out = carry;
#endif
  return res;
}

constexpr uint64_t kMask52 = (1ULL << 52) - 1ULL;

inline std::array<uint64_t, 5> To5x52(const Fp256& x) {
  return {{
      x.limbs[0] & kMask52,
      ((x.limbs[0] >> 52) | (x.limbs[1] << 12)) & kMask52,
      ((x.limbs[1] >> 40) | (x.limbs[2] << 24)) & kMask52,
      ((x.limbs[2] >> 28) | (x.limbs[3] << 36)) & kMask52,
      (x.limbs[3] >> 16) & kMask52,
  }};
}

#if defined(__AVX512F__) && defined(__AVX512IFMA__)

struct Fp52x8 {
  __m512i l[5];
};

OC_FORCEINLINE void Load4x64SoA8(const Fp256* ptr, __m512i& x0, __m512i& x1,
                                 __m512i& x2, __m512i& x3) {
  const __m512i z0 = _mm512_loadu_si512(reinterpret_cast<const void*>(ptr + 0));
  const __m512i z1 = _mm512_loadu_si512(reinterpret_cast<const void*>(ptr + 2));
  const __m512i z2 = _mm512_loadu_si512(reinterpret_cast<const void*>(ptr + 4));
  const __m512i z3 = _mm512_loadu_si512(reinterpret_cast<const void*>(ptr + 6));

  const __m512i idx01 = _mm512_set_epi64(13, 9, 5, 1, 12, 8, 4, 0);
  const __m512i idx23 = _mm512_set_epi64(15, 11, 7, 3, 14, 10, 6, 2);

  const __m512i p01_lo = _mm512_permutex2var_epi64(z0, idx01, z1);
  const __m512i p23_lo = _mm512_permutex2var_epi64(z0, idx23, z1);
  const __m512i p01_hi = _mm512_permutex2var_epi64(z2, idx01, z3);
  const __m512i p23_hi = _mm512_permutex2var_epi64(z2, idx23, z3);

  x0 = _mm512_shuffle_i64x2(p01_lo, p01_hi, 0x44);
  x1 = _mm512_shuffle_i64x2(p01_lo, p01_hi, 0xEE);
  x2 = _mm512_shuffle_i64x2(p23_lo, p23_hi, 0x44);
  x3 = _mm512_shuffle_i64x2(p23_lo, p23_hi, 0xEE);
}

OC_FORCEINLINE void Store4x64SoA8(__m512i x0, __m512i x1, __m512i x2, __m512i x3,
                                  Fp256* out) {
  const __m512i t01_lo = _mm512_unpacklo_epi64(x0, x1);
  const __m512i t01_hi = _mm512_unpackhi_epi64(x0, x1);
  const __m512i t23_lo = _mm512_unpacklo_epi64(x2, x3);
  const __m512i t23_hi = _mm512_unpackhi_epi64(x2, x3);

  const __m512i idx_lo = _mm512_set_epi64(11, 10, 3, 2, 9, 8, 1, 0);
  const __m512i idx_hi = _mm512_set_epi64(15, 14, 7, 6, 13, 12, 5, 4);

  const __m512i a0 = _mm512_permutex2var_epi64(t01_lo, idx_lo, t23_lo);
  const __m512i a1 = _mm512_permutex2var_epi64(t01_lo, idx_hi, t23_lo);
  const __m512i b0 = _mm512_permutex2var_epi64(t01_hi, idx_lo, t23_hi);
  const __m512i b1 = _mm512_permutex2var_epi64(t01_hi, idx_hi, t23_hi);

  _mm512_storeu_si512(reinterpret_cast<void*>(out + 0),
                      _mm512_shuffle_i64x2(a0, b0, 0x44));
  _mm512_storeu_si512(reinterpret_cast<void*>(out + 2),
                      _mm512_shuffle_i64x2(a0, b0, 0xEE));
  _mm512_storeu_si512(reinterpret_cast<void*>(out + 4),
                      _mm512_shuffle_i64x2(a1, b1, 0x44));
  _mm512_storeu_si512(reinterpret_cast<void*>(out + 6),
                      _mm512_shuffle_i64x2(a1, b1, 0xEE));
}

OC_FORCEINLINE Fp52x8 Unpack4x64To5x52(__m512i x0, __m512i x1, __m512i x2,
                                        __m512i x3) {
  const __m512i mask = _mm512_set1_epi64(kMask52);
  Fp52x8 r;
  r.l[0] = _mm512_and_si512(x0, mask);
  r.l[1] = _mm512_and_si512(
      _mm512_or_si512(_mm512_srli_epi64(x0, 52), _mm512_slli_epi64(x1, 12)),
      mask);
  r.l[2] = _mm512_and_si512(
      _mm512_or_si512(_mm512_srli_epi64(x1, 40), _mm512_slli_epi64(x2, 24)),
      mask);
  r.l[3] = _mm512_and_si512(
      _mm512_or_si512(_mm512_srli_epi64(x2, 28), _mm512_slli_epi64(x3, 36)),
      mask);
  r.l[4] = _mm512_and_si512(_mm512_srli_epi64(x3, 16), mask);
  return r;
}

OC_FORCEINLINE Fp52x8 Load5x52x8(const Fp256* ptr) {
  __m512i x0, x1, x2, x3;
  Load4x64SoA8(ptr, x0, x1, x2, x3);
  return Unpack4x64To5x52(x0, x1, x2, x3);
}

OC_FORCEINLINE void Store5x52x8(const Fp52x8& v, Fp256* out) {
  const __m512i x0 =
      _mm512_or_si512(v.l[0], _mm512_slli_epi64(v.l[1], 52));
  const __m512i x1 = _mm512_or_si512(_mm512_srli_epi64(v.l[1], 12),
                                     _mm512_slli_epi64(v.l[2], 40));
  const __m512i x2 = _mm512_or_si512(_mm512_srli_epi64(v.l[2], 24),
                                     _mm512_slli_epi64(v.l[3], 28));
  const __m512i x3 = _mm512_or_si512(_mm512_srli_epi64(v.l[3], 36),
                                     _mm512_slli_epi64(v.l[4], 16));
  Store4x64SoA8(x0, x1, x2, x3, out);
}

OC_FORCEINLINE Fp52x8 Broadcast5x52(const std::array<uint64_t, 5>& v) {
  Fp52x8 r;
  for (int i = 0; i < 5; ++i) r.l[i] = _mm512_set1_epi64(v[i]);
  return r;
}

OC_FORCEINLINE void PropagateCarries52(Fp52x8& t) {
  const __m512i mask = _mm512_set1_epi64(kMask52);
  __m512i c = _mm512_srli_epi64(t.l[0], 52);
  t.l[0] = _mm512_and_si512(t.l[0], mask);
  t.l[1] = _mm512_add_epi64(t.l[1], c);
  c = _mm512_srli_epi64(t.l[1], 52);
  t.l[1] = _mm512_and_si512(t.l[1], mask);
  t.l[2] = _mm512_add_epi64(t.l[2], c);
  c = _mm512_srli_epi64(t.l[2], 52);
  t.l[2] = _mm512_and_si512(t.l[2], mask);
  t.l[3] = _mm512_add_epi64(t.l[3], c);
  c = _mm512_srli_epi64(t.l[3], 52);
  t.l[3] = _mm512_and_si512(t.l[3], mask);
  t.l[4] = _mm512_add_epi64(t.l[4], c);
}

// Given 0 <= t < 2*p (with normalized 52-bit limbs t.l[0..3]), reduces t mod p.
OC_FORCEINLINE Fp52x8 CondSubP52x8(Fp52x8 t, const Fp52x8& vp) {
  const __m512i mask = _mm512_set1_epi64(kMask52);

  __m512i b0 = _mm512_sub_epi64(t.l[0], vp.l[0]);
  __m512i br = _mm512_srli_epi64(b0, 63);
  __m512i d0 = _mm512_and_si512(b0, mask);

  __m512i b1 = _mm512_sub_epi64(_mm512_sub_epi64(t.l[1], vp.l[1]), br);
  br = _mm512_srli_epi64(b1, 63);
  __m512i d1 = _mm512_and_si512(b1, mask);

  __m512i b2 = _mm512_sub_epi64(_mm512_sub_epi64(t.l[2], vp.l[2]), br);
  br = _mm512_srli_epi64(b2, 63);
  __m512i d2 = _mm512_and_si512(b2, mask);

  __m512i b3 = _mm512_sub_epi64(_mm512_sub_epi64(t.l[3], vp.l[3]), br);
  br = _mm512_srli_epi64(b3, 63);
  __m512i d3 = _mm512_and_si512(b3, mask);

  __m512i b4 = _mm512_sub_epi64(_mm512_sub_epi64(t.l[4], vp.l[4]), br);
  __m512i d4 = _mm512_and_si512(b4, mask);

  __mmask8 ge_p = _mm512_cmpge_epi64_mask(b4, _mm512_setzero_si512());
  t.l[0] = _mm512_mask_mov_epi64(t.l[0], ge_p, d0);
  t.l[1] = _mm512_mask_mov_epi64(t.l[1], ge_p, d1);
  t.l[2] = _mm512_mask_mov_epi64(t.l[2], ge_p, d2);
  t.l[3] = _mm512_mask_mov_epi64(t.l[3], ge_p, d3);
  t.l[4] = _mm512_mask_mov_epi64(t.l[4], ge_p, d4);
  return t;
}

OC_FORCEINLINE Fp52x8 Add52x8(const Fp52x8& a, const Fp52x8& b,
                              const Fp52x8& vp) {
  Fp52x8 s;
  for (int i = 0; i < 5; ++i) s.l[i] = _mm512_add_epi64(a.l[i], b.l[i]);
  PropagateCarries52(s);
  return CondSubP52x8(s, vp);
}

OC_FORCEINLINE Fp52x8 Sub52x8(const Fp52x8& a, const Fp52x8& b,
                              const Fp52x8& vp) {
  const __m512i mask = _mm512_set1_epi64(kMask52);

  __m512i b0 = _mm512_sub_epi64(a.l[0], b.l[0]);
  __m512i br = _mm512_srli_epi64(b0, 63);
  __m512i d0 = _mm512_and_si512(b0, mask);

  __m512i b1 = _mm512_sub_epi64(_mm512_sub_epi64(a.l[1], b.l[1]), br);
  br = _mm512_srli_epi64(b1, 63);
  __m512i d1 = _mm512_and_si512(b1, mask);

  __m512i b2 = _mm512_sub_epi64(_mm512_sub_epi64(a.l[2], b.l[2]), br);
  br = _mm512_srli_epi64(b2, 63);
  __m512i d2 = _mm512_and_si512(b2, mask);

  __m512i b3 = _mm512_sub_epi64(_mm512_sub_epi64(a.l[3], b.l[3]), br);
  br = _mm512_srli_epi64(b3, 63);
  __m512i d3 = _mm512_and_si512(b3, mask);

  __m512i b4 = _mm512_sub_epi64(_mm512_sub_epi64(a.l[4], b.l[4]), br);
  __m512i d4 = _mm512_and_si512(b4, mask);

  __mmask8 neg = _mm512_cmplt_epi64_mask(b4, _mm512_setzero_si512());
  Fp52x8 res;
  res.l[0] = _mm512_mask_add_epi64(d0, neg, d0, vp.l[0]);
  res.l[1] = _mm512_mask_add_epi64(d1, neg, d1, vp.l[1]);
  res.l[2] = _mm512_mask_add_epi64(d2, neg, d2, vp.l[2]);
  res.l[3] = _mm512_mask_add_epi64(d3, neg, d3, vp.l[3]);
  res.l[4] = _mm512_mask_add_epi64(d4, neg, d4, vp.l[4]);
  PropagateCarries52(res);
  res.l[4] = _mm512_and_si512(res.l[4], mask);
  return res;
}

// 8-way AVX-512 IFMA CIOS Montgomery multiplication: (a * b * 2^{-260}) mod p.
OC_FORCEINLINE Fp52x8 MontMul52x8(const Fp52x8& a, const Fp52x8& b,
                                  const Fp52x8& vp, __m512i pinv52) {
  const __m512i zero = _mm512_setzero_si512();
  const __m512i mask = _mm512_set1_epi64(kMask52);
  __m512i t0 = zero, t1 = zero, t2 = zero, t3 = zero, t4 = zero, t5 = zero;

  for (int i = 0; i < 5; ++i) {
    const __m512i ai = a.l[i];
    t0 = _mm512_madd52lo_epu64(t0, ai, b.l[0]);
    t1 = _mm512_madd52hi_epu64(t1, ai, b.l[0]);
    t1 = _mm512_madd52lo_epu64(t1, ai, b.l[1]);
    t2 = _mm512_madd52hi_epu64(t2, ai, b.l[1]);
    t2 = _mm512_madd52lo_epu64(t2, ai, b.l[2]);
    t3 = _mm512_madd52hi_epu64(t3, ai, b.l[2]);
    t3 = _mm512_madd52lo_epu64(t3, ai, b.l[3]);
    t4 = _mm512_madd52hi_epu64(t4, ai, b.l[3]);
    t4 = _mm512_madd52lo_epu64(t4, ai, b.l[4]);
    t5 = _mm512_madd52hi_epu64(t5, ai, b.l[4]);

    const __m512i t0_lo = _mm512_and_si512(t0, mask);
    const __m512i q = _mm512_madd52lo_epu64(zero, t0_lo, pinv52);

    const __m512i t0_sum = _mm512_madd52lo_epu64(t0, q, vp.l[0]);
    t1 = _mm512_madd52hi_epu64(t1, q, vp.l[0]);
    t1 = _mm512_add_epi64(t1, _mm512_srli_epi64(t0_sum, 52));

    t0 = _mm512_madd52lo_epu64(t1, q, vp.l[1]);
    t2 = _mm512_madd52hi_epu64(t2, q, vp.l[1]);

    t1 = _mm512_madd52lo_epu64(t2, q, vp.l[2]);
    t3 = _mm512_madd52hi_epu64(t3, q, vp.l[2]);

    t2 = _mm512_madd52lo_epu64(t3, q, vp.l[3]);
    t4 = _mm512_madd52hi_epu64(t4, q, vp.l[3]);

    t3 = _mm512_madd52lo_epu64(t4, q, vp.l[4]);
    t4 = _mm512_madd52hi_epu64(t5, q, vp.l[4]);
    t5 = zero;
  }

  Fp52x8 res{{t0, t1, t2, t3, t4}};
  PropagateCarries52(res);
  return CondSubP52x8(res, vp);
}

OC_FORCEINLINE Fp52x8 Reduce512Pairx8(const Fp52x8& lo52, const Fp52x8& hi52,
                                      const Fp52x8& vp, __m512i pinv52,
                                      const Fp52x8& vr52,
                                      const Fp52x8& vr256_r52) {
  Fp52x8 lo_mod = MontMul52x8(lo52, vr52, vp, pinv52);
  Fp52x8 hi_mod = MontMul52x8(hi52, vr256_r52, vp, pinv52);
  return Add52x8(lo_mod, hi_mod, vp);
}

// Transposes 8 ZMM registers (each holding [lo[0..3], hi[0..3]] = 64 bytes)
// directly into 5-limb radix-2^52 SoA and reduces mod p without stack spills.
OC_FORCEINLINE Fp52x8 Reduce512Regs8(const __m512i e[8], const Fp52x8& vp,
                                     __m512i pinv52, const Fp52x8& vr52,
                                     const Fp52x8& vr256_r52) {
  const __m512i l_01 = _mm512_shuffle_i64x2(e[0], e[1], 0x44);
  const __m512i l_23 = _mm512_shuffle_i64x2(e[2], e[3], 0x44);
  const __m512i l_45 = _mm512_shuffle_i64x2(e[4], e[5], 0x44);
  const __m512i l_67 = _mm512_shuffle_i64x2(e[6], e[7], 0x44);

  const __m512i h_01 = _mm512_shuffle_i64x2(e[0], e[1], 0xEE);
  const __m512i h_23 = _mm512_shuffle_i64x2(e[2], e[3], 0xEE);
  const __m512i h_45 = _mm512_shuffle_i64x2(e[4], e[5], 0xEE);
  const __m512i h_67 = _mm512_shuffle_i64x2(e[6], e[7], 0xEE);

  const __m512i idx01 = _mm512_set_epi64(13, 9, 5, 1, 12, 8, 4, 0);
  const __m512i idx23 = _mm512_set_epi64(15, 11, 7, 3, 14, 10, 6, 2);

  auto transpose8 = [&](__m512i z0, __m512i z1, __m512i z2, __m512i z3) {
    const __m512i p01_lo = _mm512_permutex2var_epi64(z0, idx01, z1);
    const __m512i p23_lo = _mm512_permutex2var_epi64(z0, idx23, z1);
    const __m512i p01_hi = _mm512_permutex2var_epi64(z2, idx01, z3);
    const __m512i p23_hi = _mm512_permutex2var_epi64(z2, idx23, z3);
    return Unpack4x64To5x52(_mm512_shuffle_i64x2(p01_lo, p01_hi, 0x44),
                             _mm512_shuffle_i64x2(p01_lo, p01_hi, 0xEE),
                             _mm512_shuffle_i64x2(p23_lo, p23_hi, 0x44),
                             _mm512_shuffle_i64x2(p23_lo, p23_hi, 0xEE));
  };

  Fp52x8 lo52 = transpose8(l_01, l_23, l_45, l_67);
  Fp52x8 hi52 = transpose8(h_01, h_23, h_45, h_67);
  return Reduce512Pairx8(lo52, hi52, vp, pinv52, vr52, vr256_r52);
}

OC_FORCEINLINE Fp52x8 MaskSelectZero52(__mmask8 m, const Fp52x8& v) {
  Fp52x8 r;
  for (int k = 0; k < 5; ++k) r.l[k] = _mm512_maskz_mov_epi64(m, v.l[k]);
  return r;
}

#endif  // __AVX512F__ && __AVX512IFMA__

}  // namespace

size_t Fp256::BitLength() const {
  for (int i = 3; i >= 0; --i) {
    if (limbs[i] != 0) {
      return static_cast<size_t>(i) * 64 +
             static_cast<size_t>(64 - std::countl_zero(limbs[i]));
    }
  }
  return 0;
}

Fp256 Fp256::FromHex(std::string_view hex) {
  if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
    hex.remove_prefix(2);
  }
  while (!hex.empty() && hex.front() == '0') {
    hex.remove_prefix(1);
  }
  if (hex.size() > 64) {
    throw std::invalid_argument("Fp256::FromHex: exceeds 256 bits");
  }
  Fp256 out = Zero();
  size_t bit_pos = 0;
  for (auto it = hex.rbegin(); it != hex.rend(); ++it) {
    char c = *it;
    uint64_t nibble = 0;
    if (c >= '0' && c <= '9') {
      nibble = static_cast<uint64_t>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      nibble = static_cast<uint64_t>(10 + (c - 'a'));
    } else if (c >= 'A' && c <= 'F') {
      nibble = static_cast<uint64_t>(10 + (c - 'A'));
    } else {
      throw std::invalid_argument("Fp256::FromHex: invalid hex digit");
    }
    out.limbs[bit_pos >> 6] |= nibble << (bit_pos & 63);
    bit_pos += 4;
  }
  return out;
}

Fp256 Fp256::FromDec(std::string_view dec) {
  if (dec.empty()) {
    throw std::invalid_argument("Fp256::FromDec: empty string");
  }
  Fp256 acc = Zero();
  for (char c : dec) {
    if (c < '0' || c > '9') {
      throw std::invalid_argument("Fp256::FromDec: invalid decimal digit");
    }
    uint64_t carry = static_cast<uint64_t>(c - '0');
    for (size_t i = 0; i < 4; ++i) {
      __uint128_t prod = static_cast<__uint128_t>(acc.limbs[i]) * 10 + carry;
      acc.limbs[i] = static_cast<uint64_t>(prod);
      carry = static_cast<uint64_t>(prod >> 64);
    }
    if (carry != 0) {
      throw std::overflow_error("Fp256::FromDec: exceeds 256 bits");
    }
  }
  return acc;
}

Fp256 Fp256::FromBigEndian(std::span<const uint8_t> bytes) {
  if (bytes.size() > 32) {
    throw std::invalid_argument("Fp256::FromBigEndian: > 32 bytes");
  }
  std::array<uint8_t, 32> buf{};
  std::copy(bytes.begin(), bytes.end(), buf.end() - bytes.size());
  Fp256 out = Zero();
  for (size_t i = 0; i < 4; ++i) {
    uint64_t limb = 0;
    size_t base = (3 - i) * 8;
    for (size_t b = 0; b < 8; ++b) {
      limb = (limb << 8) | buf[base + b];
    }
    out.limbs[i] = limb;
  }
  return out;
}

Fp256 Fp256::FromLittleEndian(std::span<const uint8_t> bytes) {
  if (bytes.size() > 32) {
    throw std::invalid_argument("Fp256::FromLittleEndian: > 32 bytes");
  }
  Fp256 out = Zero();
  std::memcpy(out.limbs.data(), bytes.data(), bytes.size());
  return out;
}

void Fp256::ToBigEndian(std::span<uint8_t> out32) const {
  if (out32.size() < 32) {
    throw std::invalid_argument("Fp256::ToBigEndian: buffer < 32 bytes");
  }
  for (size_t i = 0; i < 4; ++i) {
    uint64_t limb = limbs[3 - i];
    size_t base = i * 8;
    for (size_t b = 0; b < 8; ++b) {
      out32[base + 7 - b] = static_cast<uint8_t>(limb & 0xFF);
      limb >>= 8;
    }
  }
}

void Fp256::ToLittleEndian(std::span<uint8_t> out32) const {
  if (out32.size() < 32) {
    throw std::invalid_argument("Fp256::ToLittleEndian: buffer < 32 bytes");
  }
  std::memcpy(out32.data(), limbs.data(), 32);
}

std::array<uint8_t, 32> Fp256::ToBigEndianArray() const {
  std::array<uint8_t, 32> out{};
  ToBigEndian(out);
  return out;
}

std::array<uint8_t, 32> Fp256::ToLittleEndianArray() const {
  std::array<uint8_t, 32> out{};
  ToLittleEndian(out);
  return out;
}

std::string Fp256::ToHex() const {
  static constexpr char kHex[] = "0123456789abcdef";
  auto be = ToBigEndianArray();
  std::string s;
  s.reserve(66);
  s = "0x";
  bool started = false;
  for (uint8_t b : be) {
    if (!started && b == 0) continue;
    if (!started) {
      if ((b >> 4) != 0) s.push_back(kHex[b >> 4]);
      s.push_back(kHex[b & 0x0F]);
      started = true;
    } else {
      s.push_back(kHex[b >> 4]);
      s.push_back(kHex[b & 0x0F]);
    }
  }
  if (!started) s.push_back('0');
  return s;
}

std::string Fp256::ToDec() const {
  if (IsZero()) return "0";
  Fp256 tmp = *this;
  std::string digits;
  while (!tmp.IsZero()) {
    uint64_t rem = 0;
    for (int i = 3; i >= 0; --i) {
      __uint128_t cur = (static_cast<__uint128_t>(rem) << 64) | tmp.limbs[i];
      tmp.limbs[i] = static_cast<uint64_t>(cur / 10);
      rem = static_cast<uint64_t>(cur % 10);
    }
    digits.push_back(static_cast<char>('0' + rem));
  }
  std::reverse(digits.begin(), digits.end());
  return digits;
}

std::ostream& operator<<(std::ostream& os, const Fp256& v) {
  return os << v.ToHex();
}

PrimeField::PrimeField(const Fp256& modulus) : p_(modulus) {
  if (p_.IsZero() || !p_.IsOdd() || p_ <= Fp256::FromU64(2)) {
    throw std::invalid_argument("PrimeField: modulus must be an odd prime > 2");
  }
  bit_length_ = p_.BitLength();

  // Compute -p^{-1} mod 2^64 via Hensel lifting.
  uint64_t inv = 1;
  uint64_t p0 = p_.limbs[0];
  for (int i = 0; i < 6; ++i) {
    inv *= 2ULL - p0 * inv;
  }
  p_inv_neg64_ = 0ULL - inv;

  // Compute p - 2.
  uint64_t borrow = 0;
  p_minus_2_ = SubRaw(p_, Fp256::FromU64(2), borrow);

  // Compute R mod p = 2^256 mod p, R^2 mod p = 2^512 mod p, and radix-2^52
  // constants (R_52 = 2^260) by doubling.
  Fp256 r52_mod_p = Fp256::Zero();
  Fp256 r256_r52_mod_p = Fp256::Zero();
  Fp256 r2_52_mod_p = Fp256::Zero();
  Fp256 cur = Fp256::One();
  for (size_t i = 0; i <= 520; ++i) {
    if (i == 256) r_mod_p_ = cur;
    if (i == 260) r52_mod_p = cur;
    if (i == 512) r2_mod_p_ = cur;
    if (i == 516) r256_r52_mod_p = cur;
    if (i == 520) r2_52_mod_p = cur;
    cur = Add(cur, cur);
  }

  p_inv_neg52_ = p_inv_neg64_ & kMask52;
  p52_ = To5x52(p_);
  r52_mod_p52_ = To5x52(r52_mod_p);
  r2_52_mod_p52_ = To5x52(r2_52_mod_p);
  r256_r52_mod_p52_ = To5x52(r256_r52_mod_p);

  // Precompute 2^i mod p for i in [0, 256).
  Fp256 pow2 = Fp256::One();
  for (size_t i = 0; i < 256; ++i) {
    powers_of_two_[i] = pow2;
    pow2 = Add(pow2, pow2);
  }
}

const PrimeField& PrimeField::Default256() {
  // 2^256 - 189 (same default 256-bit prime used in original spdz_mpc.cc)
  static const PrimeField kDefault(
      Fp256::FromDec("11579208923731619542357098500868790785326998466564056403"
                     "9457584007913129639747"));
  return kDefault;
}

const PrimeField& PrimeField::Active() {
  return g_active_prime_field ? *g_active_prime_field : Default256();
}

void PrimeField::SetActive(const PrimeField* field) {
  g_active_prime_field = field;
}

ScopedPrimeField::ScopedPrimeField(const PrimeField& field)
    : prev_(g_active_prime_field) {
  g_active_prime_field = &field;
}

ScopedPrimeField::~ScopedPrimeField() { g_active_prime_field = prev_; }

Fp256 PrimeField::Add(const Fp256& a, const Fp256& b) const {
  uint64_t carry = 0;
  Fp256 sum = AddRaw(a, b, carry);
  if (carry != 0 || sum >= p_) {
    uint64_t borrow = 0;
    sum = SubRaw(sum, p_, borrow);
  }
  return sum;
}

Fp256 PrimeField::Sub(const Fp256& a, const Fp256& b) const {
  uint64_t borrow = 0;
  Fp256 diff = SubRaw(a, b, borrow);
  if (borrow != 0) {
    uint64_t carry = 0;
    diff = AddRaw(diff, p_, carry);
  }
  return diff;
}

Fp256 PrimeField::Neg(const Fp256& a) const {
  if (a.IsZero()) return a;
  uint64_t borrow = 0;
  return SubRaw(p_, a, borrow);
}

Fp256 PrimeField::MontMul(const Fp256& a, const Fp256& b) const {
  std::array<uint64_t, 5> t{};
  for (size_t i = 0; i < 4; ++i) {
    uint64_t c = 0;
    uint64_t ai = a.limbs[i];
    for (size_t j = 0; j < 4; ++j) {
      __uint128_t prod =
          static_cast<__uint128_t>(ai) * b.limbs[j] + t[j] + c;
      t[j] = static_cast<uint64_t>(prod);
      c = static_cast<uint64_t>(prod >> 64);
    }
    __uint128_t top = static_cast<__uint128_t>(t[4]) + c;
    t[4] = static_cast<uint64_t>(top);
    uint64_t t5 = static_cast<uint64_t>(top >> 64);

    uint64_t m = t[0] * p_inv_neg64_;
    __uint128_t cs =
        static_cast<__uint128_t>(t[0]) + static_cast<__uint128_t>(m) * p_.limbs[0];
    uint64_t carry = static_cast<uint64_t>(cs >> 64);
    for (size_t j = 1; j < 4; ++j) {
      cs = static_cast<__uint128_t>(t[j]) +
           static_cast<__uint128_t>(m) * p_.limbs[j] + carry;
      t[j - 1] = static_cast<uint64_t>(cs);
      carry = static_cast<uint64_t>(cs >> 64);
    }
    cs = static_cast<__uint128_t>(t[4]) + carry;
    t[3] = static_cast<uint64_t>(cs);
    t[4] = t5 + static_cast<uint64_t>(cs >> 64);
  }

  Fp256 res{{t[0], t[1], t[2], t[3]}};
  if (t[4] != 0 || res >= p_) {
    uint64_t borrow = 0;
    res = SubRaw(res, p_, borrow);
  }
  return res;
}

Fp256 PrimeField::Mul(const Fp256& a, const Fp256& b) const {
  return MontMul(MontMul(a, b), r2_mod_p_);
}

Fp256 PrimeField::Pow(const Fp256& base, const Fp256& exp) const {
  // Perform square-and-multiply in Montgomery domain.
  Fp256 res = r_mod_p_;               // 1 in Mont domain
  Fp256 cur = MontMul(base, r2_mod_p_);  // base in Mont domain
  size_t bits = exp.BitLength();
  for (size_t i = 0; i < bits; ++i) {
    if (exp.Bit(i)) {
      res = MontMul(res, cur);
    }
    if (i + 1 < bits) {
      cur = MontMul(cur, cur);
    }
  }
  return MontMul(res, Fp256::One());
}

Fp256 PrimeField::Inv(const Fp256& a) const {
  if (a.IsZero()) {
    throw std::domain_error("PrimeField::Inv: division by zero");
  }
  return Pow(a, p_minus_2_);
}

Fp256 PrimeField::Reduce256(const Fp256& x) const {
  return MontMul(x, r_mod_p_);
}

Fp256 PrimeField::Reduce512(const std::array<uint64_t, 8>& lo_hi) const {
  Fp256 lo{{lo_hi[0], lo_hi[1], lo_hi[2], lo_hi[3]}};
  Fp256 hi{{lo_hi[4], lo_hi[5], lo_hi[6], lo_hi[7]}};
  return Add(MontMul(lo, r_mod_p_), MontMul(hi, r2_mod_p_));
}

Fp256 PrimeField::Random(oc::PRNG& prng) const {
  std::array<uint64_t, 8> words{};
  prng.get(words.data(), words.size());
  return Reduce512(words);
}

Fp256 PrimeField::FromHash(std::span<const uint8_t> data) const {
  std::array<uint8_t, 64> digest{};
  oc::RandomOracle ro(64);
  if (!data.empty()) {
    ro.Update(data.data(), data.size());
  }
  ro.Final(digest);
  std::array<uint64_t, 8> words{};
  std::memcpy(words.data(), digest.data(), sizeof(words));
  return Reduce512(words);
}

void PrimeField::AddBatch(std::span<const Fp256> a, std::span<const Fp256> b,
                          std::span<Fp256> out) const {
  size_t n = a.size();
  size_t i = 0;
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  const Fp52x8 vp = Broadcast5x52(p52_);
  for (; i + 8 <= n; i += 8) {
    Fp52x8 va = Load5x52x8(a.data() + i);
    Fp52x8 vb = Load5x52x8(b.data() + i);
    Store5x52x8(Add52x8(va, vb, vp), out.data() + i);
  }
#endif
  for (; i < n; ++i) {
    out[i] = Add(a[i], b[i]);
  }
}

void PrimeField::SubBatch(std::span<const Fp256> a, std::span<const Fp256> b,
                          std::span<Fp256> out) const {
  size_t n = a.size();
  size_t i = 0;
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  const Fp52x8 vp = Broadcast5x52(p52_);
  for (; i + 8 <= n; i += 8) {
    Fp52x8 va = Load5x52x8(a.data() + i);
    Fp52x8 vb = Load5x52x8(b.data() + i);
    Store5x52x8(Sub52x8(va, vb, vp), out.data() + i);
  }
#endif
  for (; i < n; ++i) {
    out[i] = Sub(a[i], b[i]);
  }
}

void PrimeField::NegBatch(std::span<const Fp256> a,
                          std::span<Fp256> out) const {
  size_t n = a.size();
  size_t i = 0;
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  const Fp52x8 vp = Broadcast5x52(p52_);
  Fp52x8 vzero{};
  for (int k = 0; k < 5; ++k) vzero.l[k] = _mm512_setzero_si512();
  for (; i + 8 <= n; i += 8) {
    Fp52x8 va = Load5x52x8(a.data() + i);
    Fp52x8 res = Sub52x8(vzero, va, vp);
    Store5x52x8(res, out.data() + i);
  }
#endif
  for (; i < n; ++i) {
    out[i] = Neg(a[i]);
  }
}

void PrimeField::MulBatch(std::span<const Fp256> a, std::span<const Fp256> b,
                          std::span<Fp256> out) const {
  size_t n = a.size();
  size_t i = 0;
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  const Fp52x8 vp = Broadcast5x52(p52_);
  const Fp52x8 vr2 = Broadcast5x52(r2_52_mod_p52_);
  const __m512i pinv52 = _mm512_set1_epi64(p_inv_neg52_);
  for (; i + 8 <= n; i += 8) {
    Fp52x8 va = Load5x52x8(a.data() + i);
    Fp52x8 vb = Load5x52x8(b.data() + i);
    Fp52x8 ab = MontMul52x8(va, vb, vp, pinv52);
    Store5x52x8(MontMul52x8(ab, vr2, vp, pinv52), out.data() + i);
  }
#endif
  for (; i < n; ++i) {
    out[i] = Mul(a[i], b[i]);
  }
}

void PrimeField::MulConstBatch(std::span<const Fp256> a, const Fp256& c,
                               std::span<Fp256> out) const {
  size_t n = a.size();
  size_t i = 0;
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  if (n >= 8) {
    const Fp52x8 vp = Broadcast5x52(p52_);
    const Fp52x8 vr2 = Broadcast5x52(r2_52_mod_p52_);
    const __m512i pinv52 = _mm512_set1_epi64(p_inv_neg52_);
    // Pre-convert c into R_52 Montgomery domain once so each batch takes 1 MontMul!
    const Fp52x8 vc_mont = MontMul52x8(Broadcast5x52(To5x52(c)), vr2, vp, pinv52);
    for (; i + 8 <= n; i += 8) {
      Fp52x8 va = Load5x52x8(a.data() + i);
      Store5x52x8(MontMul52x8(va, vc_mont, vp, pinv52), out.data() + i);
    }
  }
#endif
  for (; i < n; ++i) {
    out[i] = Mul(a[i], c);
  }
}

void PrimeField::Reduce512Batch(const uint64_t* lo_hi_8x, size_t count,
                                Fp256* out) const {
  size_t i = 0;
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  const Fp52x8 vp = Broadcast5x52(p52_);
  const Fp52x8 vr52 = Broadcast5x52(r52_mod_p52_);
  const Fp52x8 vr256_r52 = Broadcast5x52(r256_r52_mod_p52_);
  const __m512i pinv52 = _mm512_set1_epi64(p_inv_neg52_);

  // Each input is 8 uint64_t: {lo[0..3], hi[0..3]} = two adjacent Fp256s.
  // Layout of 8 inputs of 64 bytes = 8 ZMMs -> gather lo half and hi half cleanly.
  for (; i + 8 <= count; i += 8) {
    const uint64_t* base = lo_hi_8x + i * 8;
    __m512i e[8];
    for (int k = 0; k < 8; ++k) {
      e[k] = _mm512_loadu_si512(reinterpret_cast<const void*>(base + k * 8));
    }
    Store5x52x8(Reduce512Regs8(e, vp, pinv52, vr52, vr256_r52), out + i);
  }
#endif
  for (; i < count; ++i) {
    std::array<uint64_t, 8> words{};
    std::memcpy(words.data(), lo_hi_8x + i * 8, 64);
    out[i] = Reduce512(words);
  }
}

Fp256 PrimeField::InnerProduct(std::span<const Fp256> a,
                               std::span<const Fp256> b) const {
  size_t n = a.size();
  size_t i = 0;
  Fp256 total = Fp256::Zero();
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  if (n >= 8) {
    const Fp52x8 vp = Broadcast5x52(p52_);
    const Fp52x8 vr2 = Broadcast5x52(r2_52_mod_p52_);
    const __m512i pinv52 = _mm512_set1_epi64(p_inv_neg52_);
    Fp52x8 acc{};
    for (int k = 0; k < 5; ++k) acc.l[k] = _mm512_setzero_si512();
    for (; i + 8 <= n; i += 8) {
      Fp52x8 va = Load5x52x8(a.data() + i);
      Fp52x8 vb = Load5x52x8(b.data() + i);
      Fp52x8 prod = MontMul52x8(va, vb, vp, pinv52);
      acc = Add52x8(acc, prod, vp);
    }
    acc = MontMul52x8(acc, vr2, vp, pinv52);
    alignas(64) Fp256 lanes[8];
    Store5x52x8(acc, lanes);
    for (size_t k = 0; k < 8; ++k) {
      total = Add(total, lanes[k]);
    }
  }
#endif
  for (; i < n; ++i) {
    total = Add(total, Mul(a[i], b[i]));
  }
  return total;
}

Fp256 PrimeField::Sum(std::span<const Fp256> a) const {
  size_t n = a.size();
  size_t i = 0;
  Fp256 total = Fp256::Zero();
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  if (n >= 8) {
    const Fp52x8 vp = Broadcast5x52(p52_);
    Fp52x8 acc{};
    for (int k = 0; k < 5; ++k) acc.l[k] = _mm512_setzero_si512();
    for (; i + 8 <= n; i += 8) {
      acc = Add52x8(acc, Load5x52x8(a.data() + i), vp);
    }
    alignas(64) Fp256 lanes[8];
    Store5x52x8(acc, lanes);
    for (size_t k = 0; k < 8; ++k) total = Add(total, lanes[k]);
  }
#endif
  for (; i < n; ++i) {
    total = Add(total, a[i]);
  }
  return total;
}

Fp256 PrimeField::SumMaskedAdd(std::span<const Fp256> a,
                               std::span<const Fp256> b,
                               const uint8_t* choice_bits, size_t bit_offset,
                               size_t total_bits) const {
  size_t n = a.size();
  size_t i = 0;
  Fp256 total = Fp256::Zero();
#if defined(__AVX512F__) && defined(__AVX512IFMA__)
  if (n >= 8) {
    const Fp52x8 vp = Broadcast5x52(p52_);
    Fp52x8 acc{};
    for (int k = 0; k < 5; ++k) acc.l[k] = _mm512_setzero_si512();
    size_t total_bytes = (total_bits + 7) >> 3;
    for (; i + 8 <= n; i += 8) {
      size_t bit_idx = bit_offset + i;
      size_t byte_idx = bit_idx >> 3;
      uint32_t shift = static_cast<uint32_t>(bit_idx & 7);
      uint16_t raw = choice_bits[byte_idx];
      if (shift != 0 && byte_idx + 1 < total_bytes) {
        raw |= static_cast<uint16_t>(choice_bits[byte_idx + 1]) << 8;
      }
      __mmask8 mask = static_cast<__mmask8>((raw >> shift) & 0xFFU);
      Fp52x8 va = Load5x52x8(a.data() + i);
      Fp52x8 vb = MaskSelectZero52(mask, Load5x52x8(b.data() + i));
      acc = Add52x8(acc, Add52x8(va, vb, vp), vp);
    }
    alignas(64) Fp256 lanes[8];
    Store5x52x8(acc, lanes);
    for (size_t k = 0; k < 8; ++k) total = Add(total, lanes[k]);
  }
#endif
  for (; i < n; ++i) {
    size_t bit_idx = bit_offset + i;
    bool bit = ((choice_bits[bit_idx >> 3] >> (bit_idx & 7)) & 1U) != 0;
    total = Add(total, bit ? Add(a[i], b[i]) : a[i]);
  }
  return total;
}

void PrimeField::ExpandBlocksToFpBatch(const oc::block* blocks, size_t count,
                                       Fp256* out) const {
  size_t i = 0;
#if defined(__AVX512F__) && defined(__VAES__) && defined(__AVX512IFMA__)
  if (count >= 8) {
    const Fp52x8 vp = Broadcast5x52(p52_);
    const Fp52x8 vr52 = Broadcast5x52(r52_mod_p52_);
    const Fp52x8 vr256_r52 = Broadcast5x52(r256_r52_mod_p52_);
    const __m512i pinv52 = _mm512_set1_epi64(p_inv_neg52_);
    __m512i rk[11];
    for (int r = 0; r <= 10; ++r) {
      __m128i rki;
      std::memcpy(&rki, &oc::mAesFixedKey.mRoundKey[r], 16);
      rk[r] = _mm512_broadcast_i32x4(rki);
    }
    const __m512i inc = _mm512_set_epi64(0, 3, 0, 2, 0, 1, 0, 0);
    for (; i + 8 <= count; i += 8) {
      __m512i st[8];
      for (int k = 0; k < 8; ++k) {
        __m128i bk;
        std::memcpy(&bk, blocks + i + k, 16);
        st[k] = _mm512_add_epi64(_mm512_broadcast_i32x4(bk), inc);
        st[k] = _mm512_xor_si512(st[k], rk[0]);
      }
      for (int r = 1; r < 10; ++r) {
        for (int k = 0; k < 8; ++k) {
          st[k] = _mm512_aesenc_epi128(st[k], rk[r]);
        }
      }
      for (int k = 0; k < 8; ++k) {
        st[k] = _mm512_aesenclast_epi128(st[k], rk[10]);
      }
      Store5x52x8(Reduce512Regs8(st, vp, pinv52, vr52, vr256_r52), out + i);
    }
  }
#endif
  for (; i < count; ++i) {
    std::array<oc::block, 4> tmp;
    oc::mAesFixedKey.ecbEncCounterMode(blocks[i], tmp);
    std::array<uint64_t, 8> words{};
    std::memcpy(words.data(), tmp.data(), sizeof(words));
    out[i] = Reduce512(words);
  }
}

void PrimeField::ExpandBlockPairsToFpBatch(const std::array<oc::block, 2>* pairs,
                                           size_t count, Fp256* out0,
                                           Fp256* out1) const {
  size_t i = 0;
#if defined(__AVX512F__) && defined(__VAES__) && defined(__AVX512IFMA__)
  if (count >= 8) {
    const Fp52x8 vp = Broadcast5x52(p52_);
    const Fp52x8 vr52 = Broadcast5x52(r52_mod_p52_);
    const Fp52x8 vr256_r52 = Broadcast5x52(r256_r52_mod_p52_);
    const __m512i pinv52 = _mm512_set1_epi64(p_inv_neg52_);
    __m512i rk[11];
    for (int r = 0; r <= 10; ++r) {
      __m128i rki;
      std::memcpy(&rki, &oc::mAesFixedKey.mRoundKey[r], 16);
      rk[r] = _mm512_broadcast_i32x4(rki);
    }
    const __m512i inc = _mm512_set_epi64(0, 3, 0, 2, 0, 1, 0, 0);
    for (; i + 8 <= count; i += 8) {
      __m512i s0[8], s1[8];
      for (int k = 0; k < 8; ++k) {
        __m128i b0, b1;
        std::memcpy(&b0, &pairs[i + k][0], 16);
        std::memcpy(&b1, &pairs[i + k][1], 16);
        s0[k] = _mm512_xor_si512(
            _mm512_add_epi64(_mm512_broadcast_i32x4(b0), inc), rk[0]);
        s1[k] = _mm512_xor_si512(
            _mm512_add_epi64(_mm512_broadcast_i32x4(b1), inc), rk[0]);
      }
      for (int r = 1; r < 10; ++r) {
        for (int k = 0; k < 8; ++k) {
          s0[k] = _mm512_aesenc_epi128(s0[k], rk[r]);
          s1[k] = _mm512_aesenc_epi128(s1[k], rk[r]);
        }
      }
      for (int k = 0; k < 8; ++k) {
        s0[k] = _mm512_aesenclast_epi128(s0[k], rk[10]);
        s1[k] = _mm512_aesenclast_epi128(s1[k], rk[10]);
      }
      Store5x52x8(Reduce512Regs8(s0, vp, pinv52, vr52, vr256_r52), out0 + i);
      Store5x52x8(Reduce512Regs8(s1, vp, pinv52, vr52, vr256_r52), out1 + i);
    }
  }
#endif
  for (; i < count; ++i) {
    std::array<oc::block, 4> tmp;
    std::array<uint64_t, 8> words{};
    oc::mAesFixedKey.ecbEncCounterMode(pairs[i][0], tmp);
    std::memcpy(words.data(), tmp.data(), sizeof(words));
    out0[i] = Reduce512(words);
    oc::mAesFixedKey.ecbEncCounterMode(pairs[i][1], tmp);
    std::memcpy(words.data(), tmp.data(), sizeof(words));
    out1[i] = Reduce512(words);
  }
}

}  // namespace oryxcpp
