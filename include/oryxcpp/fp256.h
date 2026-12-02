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

#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Common/Aligned.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Crypto/AES.h>
#include <cryptoTools/Crypto/PRNG.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <iosfwd>
#include <iterator>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>

namespace oryxcpp {

// Fixed-width 256-bit unsigned integer (little-endian 64-bit limbs).
// Trivially copyable and stack-only so it plugs directly into libOTe's
// SilentVole / NoisyVole and coproto sockets with zero serialization overhead.
struct Fp256 {
  std::array<uint64_t, 4> limbs;  // little-endian limbs

  static constexpr Fp256 Zero() { return Fp256{{0, 0, 0, 0}}; }
  static constexpr Fp256 One() { return Fp256{{1, 0, 0, 0}}; }
  static constexpr Fp256 FromU64(uint64_t v) { return Fp256{{v, 0, 0, 0}}; }

  static Fp256 FromHex(std::string_view hex);
  static Fp256 FromDec(std::string_view dec);
  static Fp256 FromBigEndian(std::span<const uint8_t> bytes);
  static Fp256 FromLittleEndian(std::span<const uint8_t> bytes);

  std::string ToHex() const;
  std::string ToDec() const;
  std::string ToString() const { return ToDec(); }

  void ToBigEndian(std::span<uint8_t> out32) const;
  void ToLittleEndian(std::span<uint8_t> out32) const;
  std::array<uint8_t, 32> ToBigEndianArray() const;
  std::array<uint8_t, 32> ToLittleEndianArray() const;

  constexpr bool IsZero() const {
    return (limbs[0] | limbs[1] | limbs[2] | limbs[3]) == 0;
  }

  constexpr bool IsOdd() const { return (limbs[0] & 1ULL) != 0; }

  constexpr bool Bit(size_t idx) const {
    if (idx >= 256) return false;
    return ((limbs[idx >> 6] >> (idx & 63)) & 1ULL) != 0;
  }

  size_t BitLength() const;

  constexpr bool operator==(const Fp256& rhs) const = default;
  constexpr bool operator!=(const Fp256& rhs) const = default;

  constexpr bool operator<(const Fp256& rhs) const {
    for (int i = 3; i >= 0; --i) {
      if (limbs[i] != rhs.limbs[i]) {
        return limbs[i] < rhs.limbs[i];
      }
    }
    return false;
  }
  constexpr bool operator>(const Fp256& rhs) const { return rhs < *this; }
  constexpr bool operator<=(const Fp256& rhs) const { return !(rhs < *this); }
  constexpr bool operator>=(const Fp256& rhs) const { return !(*this < rhs); }
};

static_assert(sizeof(Fp256) == 32, "Fp256 must be 32 bytes");
static_assert(std::is_trivially_copyable_v<Fp256>,
              "Fp256 must be trivially copyable for libOTe/coproto");
static_assert(std::is_trivially_default_constructible_v<Fp256>,
              "Fp256 must be trivially default-constructible for AlignedUnVector");

std::ostream& operator<<(std::ostream& os, const Fp256& v);

// Prime field arithmetic F_p for any odd prime p < 2^256 using BMI2/ADX CIOS
// Montgomery reduction and AVX-512 IFMA (8-wide radix-2^52) + VAES batching.
class PrimeField {
 public:
  explicit PrimeField(const Fp256& modulus);

  // Default 256-bit prime: 2^256 - 189
  static const PrimeField& Default256();

  const Fp256& Modulus() const { return p_; }
  size_t BitLength() const { return bit_length_; }

  Fp256 Add(const Fp256& a, const Fp256& b) const;
  Fp256 Sub(const Fp256& a, const Fp256& b) const;
  Fp256 Neg(const Fp256& a) const;
  Fp256 Mul(const Fp256& a, const Fp256& b) const;
  Fp256 Square(const Fp256& a) const { return Mul(a, a); }
  Fp256 Pow(const Fp256& base, const Fp256& exp) const;
  Fp256 Inv(const Fp256& a) const;

  Fp256 Reduce256(const Fp256& x) const;
  Fp256 Reduce512(const std::array<uint64_t, 8>& lo_hi) const;
  Fp256 Random(oc::PRNG& prng) const;
  Fp256 FromHash(std::span<const uint8_t> data) const;

  // SIMD / AVX-512 IFMA & VAES accelerated batch primitives.
  void AddBatch(std::span<const Fp256> a, std::span<const Fp256> b,
                std::span<Fp256> out) const;
  void SubBatch(std::span<const Fp256> a, std::span<const Fp256> b,
                std::span<Fp256> out) const;
  void NegBatch(std::span<const Fp256> a, std::span<Fp256> out) const;
  void MulBatch(std::span<const Fp256> a, std::span<const Fp256> b,
                std::span<Fp256> out) const;
  void MulConstBatch(std::span<const Fp256> a, const Fp256& c,
                     std::span<Fp256> out) const;
  void Reduce512Batch(const uint64_t* lo_hi_8x, size_t count,
                      Fp256* out) const;
  Fp256 InnerProduct(std::span<const Fp256> a,
                     std::span<const Fp256> b) const;
  Fp256 Sum(std::span<const Fp256> a) const;
  // Computes sum_i (a[i] + (bit(choice_bits, bit_offset + i) ? b[i] : 0)) mod p.
  Fp256 SumMaskedAdd(std::span<const Fp256> a, std::span<const Fp256> b,
                     const uint8_t* choice_bits, size_t bit_offset,
                     size_t total_bits) const;

  // Expands each block b_i via fixed-key AES counter mode (4 blocks = 512b)
  // and reduces modulo p using VAES + AVX-512 IFMA when available.
  void ExpandBlocksToFpBatch(const oc::block* blocks, size_t count,
                             Fp256* out) const;
  void ExpandBlockPairsToFpBatch(const std::array<oc::block, 2>* pairs,
                                 size_t count, Fp256* out0,
                                 Fp256* out1) const;

  const Fp256& PowerOfTwo(size_t power) const {
    return powers_of_two_[power % 256];
  }

  // Thread-local active field used when libOTe default-constructs CoeffCtxFp.
  static const PrimeField& Active();
  static void SetActive(const PrimeField* field);

 private:
  Fp256 MontMul(const Fp256& a, const Fp256& b) const;

  Fp256 p_;
  Fp256 p_minus_2_;
  Fp256 r_mod_p_;
  Fp256 r2_mod_p_;
  uint64_t p_inv_neg64_ = 0;

  // Precomputed radix-2^52 constants (R_52 = 2^260) for AVX-512 IFMA kernels.
  std::array<uint64_t, 5> p52_{};
  std::array<uint64_t, 5> r52_mod_p52_{};
  std::array<uint64_t, 5> r2_52_mod_p52_{};
  std::array<uint64_t, 5> r256_r52_mod_p52_{};
  uint64_t p_inv_neg52_ = 0;

  size_t bit_length_ = 256;
  std::array<Fp256, 256> powers_of_two_{};
};

// RAII guard for setting the thread-local active PrimeField during libOTe calls.
class ScopedPrimeField {
 public:
  explicit ScopedPrimeField(const PrimeField& field);
  ~ScopedPrimeField();
  ScopedPrimeField(const ScopedPrimeField&) = delete;
  ScopedPrimeField& operator=(const ScopedPrimeField&) = delete;

 private:
  const PrimeField* prev_;
};

// libOTe CoeffCtx implementation for PrimeField F_p (works with SilentVole & NoisyVole).
struct CoeffCtxFp {
  const PrimeField* field = nullptr;

  CoeffCtxFp() : field(&PrimeField::Active()) {}
  explicit CoeffCtxFp(const PrimeField* f)
      : field(f ? f : &PrimeField::Active()) {}

  template <typename R, typename F1, typename F2>
  OC_FORCEINLINE void plus(R&& ret, F1&& lhs, F2&& rhs) const {
    ret = field->Add(lhs, rhs);
  }

  template <typename R, typename F1, typename F2>
  OC_FORCEINLINE void minus(R&& ret, F1&& lhs, F2&& rhs) const {
    ret = field->Sub(lhs, rhs);
  }

  template <typename R, typename F1, typename F2>
  OC_FORCEINLINE void mul(R&& ret, F1&& lhs, F2&& rhs) const {
    ret = field->Mul(lhs, rhs);
  }

  template <typename F1, typename F2>
  OC_FORCEINLINE bool eq(F1&& lhs, F2&& rhs) const {
    return lhs == rhs;
  }

  template <typename G>
  OC_FORCEINLINE bool isField() const {
    return true;
  }

  OC_FORCEINLINE void mulConst(Fp256& ret, const Fp256& x) const { ret = x; }

  template <typename F>
  oc::u64 bitSize() const {
    return static_cast<oc::u64>(field->BitLength());
  }

  template <typename F>
  OC_FORCEINLINE oc::BitVector binaryDecomposition(const F& x) const {
    static_assert(std::is_same_v<std::decay_t<F>, Fp256>);
    return oc::BitVector(const_cast<oc::u8*>(reinterpret_cast<const oc::u8*>(&x)),
                         bitSize<F>());
  }

  template <typename F>
  OC_FORCEINLINE void fromBlock(F& ret, const oc::block& b) const {
    static_assert(std::is_same_v<std::decay_t<F>, Fp256>);
    std::array<oc::block, 4> blocks;
    oc::mAesFixedKey.ecbEncCounterMode(b, blocks);
    std::array<uint64_t, 8> words;
    std::memcpy(words.data(), blocks.data(), sizeof(words));
    ret = field->Reduce512(words);
  }

  template <typename F>
  OC_FORCEINLINE void powerOfTwo(F& ret, oc::u64 power) const {
    static_assert(std::is_same_v<std::decay_t<F>, Fp256>);
    ret = field->PowerOfTwo(static_cast<size_t>(power));
  }

  template <typename F>
  using Vec = oc::AlignedUnVector<F>;

  template <typename VecF>
  void resize(VecF& f, oc::u64 size) const {
    f.resize(size);
  }

  template <typename F>
  oc::u64 byteSize() const {
    return sizeof(F);
  }

  template <typename F>
  OC_FORCEINLINE void copy(F& dst, const F& src) const {
    dst = src;
  }

  template <typename SrcIter, typename DstIter>
  OC_FORCEINLINE void copy(SrcIter begin, SrcIter end, DstIter dstBegin) const {
    using F1 = std::remove_reference_t<decltype(*begin)>;
    using F2 = std::remove_reference_t<decltype(*dstBegin)>;
    static_assert(std::is_trivially_copyable_v<F1>);
    static_assert(std::is_same_v<F1, F2>);
    auto count = std::distance(begin, end);
    if (count > 0) {
      std::memcpy(&*dstBegin, &*begin, static_cast<size_t>(count) * sizeof(F1));
    }
  }

  template <typename SrcIter, typename DstIter>
  void deserialize(SrcIter&& begin, SrcIter&& end, DstIter&& dstBegin) const {
    using SrcType = std::remove_reference_t<decltype(*begin)>;
    using DstType = std::remove_reference_t<decltype(*dstBegin)>;
    static_assert(std::is_trivially_copyable_v<SrcType>);
    static_assert(std::is_trivially_copyable_v<DstType>);
    auto srcN = std::distance(begin, end);
    if (srcN > 0) {
      size_t n = static_cast<size_t>(srcN) * sizeof(SrcType);
      std::memcpy(&*dstBegin, &*begin, n);
    }
  }

  template <typename SrcIter, typename DstIter>
  void serialize(SrcIter&& begin, SrcIter&& end, DstIter&& dstBegin) const {
    deserialize(std::forward<SrcIter>(begin), std::forward<SrcIter>(end),
                std::forward<DstIter>(dstBegin));
  }

  template <typename F, typename Iter>
  F* restrictPtr(Iter iter) const {
    return &*iter;
  }

  template <typename Iter>
  void zero(Iter begin, Iter end) const {
    using F = std::remove_reference_t<decltype(*begin)>;
    if (begin != end) {
      std::fill(begin, end, F{});
    }
  }

  template <typename Iter>
  void one(Iter begin, Iter end) const {
    using F = std::remove_reference_t<decltype(*begin)>;
    static_assert(std::is_same_v<F, Fp256>);
    for (auto it = begin; it != end; ++it) {
      *it = Fp256::One();
    }
  }

  template <typename F>
  std::string str(F&& f) const {
    std::stringstream ss;
    ss << f;
    return ss.str();
  }
};

}  // namespace oryxcpp
