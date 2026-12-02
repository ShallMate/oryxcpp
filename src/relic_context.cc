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

#include "oryxcpp/relic_context.h"

extern "C" {
#include <relic/relic.h>
}

#include <cstring>
#include <stdexcept>

namespace oryxcpp {

namespace {

static_assert(sizeof(ep_st) <= sizeof(EcPoint::raw),
              "EcPoint storage too small for ep_st");
static_assert(sizeof(ep2_st) <= sizeof(G2Point::raw),
              "G2Point storage too small for ep2_st");
static_assert(sizeof(gt_t) <= sizeof(GtElement::raw),
              "GtElement storage too small for gt_t");

struct RelicThreadGuard {
  bool initialized = false;
  bool has_curve = false;
  CurveType active_curve = CurveType::BnP254;

  ~RelicThreadGuard() {
    if (initialized && core_get() != nullptr) {
      core_clean();
    }
  }
};

thread_local RelicThreadGuard g_relic_guard;

inline void CheckRelic(const char* op) {
  if (err_get_code() != RLC_OK) {
    throw std::runtime_error(std::string("RELIC error in ") + op);
  }
}

inline const ep_st* EpPtr(const EcPoint& p) {
  return reinterpret_cast<const ep_st*>(p.raw.data());
}
inline ep_st* EpPtr(EcPoint& p) {
  return reinterpret_cast<ep_st*>(p.raw.data());
}

inline const ep2_st* Ep2Ptr(const G2Point& p) {
  return reinterpret_cast<const ep2_st*>(p.raw.data());
}
inline ep2_st* Ep2Ptr(G2Point& p) {
  return reinterpret_cast<ep2_st*>(p.raw.data());
}

inline void GtLoad(gt_t dst, const GtElement& src) {
  gt_new(dst);
  std::memcpy(dst, src.raw.data(), sizeof(gt_t));
}

inline GtElement GtStore(const gt_t src) {
  GtElement out{};
  std::memcpy(out.raw.data(), src, sizeof(gt_t));
  return out;
}

inline Fp256 BnToFp256(const bn_t x) {
  std::array<uint8_t, 32> be{};
  int bytes = bn_size_bin(x);
  if (bytes > 32) {
    throw std::runtime_error("BnToFp256: scalar exceeds 32 bytes");
  }
  if (bytes > 0) {
    bn_write_bin(be.data() + (32 - bytes), bytes, x);
  }
  return Fp256::FromBigEndian(be);
}

inline void Fp256ToBn(bn_t dst, const Fp256& x) {
  auto be = x.ToBigEndianArray();
  bn_read_bin(dst, be.data(), 32);
}

inline Fp256 QueryCurveOrder(CurveType curve) {
  EnsureRelicContext(curve);
  bn_t ord;
  bn_null(ord);
  bn_new(ord);
  ep_curve_get_ord(ord);
  CheckRelic("ep_curve_get_ord");
  Fp256 out = BnToFp256(ord);
  bn_free(ord);
  return out;
}

}  // namespace

void EnsureRelicContext(CurveType curve) {
  if (!g_relic_guard.initialized || core_get() == nullptr) {
    if (core_init() != RLC_OK) {
      throw std::runtime_error("RELIC core_init failed");
    }
    g_relic_guard.initialized = true;
    g_relic_guard.has_curve = false;
  }

  if (!g_relic_guard.has_curve || g_relic_guard.active_curve != curve) {
    if (curve == CurveType::BnP254) {
      if (pc_param_set_any() != RLC_OK) {
        throw std::runtime_error("RELIC pc_param_set_any failed");
      }
    } else {
      ep_param_set(SECG_K256);
      CheckRelic("ep_param_set(SECG_K256)");
    }
    g_relic_guard.active_curve = curve;
    g_relic_guard.has_curve = true;
  }
}

// ========== EcGroup ==========

EcGroup::EcGroup(CurveType curve)
    : curve_(curve),
      order_(QueryCurveOrder(curve)),
      scalar_field_(order_) {}

EcPoint EcGroup::Infinity() const {
  Activate();
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_set_infty(EpPtr(out));
  return out;
}

EcPoint EcGroup::Generator() const {
  Activate();
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_curve_get_gen(EpPtr(out));
  CheckRelic("ep_curve_get_gen");
  return out;
}

EcPoint EcGroup::Random(oc::PRNG& prng) const {
  Fp256 r = scalar_field_.Random(prng);
  return MulBase(r);
}

bool EcGroup::IsInfinity(const EcPoint& p) const {
  Activate();
  return ep_is_infty(EpPtr(p)) != 0;
}

bool EcGroup::Equal(const EcPoint& a, const EcPoint& b) const {
  Activate();
  return ep_cmp(EpPtr(a), EpPtr(b)) == RLC_EQ;
}

EcPoint EcGroup::Neg(const EcPoint& a) const {
  Activate();
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_neg(EpPtr(out), EpPtr(a));
  CheckRelic("ep_neg");
  return out;
}

EcPoint EcGroup::Add(const EcPoint& a, const EcPoint& b) const {
  Activate();
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_add(EpPtr(out), EpPtr(a), EpPtr(b));
  CheckRelic("ep_add");
  return out;
}

EcPoint EcGroup::Sub(const EcPoint& a, const EcPoint& b) const {
  Activate();
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_sub(EpPtr(out), EpPtr(a), EpPtr(b));
  CheckRelic("ep_sub");
  return out;
}

EcPoint EcGroup::Mul(const EcPoint& p, const Fp256& k) const {
  Activate();
  if (k.IsZero() || IsInfinity(p)) {
    return Infinity();
  }
  bn_t s;
  bn_null(s);
  bn_new(s);
  Fp256ToBn(s, k);
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_mul(EpPtr(out), EpPtr(p), s);
  bn_free(s);
  CheckRelic("ep_mul");
  return out;
}

EcPoint EcGroup::MulBase(const Fp256& k) const {
  Activate();
  if (k.IsZero()) {
    return Infinity();
  }
  bn_t s;
  bn_null(s);
  bn_new(s);
  Fp256ToBn(s, k);
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_mul_gen(EpPtr(out), s);
  bn_free(s);
  CheckRelic("ep_mul_gen");
  return out;
}

EcPoint EcGroup::MulSim(const EcPoint& p, const Fp256& k, const EcPoint& q,
                        const Fp256& l) const {
  Activate();
  bn_t sk, sl;
  bn_null(sk);
  bn_null(sl);
  bn_new(sk);
  bn_new(sl);
  Fp256ToBn(sk, k);
  Fp256ToBn(sl, l);
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_mul_sim(EpPtr(out), EpPtr(p), sk, EpPtr(q), sl);
  bn_free(sk);
  bn_free(sl);
  CheckRelic("ep_mul_sim");
  return out;
}

EcPoint EcGroup::HashToPoint(std::span<const uint8_t> msg) const {
  Activate();
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_map(EpPtr(out), msg.data(), static_cast<int>(msg.size()));
  CheckRelic("ep_map");
  return out;
}

void EcGroup::SerializeFixed(const EcPoint& p,
                             std::span<uint8_t> out34) const {
  if (out34.size() < EcPoint::kWireSize) {
    throw std::invalid_argument("EcGroup::SerializeFixed: buffer < 34 bytes");
  }
  Activate();
  std::memset(out34.data(), 0, EcPoint::kWireSize);
  size_t len = ep_size_bin(EpPtr(p), 1);
  if (len == 0 || len > 33) {
    throw std::runtime_error("EcGroup::SerializeFixed: invalid encoded size");
  }
  out34[0] = static_cast<uint8_t>(len);
  ep_write_bin(out34.data() + 1, static_cast<int>(len), EpPtr(p), 1);
  CheckRelic("ep_write_bin");
}

EcPoint EcGroup::DeserializeFixed(std::span<const uint8_t> in34) const {
  if (in34.size() < EcPoint::kWireSize) {
    throw std::invalid_argument("EcGroup::DeserializeFixed: buffer < 34 bytes");
  }
  Activate();
  uint8_t len = in34[0];
  if (len == 0 || len > 33) {
    throw std::runtime_error("EcGroup::DeserializeFixed: corrupt length");
  }
  EcPoint out{};
  ep_null(EpPtr(out));
  ep_new(EpPtr(out));
  ep_read_bin(EpPtr(out), in34.data() + 1, len);
  CheckRelic("ep_read_bin");
  return out;
}

std::array<uint8_t, EcPoint::kWireSize> EcGroup::Serialize(
    const EcPoint& p) const {
  std::array<uint8_t, EcPoint::kWireSize> buf{};
  SerializeFixed(p, buf);
  return buf;
}

// ========== PairingGroup ==========

PairingGroup::PairingGroup()
    : g1_(CurveType::BnP254),
      order_(g1_.Order()),
      scalar_field_(order_) {}

G2Point PairingGroup::G2Infinity() const {
  Activate();
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  ep2_set_infty(Ep2Ptr(out));
  return out;
}

G2Point PairingGroup::G2Generator() const {
  Activate();
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  g2_get_gen(Ep2Ptr(out));
  CheckRelic("g2_get_gen");
  return out;
}

G2Point PairingGroup::G2Random(oc::PRNG& prng) const {
  Fp256 r = scalar_field_.Random(prng);
  return G2MulBase(r);
}

bool PairingGroup::G2IsInfinity(const G2Point& p) const {
  Activate();
  return ep2_is_infty(Ep2Ptr(p)) != 0;
}

bool PairingGroup::G2Equal(const G2Point& a, const G2Point& b) const {
  Activate();
  return ep2_cmp(Ep2Ptr(a), Ep2Ptr(b)) == RLC_EQ;
}

G2Point PairingGroup::G2Neg(const G2Point& a) const {
  Activate();
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  ep2_neg(Ep2Ptr(out), Ep2Ptr(a));
  CheckRelic("ep2_neg");
  return out;
}

G2Point PairingGroup::G2Add(const G2Point& a, const G2Point& b) const {
  Activate();
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  ep2_add(Ep2Ptr(out), Ep2Ptr(a), Ep2Ptr(b));
  CheckRelic("ep2_add");
  return out;
}

G2Point PairingGroup::G2Sub(const G2Point& a, const G2Point& b) const {
  Activate();
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  ep2_sub(Ep2Ptr(out), Ep2Ptr(a), Ep2Ptr(b));
  CheckRelic("ep2_sub");
  return out;
}

G2Point PairingGroup::G2Mul(const G2Point& p, const Fp256& k) const {
  Activate();
  if (k.IsZero() || G2IsInfinity(p)) {
    return G2Infinity();
  }
  bn_t s;
  bn_null(s);
  bn_new(s);
  Fp256ToBn(s, k);
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  g2_mul(Ep2Ptr(out), Ep2Ptr(p), s);
  bn_free(s);
  CheckRelic("g2_mul");
  return out;
}

G2Point PairingGroup::G2MulBase(const Fp256& k) const {
  Activate();
  if (k.IsZero()) {
    return G2Infinity();
  }
  bn_t s;
  bn_null(s);
  bn_new(s);
  Fp256ToBn(s, k);
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  g2_mul_gen(Ep2Ptr(out), s);
  bn_free(s);
  CheckRelic("g2_mul_gen");
  return out;
}

G2Point PairingGroup::G2HashToPoint(std::span<const uint8_t> msg) const {
  Activate();
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  ep2_map(Ep2Ptr(out), msg.data(), static_cast<int>(msg.size()));
  CheckRelic("ep2_map");
  return out;
}

void PairingGroup::SerializeG2Fixed(const G2Point& p,
                                    std::span<uint8_t> out66) const {
  if (out66.size() < G2Point::kWireSize) {
    throw std::invalid_argument(
        "PairingGroup::SerializeG2Fixed: buffer < 66 bytes");
  }
  Activate();
  std::memset(out66.data(), 0, G2Point::kWireSize);
  size_t len = ep2_size_bin(Ep2Ptr(p), 1);
  if (len == 0 || len > 65) {
    throw std::runtime_error(
        "PairingGroup::SerializeG2Fixed: invalid encoded size");
  }
  out66[0] = static_cast<uint8_t>(len);
  ep2_write_bin(out66.data() + 1, static_cast<int>(len), Ep2Ptr(p), 1);
  CheckRelic("ep2_write_bin");
}

G2Point PairingGroup::DeserializeG2Fixed(std::span<const uint8_t> in66) const {
  if (in66.size() < G2Point::kWireSize) {
    throw std::invalid_argument(
        "PairingGroup::DeserializeG2Fixed: buffer < 66 bytes");
  }
  Activate();
  uint8_t len = in66[0];
  if (len == 0 || len > 65) {
    throw std::runtime_error(
        "PairingGroup::DeserializeG2Fixed: corrupt length");
  }
  G2Point out{};
  ep2_null(Ep2Ptr(out));
  ep2_new(Ep2Ptr(out));
  ep2_read_bin(Ep2Ptr(out), in66.data() + 1, len);
  CheckRelic("ep2_read_bin");
  return out;
}

std::array<uint8_t, G2Point::kWireSize> PairingGroup::SerializeG2(
    const G2Point& p) const {
  std::array<uint8_t, G2Point::kWireSize> buf{};
  SerializeG2Fixed(p, buf);
  return buf;
}

GtElement PairingGroup::GtIdentity() const {
  Activate();
  gt_t one;
  gt_null(one);
  gt_new(one);
  gt_set_unity(one);
  GtElement out = GtStore(one);
  gt_free(one);
  return out;
}

GtElement PairingGroup::GtGenerator() const {
  Activate();
  gt_t gen;
  gt_null(gen);
  gt_new(gen);
  gt_get_gen(gen);
  CheckRelic("gt_get_gen");
  GtElement out = GtStore(gen);
  gt_free(gen);
  return out;
}

GtElement PairingGroup::GtRandom(oc::PRNG& prng) const {
  Fp256 r = scalar_field_.Random(prng);
  return GtPow(GtGenerator(), r);
}

bool PairingGroup::GtIsIdentity(const GtElement& a) const {
  Activate();
  gt_t ga;
  GtLoad(ga, a);
  bool res = (gt_is_unity(ga) != 0);
  gt_free(ga);
  return res;
}

bool PairingGroup::GtEqual(const GtElement& a, const GtElement& b) const {
  Activate();
  gt_t ga, gb;
  GtLoad(ga, a);
  GtLoad(gb, b);
  bool res = (gt_cmp(ga, gb) == RLC_EQ);
  gt_free(ga);
  gt_free(gb);
  return res;
}

GtElement PairingGroup::GtInv(const GtElement& a) const {
  Activate();
  gt_t ga, gr;
  gt_null(gr);
  gt_new(gr);
  GtLoad(ga, a);
  gt_inv(gr, ga);
  GtElement out = GtStore(gr);
  gt_free(ga);
  gt_free(gr);
  CheckRelic("gt_inv");
  return out;
}

GtElement PairingGroup::GtMul(const GtElement& a, const GtElement& b) const {
  Activate();
  gt_t ga, gb, gr;
  gt_null(gr);
  gt_new(gr);
  GtLoad(ga, a);
  GtLoad(gb, b);
  gt_mul(gr, ga, gb);
  GtElement out = GtStore(gr);
  gt_free(ga);
  gt_free(gb);
  gt_free(gr);
  CheckRelic("gt_mul");
  return out;
}

GtElement PairingGroup::GtDiv(const GtElement& a, const GtElement& b) const {
  Activate();
  gt_t ga, gb, inv_b, gr;
  gt_null(inv_b);
  gt_null(gr);
  gt_new(inv_b);
  gt_new(gr);
  GtLoad(ga, a);
  GtLoad(gb, b);
  gt_inv(inv_b, gb);
  gt_mul(gr, ga, inv_b);
  GtElement out = GtStore(gr);
  gt_free(ga);
  gt_free(gb);
  gt_free(inv_b);
  gt_free(gr);
  CheckRelic("gt_div");
  return out;
}

GtElement PairingGroup::GtPow(const GtElement& base, const Fp256& exp) const {
  Activate();
  if (exp.IsZero()) {
    return GtIdentity();
  }
  gt_t gb, gr;
  gt_null(gr);
  gt_new(gr);
  GtLoad(gb, base);
  bn_t e;
  bn_null(e);
  bn_new(e);
  Fp256ToBn(e, exp);
  gt_exp(gr, gb, e);
  GtElement out = GtStore(gr);
  bn_free(e);
  gt_free(gb);
  gt_free(gr);
  CheckRelic("gt_exp");
  return out;
}

GtElement PairingGroup::GtPowSim(const GtElement& a, const Fp256& e1,
                                 const GtElement& b, const Fp256& e2) const {
  Activate();
  gt_t ga, gb, gr;
  gt_null(gr);
  gt_new(gr);
  GtLoad(ga, a);
  GtLoad(gb, b);
  bn_t s1, s2;
  bn_null(s1);
  bn_null(s2);
  bn_new(s1);
  bn_new(s2);
  Fp256ToBn(s1, e1);
  Fp256ToBn(s2, e2);
  gt_exp_sim(gr, ga, s1, gb, s2);
  GtElement out = GtStore(gr);
  bn_free(s1);
  bn_free(s2);
  gt_free(ga);
  gt_free(gb);
  gt_free(gr);
  CheckRelic("gt_exp_sim");
  return out;
}

void PairingGroup::SerializeGtFixed(const GtElement& a,
                                    std::span<uint8_t> out386) const {
  if (out386.size() < GtElement::kWireSize) {
    throw std::invalid_argument(
        "PairingGroup::SerializeGtFixed: buffer < 386 bytes");
  }
  Activate();
  std::memset(out386.data(), 0, GtElement::kWireSize);
  gt_t ga;
  GtLoad(ga, a);
  int len_int = gt_size_bin(ga, 1);
  if (len_int <= 0 || static_cast<size_t>(len_int) > 384) {
    gt_free(ga);
    throw std::runtime_error(
        "PairingGroup::SerializeGtFixed: invalid encoded size");
  }
  uint16_t len = static_cast<uint16_t>(len_int);
  std::memcpy(out386.data(), &len, sizeof(len));
  gt_write_bin(out386.data() + sizeof(len), len, ga, 1);
  gt_free(ga);
  CheckRelic("gt_write_bin");
}

GtElement PairingGroup::DeserializeGtFixed(std::span<const uint8_t> in386) const {
  if (in386.size() < GtElement::kWireSize) {
    throw std::invalid_argument(
        "PairingGroup::DeserializeGtFixed: buffer < 386 bytes");
  }
  Activate();
  uint16_t len = 0;
  std::memcpy(&len, in386.data(), sizeof(len));
  if (len == 0 || len > 384) {
    throw std::runtime_error("PairingGroup::DeserializeGtFixed: corrupt length");
  }
  gt_t ga;
  gt_null(ga);
  gt_new(ga);
  gt_read_bin(ga, in386.data() + sizeof(len), len);
  GtElement out = GtStore(ga);
  gt_free(ga);
  CheckRelic("gt_read_bin");
  return out;
}

std::array<uint8_t, GtElement::kWireSize> PairingGroup::SerializeGt(
    const GtElement& a) const {
  std::array<uint8_t, GtElement::kWireSize> buf{};
  SerializeGtFixed(a, buf);
  return buf;
}

GtElement PairingGroup::Pairing(const EcPoint& p, const G2Point& q) const {
  Activate();
  if (g1_.IsInfinity(p) || G2IsInfinity(q)) {
    return GtIdentity();
  }
  gt_t r;
  gt_null(r);
  gt_new(r);
  pc_map(r, EpPtr(p), Ep2Ptr(q));
  GtElement out = GtStore(r);
  gt_free(r);
  CheckRelic("pc_map");
  return out;
}

GtElement PairingGroup::PairingSim(std::span<const EcPoint> p,
                                   std::span<const G2Point> q) const {
  if (p.size() != q.size()) {
    throw std::invalid_argument("PairingSim: size mismatch");
  }
  if (p.empty()) {
    return GtIdentity();
  }
  Activate();
  std::vector<g1_t> g1s(p.size());
  std::vector<g2_t> g2s(q.size());
  size_t active = 0;
  for (size_t i = 0; i < p.size(); ++i) {
    if (g1_.IsInfinity(p[i]) || G2IsInfinity(q[i])) continue;
    ep_copy(g1s[active], EpPtr(p[i]));
    ep2_copy(g2s[active], Ep2Ptr(q[i]));
    ++active;
  }
  if (active == 0) {
    return GtIdentity();
  }
  gt_t r;
  gt_null(r);
  gt_new(r);
  pc_map_sim(r, g1s.data(), g2s.data(), static_cast<int>(active));
  GtElement out = GtStore(r);
  gt_free(r);
  CheckRelic("pc_map_sim");
  return out;
}

}  // namespace oryxcpp
