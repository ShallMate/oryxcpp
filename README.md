# oryxcpp

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
```

If the `libOTe` ecosystem is installed in a custom prefix, pass `-DORYX_LIBOTE_PREFIX=<path>`:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DORYX_LIBOTE_PREFIX=/path/to/libote_install
cmake --build build -j$(nproc)
```

Optional CMake options:
- `-DORYX_BUILD_TESTS=ON|OFF` (default `ON`)
- `-DORYX_BUILD_EXAMPLES=ON|OFF` (default `ON`)
- `-DORYX_USE_MARCH_NATIVE=ON|OFF` (default `ON`)

## Run Tests & Example

```bash
ctest --test-dir build --output-on-failure
```

Or run the executables directly:

```bash
./build/fp_mpc_test
./build/ec_mpc_test
./build/pairing_mpc_test
./build/oryx_mpc_test
./build/pii_demo
```

## Use in a CMake Project

```cmake
add_subdirectory(oryxcpp)
target_link_libraries(your_target PRIVATE oryxcpp::oryxcpp)
```

## Usage Examples

### 1. $\mathbb{F}_p$ (`SpdzMpcSystem`)

```cpp
#include <thread>
#include "oryxcpp/net_channel.h"
#include "oryxcpp/spdz_mpc.h"

auto nets = oryxcpp::MpcNetwork::SetupLocalNetworks(2);

auto run_party = [&](size_t rank) {
  oryxcpp::SpdzMpcSystem mpc(nets[rank], /*malicious_security=*/true);
  auto sa = (rank == 0) ? mpc.ShareMyValue(oryxcpp::Fp256::FromU64(10))
                        : mpc.ShareValue(oryxcpp::Fp256::Zero(), 0);
  auto sb = (rank == 1) ? mpc.ShareMyValue(oryxcpp::Fp256::FromU64(20))
                        : mpc.ShareValue(oryxcpp::Fp256::Zero(), 1);
  auto prod = mpc.Mul(sa, sb);
  oryxcpp::Fp256 res = mpc.Open(prod);  // 200
};

std::thread t0(run_party, 0), t1(run_party, 1);
t0.join();
t1.join();
```

### 2. Elliptic Curve & Bilinear Pairing (`OryxMpcSystem`)

```cpp
#include <thread>
#include "oryxcpp/net_channel.h"
#include "oryxcpp/oryx_mpc.h"

auto nets = oryxcpp::MpcNetwork::SetupLocalNetworks(2);
oryxcpp::PairingGroup pg;
oryxcpp::Fp256 x = oryxcpp::Fp256::FromU64(17);
oryxcpp::Fp256 y = oryxcpp::Fp256::FromU64(29);
oryxcpp::EcPoint p = pg.G1MulBase(oryxcpp::Fp256::FromU64(7));
oryxcpp::G2Point q = pg.G2MulBase(oryxcpp::Fp256::FromU64(11));

auto run_party = [&](size_t rank) {
  oryxcpp::OryxMpcSystem oryx(nets[rank], /*malicious_security=*/true,
                              oryxcpp::PreprocMode::LibOTe);
  auto sx = (rank == 0) ? oryx.FpShare(x, 0) : oryx.FpShare(oryxcpp::Fp256::Zero(), 0);
  auto sy = (rank == 1) ? oryx.FpShare(y, 1) : oryx.FpShare(oryxcpp::Fp256::Zero(), 1);
  auto sp = (rank == 0) ? oryx.G1Share(p, 0) : oryx.G1Share(pg.G1Infinity(), 0);
  auto sq = (rank == 1) ? oryx.G2Share(q, 1) : oryx.G2Share(pg.G2Infinity(), 1);

  auto sxp = oryx.G1Mul(sx, sp);
  auto syq = oryx.G2Mul(sy, sq);
  auto spair = oryx.Pairing(sxp, syq);
  oryxcpp::GtElement out = oryx.GTOpen(spair);
};

std::thread t0(run_party, 0), t1(run_party, 1);
t0.join();
t1.join();
```

### 3. Private Intersection Information (`PiiMultiParty`)

```cpp
#include "oryxcpp/pii.h"

auto nets = oryxcpp::MpcNetwork::SetupLocalNetworks(2);
// Inside each party's thread with its own std::vector<oryxcpp::PiiInput>:
oryxcpp::PiiOutput out = oryxcpp::PiiMultiParty(
    nets[rank], my_inputs, /*malicious_security=*/true,
    oryxcpp::PreprocMode::LibOTe);
```
