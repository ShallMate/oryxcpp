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

namespace oryxcpp {

OryxMpcSystem::OryxMpcSystem(std::shared_ptr<MpcNetwork> net,
                             bool malicious_security, PreprocMode mode)
    : net_(std::move(net)), malicious_security_(malicious_security) {
  pairing_ = std::make_shared<PairingMpcSystem>(net_, malicious_security_,
                                                nullptr, mode);
  fp_ = pairing_->ScalarMpc();
  ec_ = std::make_shared<EcMpcSystem>(net_, CurveType::BnP254,
                                      malicious_security_, fp_, mode);
}

}  // namespace oryxcpp
