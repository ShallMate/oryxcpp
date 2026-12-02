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

#include <coproto/Common/macoro.h>
#include <coproto/Socket/Socket.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace oryxcpp {

struct CommStats {
  size_t sent_bytes = 0;
  size_t recv_bytes = 0;
  size_t sent_actions = 0;
  size_t recv_actions = 0;

  CommStats operator-(const CommStats& rhs) const {
    return {
        sent_bytes - rhs.sent_bytes,
        recv_bytes - rhs.recv_bytes,
        sent_actions - rhs.sent_actions,
        recv_actions - rhs.recv_actions,
    };
  }
};

// Full-duplex N-party communication mesh built on coproto::Socket and macoro.
// Every peer pair (i, j) communicates over a dedicated coproto::Socket (which
// can be LocalAsyncSocket for in-process testing or AsioSocket for TCP).
class MpcNetwork {
 public:
  MpcNetwork(size_t rank, size_t world_size, std::vector<coproto::Socket> peers);

  // Creates an N-party in-process network mesh using coproto::LocalAsyncSocket.
  static std::vector<std::shared_ptr<MpcNetwork>> SetupLocalNetworks(
      size_t world_size);

  size_t Rank() const { return rank_; }
  size_t WorldSize() const { return world_size_; }

  coproto::Socket& Peer(size_t peer_rank);
  std::shared_ptr<MpcNetwork> Fork();

  // Pairwise symmetric exchange of fixed-size payloads.
  coproto::task<void> ExchangeWithPeer(size_t peer,
                                       std::vector<uint8_t> send_buf,
                                       std::span<uint8_t> recv_buf);

  // Full-duplex 1-round all-to-all exchange of fixed-size payloads.
  // Returns a vector of size world_size_ where [rank_] is empty and [j] holds
  // the bytes received from party j.
  coproto::task<std::vector<std::vector<uint8_t>>> ExchangeAllFixed(
      std::span<const uint8_t> send_buf);

  // Full-duplex 1-round all-to-all exchange of variable-size payloads.
  coproto::task<std::vector<std::vector<uint8_t>>> ExchangeAllVariable(
      std::span<const uint8_t> send_buf);

  // Root scatters distinct fixed-size buffers to all peers in 1 concurrent round.
  // Returns rank_'s own buffer.
  coproto::task<std::vector<uint8_t>> ScatterFixed(
      size_t root, const std::vector<std::vector<uint8_t>>& per_party_send,
      size_t elem_bytes);

  // Root broadcasts a fixed-size buffer to all peers concurrently in 1 round.
  coproto::task<std::vector<uint8_t>> BroadcastFixed(
      size_t root, std::span<const uint8_t> data, size_t elem_bytes);

  // Root broadcasts a variable-size buffer to all peers concurrently in 1 round.
  coproto::task<std::vector<uint8_t>> BroadcastVariable(
      size_t root, std::span<const uint8_t> data);

  coproto::task<void> FlushAll();
  coproto::task<void> CloseAll();

  size_t BytesSent() const;
  size_t BytesReceived() const;
  CommStats GetStats() const;

  static CommStats GetTotalStats(
      const std::vector<std::shared_ptr<MpcNetwork>>& nets);

 private:
  coproto::task<void> ExchangeVarWithPeer(size_t peer,
                                          std::vector<uint8_t> send_buf,
                                          std::vector<uint8_t>& recv_buf);
  coproto::task<void> SendToPeer(size_t peer, std::vector<uint8_t> data);

  size_t rank_;
  size_t world_size_;
  std::vector<coproto::Socket> peers_;
  std::atomic<size_t> sent_actions_{0};
  std::atomic<size_t> recv_actions_{0};
};

}  // namespace oryxcpp
