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

#include "oryxcpp/net_channel.h"

#include <coproto/Socket/LocalAsyncSock.h>
#include <macoro/when_all.h>

#include <stdexcept>
#include <utility>

namespace oryxcpp {

MpcNetwork::MpcNetwork(size_t rank, size_t world_size,
                       std::vector<coproto::Socket> peers)
    : rank_(rank), world_size_(world_size), peers_(std::move(peers)) {
  if (world_size_ == 0 || rank_ >= world_size_) {
    throw std::invalid_argument("MpcNetwork: invalid rank or world_size");
  }
  if (peers_.size() != world_size_) {
    throw std::invalid_argument("MpcNetwork: peers size mismatch");
  }
}

std::vector<std::shared_ptr<MpcNetwork>> MpcNetwork::SetupLocalNetworks(
    size_t world_size) {
  if (world_size == 0) {
    throw std::invalid_argument("SetupLocalNetworks: world_size must be > 0");
  }
  std::vector<std::vector<coproto::Socket>> mesh(world_size);
  for (size_t i = 0; i < world_size; ++i) {
    mesh[i].resize(world_size);
  }
  for (size_t i = 0; i < world_size; ++i) {
    for (size_t j = i + 1; j < world_size; ++j) {
      auto pair = coproto::LocalAsyncSocket::makePair();
      mesh[i][j] = std::move(pair[0]);
      mesh[j][i] = std::move(pair[1]);
    }
  }
  std::vector<std::shared_ptr<MpcNetwork>> nets;
  nets.reserve(world_size);
  for (size_t i = 0; i < world_size; ++i) {
    nets.push_back(
        std::make_shared<MpcNetwork>(i, world_size, std::move(mesh[i])));
  }
  return nets;
}

coproto::Socket& MpcNetwork::Peer(size_t peer_rank) {
  if (peer_rank >= world_size_ || peer_rank == rank_) {
    throw std::invalid_argument("MpcNetwork::Peer: invalid peer_rank");
  }
  return peers_[peer_rank];
}

std::shared_ptr<MpcNetwork> MpcNetwork::Fork() {
  std::vector<coproto::Socket> forked(world_size_);
  for (size_t j = 0; j < world_size_; ++j) {
    if (j != rank_) {
      forked[j] = peers_[j].fork();
    }
  }
  return std::make_shared<MpcNetwork>(rank_, world_size_, std::move(forked));
}

coproto::task<void> MpcNetwork::ExchangeWithPeer(
    size_t peer, std::vector<uint8_t> send_buf,
    std::span<uint8_t> recv_buf) {
  if (send_buf.size() != recv_buf.size()) {
    throw std::invalid_argument(
        "ExchangeWithPeer: send and recv buffer sizes must match");
  }
  if (send_buf.empty()) co_return;
  auto& sock = Peer(peer);
  sent_actions_.fetch_add(1, std::memory_order_relaxed);
  recv_actions_.fetch_add(1, std::memory_order_relaxed);
  auto res = co_await macoro::when_all_ready(sock.send(std::move(send_buf)),
                                           sock.recv(recv_buf));
  std::get<0>(res).result();
  std::get<1>(res).result();
  co_await sock.flush();
}

coproto::task<std::vector<std::vector<uint8_t>>> MpcNetwork::ExchangeAllFixed(
    std::span<const uint8_t> send_buf) {
  std::vector<std::vector<uint8_t>> recvs(world_size_);
  if (world_size_ <= 1 || send_buf.empty()) {
    co_return recvs;
  }

  std::vector<coproto::task<void>> tasks;
  tasks.reserve(world_size_ - 1);
  for (size_t j = 0; j < world_size_; ++j) {
    if (j == rank_) continue;
    recvs[j].resize(send_buf.size());
    tasks.push_back(ExchangeWithPeer(
        j, std::vector<uint8_t>(send_buf.begin(), send_buf.end()), recvs[j]));
  }
  auto results = co_await macoro::when_all_ready(std::move(tasks));
  for (auto& r : results) {
    r.result();
  }
  co_return recvs;
}

coproto::task<void> MpcNetwork::ExchangeVarWithPeer(
    size_t peer, std::vector<uint8_t> send_buf,
    std::vector<uint8_t>& recv_buf) {
  auto& sock = Peer(peer);
  sent_actions_.fetch_add(1, std::memory_order_relaxed);
  recv_actions_.fetch_add(1, std::memory_order_relaxed);
  auto res = co_await macoro::when_all_ready(sock.send(std::move(send_buf)),
                                           sock.recvResize(recv_buf));
  std::get<0>(res).result();
  std::get<1>(res).result();
  co_await sock.flush();
}

coproto::task<void> MpcNetwork::SendToPeer(size_t peer,
                                           std::vector<uint8_t> data) {
  auto& sock = Peer(peer);
  sent_actions_.fetch_add(1, std::memory_order_relaxed);
  co_await sock.send(std::move(data));
  co_await sock.flush();
}

coproto::task<std::vector<std::vector<uint8_t>>>
MpcNetwork::ExchangeAllVariable(std::span<const uint8_t> send_buf) {
  std::vector<std::vector<uint8_t>> recvs(world_size_);
  if (world_size_ <= 1) {
    co_return recvs;
  }

  std::vector<coproto::task<void>> tasks;
  tasks.reserve(world_size_ - 1);
  for (size_t j = 0; j < world_size_; ++j) {
    if (j == rank_) continue;
    tasks.push_back(ExchangeVarWithPeer(
        j, std::vector<uint8_t>(send_buf.begin(), send_buf.end()), recvs[j]));
  }
  auto results = co_await macoro::when_all_ready(std::move(tasks));
  for (auto& r : results) {
    r.result();
  }
  co_return recvs;
}

coproto::task<std::vector<uint8_t>> MpcNetwork::ScatterFixed(
    size_t root, const std::vector<std::vector<uint8_t>>& per_party_send,
    size_t elem_bytes) {
  if (root >= world_size_) {
    throw std::invalid_argument("ScatterFixed: invalid root");
  }
  if (world_size_ == 1) {
    co_return per_party_send.empty() ? std::vector<uint8_t>{}
                                     : per_party_send[0];
  }

  if (rank_ == root) {
    if (per_party_send.size() != world_size_) {
      throw std::invalid_argument(
          "ScatterFixed: per_party_send size != world_size");
    }
    std::vector<coproto::task<void>> tasks;
    tasks.reserve(world_size_ - 1);
    for (size_t j = 0; j < world_size_; ++j) {
      if (j == rank_) continue;
      tasks.push_back(SendToPeer(j, per_party_send[j]));
    }
    auto results = co_await macoro::when_all_ready(std::move(tasks));
    for (auto& r : results) {
      r.result();
    }
    co_return per_party_send[rank_];
  } else {
    std::vector<uint8_t> out(elem_bytes);
    if (elem_bytes > 0) {
      recv_actions_.fetch_add(1, std::memory_order_relaxed);
      co_await Peer(root).recv(out);
    }
    co_return out;
  }
}

coproto::task<std::vector<uint8_t>> MpcNetwork::BroadcastFixed(
    size_t root, std::span<const uint8_t> data, size_t elem_bytes) {
  if (root >= world_size_) {
    throw std::invalid_argument("BroadcastFixed: invalid root");
  }
  if (rank_ == root) {
    if (world_size_ > 1 && elem_bytes > 0) {
      std::vector<coproto::task<void>> tasks;
      tasks.reserve(world_size_ - 1);
      for (size_t j = 0; j < world_size_; ++j) {
        if (j == rank_) continue;
        tasks.push_back(
            SendToPeer(j, std::vector<uint8_t>(data.begin(), data.end())));
      }
      auto results = co_await macoro::when_all_ready(std::move(tasks));
      for (auto& r : results) {
        r.result();
      }
    }
    co_return std::vector<uint8_t>(data.begin(), data.end());
  } else {
    std::vector<uint8_t> out(elem_bytes);
    if (elem_bytes > 0) {
      recv_actions_.fetch_add(1, std::memory_order_relaxed);
      co_await Peer(root).recv(out);
    }
    co_return out;
  }
}

coproto::task<std::vector<uint8_t>> MpcNetwork::BroadcastVariable(
    size_t root, std::span<const uint8_t> data) {
  if (root >= world_size_) {
    throw std::invalid_argument("BroadcastVariable: invalid root");
  }
  if (rank_ == root) {
    if (world_size_ > 1) {
      std::vector<coproto::task<void>> tasks;
      tasks.reserve(world_size_ - 1);
      for (size_t j = 0; j < world_size_; ++j) {
        if (j == rank_) continue;
        tasks.push_back(
            SendToPeer(j, std::vector<uint8_t>(data.begin(), data.end())));
      }
      auto results = co_await macoro::when_all_ready(std::move(tasks));
      for (auto& r : results) {
        r.result();
      }
    }
    co_return std::vector<uint8_t>(data.begin(), data.end());
  } else {
    std::vector<uint8_t> out;
    recv_actions_.fetch_add(1, std::memory_order_relaxed);
    co_await Peer(root).recvResize(out);
    co_return out;
  }
}

coproto::task<void> MpcNetwork::FlushAll() {
  for (size_t j = 0; j < world_size_; ++j) {
    if (j != rank_) {
      co_await peers_[j].flush();
    }
  }
}

coproto::task<void> MpcNetwork::CloseAll() {
  for (size_t j = 0; j < world_size_; ++j) {
    if (j != rank_) {
      co_await peers_[j].close();
    }
  }
}

size_t MpcNetwork::BytesSent() const {
  size_t total = 0;
  for (size_t j = 0; j < world_size_; ++j) {
    if (j != rank_) {
      total += const_cast<coproto::Socket&>(peers_[j]).bytesSent();
    }
  }
  return total;
}

size_t MpcNetwork::BytesReceived() const {
  size_t total = 0;
  for (size_t j = 0; j < world_size_; ++j) {
    if (j != rank_) {
      total += const_cast<coproto::Socket&>(peers_[j]).bytesReceived();
    }
  }
  return total;
}

CommStats MpcNetwork::GetStats() const {
  return {
      BytesSent(),
      BytesReceived(),
      sent_actions_.load(std::memory_order_relaxed),
      recv_actions_.load(std::memory_order_relaxed),
  };
}

CommStats MpcNetwork::GetTotalStats(
    const std::vector<std::shared_ptr<MpcNetwork>>& nets) {
  CommStats total;
  for (const auto& net : nets) {
    if (!net) continue;
    auto s = net->GetStats();
    total.sent_bytes += s.sent_bytes;
    total.recv_bytes += s.recv_bytes;
    total.sent_actions += s.sent_actions;
    total.recv_actions += s.recv_actions;
  }
  return total;
}

}  // namespace oryxcpp
