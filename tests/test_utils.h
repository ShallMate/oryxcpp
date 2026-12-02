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

#include <chrono>
#include <exception>
#include <future>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "oryxcpp/net_channel.h"

namespace oryxcpp::testing {

inline void Require(bool cond, const std::string& msg) {
  if (!cond) {
    throw std::runtime_error("Test assertion failed: " + msg);
  }
}

template <typename Fn>
void RunParties(size_t world_size, Fn&& fn) {
  std::vector<std::future<void>> futs;
  futs.reserve(world_size);
  for (size_t i = 0; i < world_size; ++i) {
    futs.push_back(std::async(std::launch::async, [&, i]() { fn(i); }));
  }
  std::exception_ptr first_err;
  for (auto& f : futs) {
    try {
      f.get();
    } catch (...) {
      if (!first_err) first_err = std::current_exception();
    }
  }
  if (first_err) {
    std::rethrow_exception(first_err);
  }
}

template <typename T, typename Fn>
std::vector<T> RunPartiesCollect(size_t world_size, Fn&& fn) {
  std::vector<std::future<T>> futs;
  futs.reserve(world_size);
  for (size_t i = 0; i < world_size; ++i) {
    futs.push_back(std::async(std::launch::async, [&, i]() { return fn(i); }));
  }
  std::vector<T> results;
  results.reserve(world_size);
  std::exception_ptr first_err;
  for (auto& f : futs) {
    try {
      results.push_back(f.get());
    } catch (...) {
      if (!first_err) first_err = std::current_exception();
    }
  }
  if (first_err) {
    std::rethrow_exception(first_err);
  }
  return results;
}

inline void PrintStats(
    const CommStats& start_stats, const CommStats& end_stats,
    const std::chrono::high_resolution_clock::time_point& start_time,
    const std::chrono::high_resolution_clock::time_point& end_time,
    const std::string& label) {
  auto us =
      std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time)
          .count();
  auto delta = end_stats - start_stats;
  std::cout << "  [" << label << "] Time: " << (us / 1000.0) << " ms (" << us
            << " us) | Sent: " << delta.sent_bytes << " B ("
            << delta.sent_actions << " ops), Recv: " << delta.recv_bytes
            << " B (" << delta.recv_actions << " ops)\n";
}

}  // namespace oryxcpp::testing
