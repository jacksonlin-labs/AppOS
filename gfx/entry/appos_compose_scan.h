// Copyright 2026 The AppOS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
//
// AppOS M3-07: follows one guest `opengles` pipe stream ([u32 clientFlags], then
// [u32 opcode][u32 totalSize] packets) and reports each rcCompose / rcComposeAsync with
// the display and target ColorBuffer its ComposeDevice names, so appos_gfx.cpp can post
// display 0 as the emulator's CONFIG_AEMU build does.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace appos {

class ComposeScanner {
 public:
  static constexpr uint32_t kRcCompose = 10037, kRcComposeAsync = 10058;
  static constexpr uint32_t kMaxPacket = 256u << 20;

  // Feed ordered guest bytes, including empty pieces. Report as soon as the
  // target arrives, even when the packet body is still incomplete.
  template <class F>
  void feed(const uint8_t* data, size_t n, F&& onPost) {
    while (n != 0 && !broken_) {
      if (flagsLeft_ != 0) {
        const size_t take = smaller(n, flagsLeft_);
        flagsLeft_ -= take;
        data += take;
        n -= take;
        continue;
      }

      if (remaining_ == 0) {
        const size_t take = smaller(n, sizeof(header_) - headerUsed_);
        std::memcpy(header_ + headerUsed_, data, take);
        headerUsed_ += take;
        data += take;
        n -= take;
        if (headerUsed_ != sizeof(header_)) continue;

        headerUsed_ = 0;
        ++packets_;
        const uint32_t total = readLe(header_ + 4);
        if (total < 8 || total > kMaxPacket) {
          broken_ = true;
          return;
        }
        const uint32_t opcode = readLe(header_);
        collect_ = opcode == kRcCompose || opcode == kRcComposeAsync;
        payloadUsed_ = 0;
        remaining_ = total - 8;
        continue;
      }

      size_t take = smaller(n, remaining_);
      if (collect_) {
        // Stop at each device-word boundary so v1 reports at byte 16.
        const size_t boundary = payloadUsed_ < 12 ? 12 :
                                payloadUsed_ < 16 ? 16 : 20;
        take = smaller(take, boundary - payloadUsed_);
        std::memcpy(payload_ + payloadUsed_, data, take);
        payloadUsed_ += take;
      }
      data += take;
      n -= take;
      remaining_ -= static_cast<uint32_t>(take);

      if (collect_) {
        if (payloadUsed_ == 16 && readLe(payload_ + 8) == 1) {
          onPost(uint32_t{0}, readLe(payload_ + 12));
        } else if (payloadUsed_ == 20 && readLe(payload_ + 8) == 2) {
          onPost(readLe(payload_ + 12), readLe(payload_ + 16));
        }
        if (payloadUsed_ == sizeof(payload_)) collect_ = false;
      }
    }
  }

  bool broken() const { return broken_; }
  // Includes a complete header whose invalid size breaks framing.
  uint64_t packets() const { return packets_; }

 private:
  static size_t smaller(size_t a, size_t b) { return a < b ? a : b; }

  static uint32_t readLe(const uint8_t* data) {
    uint8_t bytes[4];
    std::memcpy(bytes, data, sizeof(bytes));
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
  }

  uint8_t header_[8]{};
  uint8_t payload_[20]{};
  size_t flagsLeft_ = 4;
  size_t headerUsed_ = 0;
  size_t payloadUsed_ = 0;
  uint32_t remaining_ = 0;
  uint64_t packets_ = 0;
  bool collect_ = false;
  bool broken_ = false;
};

}  // namespace appos
