#include "appos_compose_scan.h"

#include <cstdio>
#include <cstdlib>
#include <utility>
#include <vector>

#define CHECK(condition)                                                     \
  do {                                                                       \
    if (!(condition)) {                                                      \
      std::fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__,     \
                   #condition);                                              \
      std::exit(1);                                                          \
    }                                                                        \
  } while (false)

using appos::ComposeScanner;
using Bytes = std::vector<uint8_t>;
using Posts = std::vector<std::pair<uint32_t, uint32_t>>;

static void word(Bytes& bytes, uint32_t value) {
  for (unsigned shift = 0; shift < 32; shift += 8) {
    bytes.push_back(static_cast<uint8_t>(value >> shift));
  }
}

static Bytes stream(uint32_t flags = 0) {
  Bytes bytes;
  word(bytes, flags);
  return bytes;
}

static void packet(Bytes& bytes, uint32_t opcode, const Bytes& payload = {}) {
  word(bytes, opcode);
  word(bytes, static_cast<uint32_t>(payload.size() + 8));
  bytes.insert(bytes.end(), payload.begin(), payload.end());
}

static Bytes devicePayload(uint32_t version, uint32_t display, uint32_t target) {
  Bytes device;
  word(device, version);
  if (version == 2) word(device, display);
  word(device, target);
  word(device, 0);  // numLayers
  Bytes payload;
  word(payload, static_cast<uint32_t>(device.size()));
  word(payload, static_cast<uint32_t>(device.size()));
  payload.insert(payload.end(), device.begin(), device.end());
  return payload;
}

static void compose(Bytes& bytes, uint32_t version, uint32_t display,
                    uint32_t target, uint32_t opcode = ComposeScanner::kRcCompose) {
  packet(bytes, opcode, devicePayload(version, display, target));
}

static void feed(ComposeScanner& scanner, const uint8_t* data, size_t n,
                 Posts& posts) {
  scanner.feed(data, n, [&](uint32_t display, uint32_t target) {
    posts.emplace_back(display, target);
  });
}

static Posts scan(const Bytes& bytes) {
  ComposeScanner scanner;
  Posts posts;
  feed(scanner, bytes.data(), bytes.size(), posts);
  CHECK(!scanner.broken());
  return posts;
}

static void test_v2_displays() {
  Bytes bytes = stream();
  compose(bytes, 2, 0, 0x12345678);
  compose(bytes, 2, 1, 0xabcdef01);
  CHECK((scan(bytes) == Posts{{0, 0x12345678}, {1, 0xabcdef01}}));
}

static void test_v1_display_zero() {
  Bytes bytes = stream();
  compose(bytes, 1, 99, 0xfedcba98);
  CHECK((scan(bytes) == Posts{{0, 0xfedcba98}}));
}

static void test_async() {
  Bytes bytes = stream();
  compose(bytes, 2, 7, 0x87654321, ComposeScanner::kRcComposeAsync);
  compose(bytes, 1, 99, 42, ComposeScanner::kRcComposeAsync);
  CHECK((scan(bytes) == Posts{{7, 0x87654321}, {0, 42}}));
}

static void test_without_post() {
  Bytes bytes = stream();
  compose(bytes, 1, 0, 11, 10060);
  compose(bytes, 2, 1, 12, 10061);
  compose(bytes, 2, 0, 13);
  CHECK((scan(bytes) == Posts{{0, 13}}));
}

static void test_gles_packets() {
  Bytes bytes = stream();
  Bytes payload;
  word(payload, ComposeScanner::kRcCompose);
  word(payload, 28);
  const Bytes device = devicePayload(2, 9, 88);
  payload.insert(payload.end(), device.begin(), device.end());
  packet(bytes, 2048, payload);
  packet(bytes, 1500, payload);
  compose(bytes, 2, 1, 33);
  CHECK((scan(bytes) == Posts{{1, 33}}));
}

static void test_flags() {
  Bytes bytes = stream(ComposeScanner::kRcCompose);
  compose(bytes, 2, 1, 73);
  ComposeScanner scanner;
  Posts posts;
  feed(scanner, bytes.data(), 4, posts);
  CHECK(scanner.packets() == 0);
  CHECK(posts.empty());
  feed(scanner, bytes.data() + 4, bytes.size() - 4, posts);
  CHECK((posts == Posts{{1, 73}}));
  CHECK(scanner.packets() == 1);
}

static void test_chunking() {
  Bytes bytes = stream(ComposeScanner::kRcCompose);
  packet(bytes, 2048, Bytes{1, 2, 3});
  compose(bytes, 1, 0, 0x11223344);
  packet(bytes, 1500);
  compose(bytes, 2, 1, 0x55667788, ComposeScanner::kRcComposeAsync);
  compose(bytes, 2, 2, 99, 10060);
  compose(bytes, 2, 0, 0xaabbccdd);
  const Posts expected{{0, 0x11223344}, {1, 0x55667788}, {0, 0xaabbccdd}};
  CHECK(scan(bytes) == expected);

  ComposeScanner byteScanner;
  Posts bytePosts;
  for (const uint8_t& byte : bytes) feed(byteScanner, &byte, 1, bytePosts);
  CHECK(bytePosts == expected);
  CHECK(byteScanner.packets() == 6);
  CHECK(!byteScanner.broken());

  for (size_t offset = 0; offset <= bytes.size(); ++offset) {
    ComposeScanner scanner;
    Posts posts;
    feed(scanner, bytes.data(), offset, posts);
    feed(scanner, bytes.data() + offset, bytes.size() - offset, posts);
    CHECK(posts == expected);
    CHECK(scanner.packets() == 6);
    CHECK(!scanner.broken());
  }
}

static void test_large_packet() {
  Bytes bytes = stream();
  Bytes payload((1u << 20) - 8, 0x55);
  packet(bytes, 2048, payload);
  compose(bytes, 2, 1, 0x10203040);
  ComposeScanner scanner;
  Posts posts;
  for (size_t offset = 0; offset < bytes.size();) {
    const size_t left = bytes.size() - offset;
    const size_t take = left < 997 ? left : 997;
    feed(scanner, bytes.data() + offset, take, posts);
    offset += take;
  }
  CHECK((posts == Posts{{1, 0x10203040}}));
  CHECK(scanner.packets() == 2);
  CHECK(!scanner.broken());
}

static void test_unknown_version() {
  Bytes bytes = stream();
  compose(bytes, 3, 0, 44);
  compose(bytes, 2, 1, 45);
  CHECK((scan(bytes) == Posts{{1, 45}}));
}

static void test_too_small_sizes() {
  for (uint32_t size = 0; size < 8; ++size) {
    Bytes bytes = stream();
    word(bytes, ComposeScanner::kRcCompose);
    word(bytes, size);
    compose(bytes, 2, 0, 66);
    ComposeScanner scanner;
    Posts posts;
    feed(scanner, bytes.data(), bytes.size(), posts);
    CHECK(scanner.broken());
    CHECK(scanner.packets() == 1);
    CHECK(posts.empty());
    feed(scanner, bytes.data(), bytes.size(), posts);
    CHECK(posts.empty());
    CHECK(scanner.packets() == 1);
  }
}

static void test_too_large_size() {
  Bytes bytes = stream();
  compose(bytes, 2, 1, 65);
  word(bytes, 2048);
  word(bytes, ComposeScanner::kMaxPacket + 1);
  compose(bytes, 2, 0, 66);
  ComposeScanner scanner;
  Posts posts;
  feed(scanner, bytes.data(), bytes.size(), posts);
  CHECK(scanner.broken());
  CHECK(scanner.packets() == 2);
  CHECK((posts == Posts{{1, 65}}));
  feed(scanner, bytes.data(), bytes.size(), posts);
  CHECK(scanner.packets() == 2);
  CHECK((posts == Posts{{1, 65}}));
}

static void test_short_device_words() {
  for (uint32_t version : {1u, 2u}) {
    const size_t needed = version == 1 ? 16 : 20;
    for (size_t length = 0; length < needed; ++length) {
      Bytes bytes = stream();
      Bytes shortPayload = devicePayload(version, 0, 77);
      shortPayload.resize(length);
      packet(bytes, ComposeScanner::kRcCompose, shortPayload);
      compose(bytes, 2, 1, 78);
      ComposeScanner scanner;
      Posts posts;
      for (const uint8_t& byte : bytes) feed(scanner, &byte, 1, posts);
      CHECK((posts == Posts{{1, 78}}));
      CHECK(scanner.packets() == 2);
      CHECK(!scanner.broken());
    }
  }
}

static void test_packet_count() {
  ComposeScanner scanner;
  Posts posts;
  CHECK(scanner.packets() == 0);
  CHECK(!scanner.broken());
  Bytes bytes = stream();
  packet(bytes, 2048);
  packet(bytes, ComposeScanner::kRcCompose);
  compose(bytes, 2, 0, 91);
  feed(scanner, bytes.data(), 4 + 7, posts);
  CHECK(scanner.packets() == 0);
  feed(scanner, bytes.data() + 11, 1, posts);
  CHECK(scanner.packets() == 1);
  feed(scanner, bytes.data() + 12, 8, posts);
  CHECK(scanner.packets() == 2);
  feed(scanner, bytes.data() + 20, 8, posts);
  CHECK(scanner.packets() == 3);
  CHECK(posts.empty());
  feed(scanner, bytes.data() + 28, bytes.size() - 28, posts);
  CHECK(scanner.packets() == 3);
  CHECK((posts == Posts{{0, 91}}));
}

static void checkEarlyReport(uint32_t version, size_t needed) {
  Bytes bytes = stream();
  Bytes payload = devicePayload(version, 0xfedcba98, 0xabcdef12);
  payload.resize(128, 0xaa);  // Layers/checksum-like trailing bytes.
  packet(bytes, ComposeScanner::kRcCompose, payload);
  ComposeScanner scanner;
  Posts posts;
  const size_t targetEnd = 4 + 8 + needed;
  feed(scanner, bytes.data(), targetEnd - 1, posts);
  CHECK(posts.empty());
  CHECK(scanner.packets() == 1);
  feed(scanner, bytes.data() + targetEnd - 1, 1, posts);
  const Posts expected{{version == 1 ? 0 : 0xfedcba98, 0xabcdef12}};
  CHECK(posts == expected);
  for (size_t i = targetEnd; i < bytes.size(); ++i) {
    feed(scanner, bytes.data() + i, 1, posts);
    CHECK(posts == expected);
  }
  CHECK(!scanner.broken());
}

static void test_early_report_v1() {
  checkEarlyReport(1, 16);
}

static void test_early_report_v2() {
  checkEarlyReport(2, 20);
}

static void test_empty_feeds() {
  ComposeScanner scanner;
  Posts posts;
  feed(scanner, nullptr, 0, posts);
  Bytes bytes = stream();
  compose(bytes, 2, 0, 23);
  for (const uint8_t& byte : bytes) {
    feed(scanner, nullptr, 0, posts);
    feed(scanner, &byte, 1, posts);
  }
  feed(scanner, nullptr, 0, posts);
  CHECK((posts == Posts{{0, 23}}));
  CHECK(scanner.packets() == 1);
  CHECK(!scanner.broken());
}

static void test_max_packet_size() {
  Bytes bytes = stream();
  word(bytes, ComposeScanner::kRcCompose);
  word(bytes, ComposeScanner::kMaxPacket);
  const Bytes payload = devicePayload(2, 1, 24);
  bytes.insert(bytes.end(), payload.begin(), payload.end());
  ComposeScanner scanner;
  Posts posts;
  feed(scanner, bytes.data(), bytes.size(), posts);
  CHECK((posts == Posts{{1, 24}}));
  CHECK(scanner.packets() == 1);
  CHECK(!scanner.broken());
}

int main() {
  unsigned passed = 0;
#define RUN(name)                      \
  do {                                 \
    test_##name();                     \
    std::printf("ok %s\n", #name);     \
    ++passed;                          \
  } while (false)
  RUN(v2_displays);
  RUN(v1_display_zero);
  RUN(async);
  RUN(without_post);
  RUN(gles_packets);
  RUN(flags);
  RUN(chunking);
  RUN(large_packet);
  RUN(unknown_version);
  RUN(too_small_sizes);
  RUN(too_large_size);
  RUN(short_device_words);
  RUN(packet_count);
  RUN(early_report_v1);
  RUN(early_report_v2);
  RUN(empty_feeds);
  RUN(max_packet_size);
#undef RUN
  std::printf("all %u passed\n", passed);
  return 0;
}
