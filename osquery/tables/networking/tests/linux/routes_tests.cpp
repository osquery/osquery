/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>

namespace osquery {
namespace tables {

void genNetlinkRoutes(const struct nlmsghdr* netlink_msg, QueryData& results);
Status readNetlinkRoutes(int socket_fd,
                         __u32 seq,
                         QueryData& results,
                         bool& interrupted);
Status dumpNetlinkRoutes(int socket_fd, QueryData& results);

namespace {

// Appends an rtattr (header + payload) to the message body, optionally
// padding the body to the rtattr alignment so a following attribute starts
// correctly. A final attribute is appended unpadded so a truncated payload
// really ends the buffer.
void appendAttr(std::vector<char>& body,
                int type,
                const std::vector<char>& payload,
                bool pad) {
  struct rtattr attr;
  attr.rta_len = RTA_LENGTH(payload.size());
  attr.rta_type = type;
  const auto* attr_bytes = reinterpret_cast<const char*>(&attr);
  body.insert(body.end(), attr_bytes, attr_bytes + sizeof(attr));
  body.insert(body.end(), payload.begin(), payload.end());
  if (pad) {
    while (body.size() % RTA_ALIGNTO != 0) {
      body.push_back('\0');
    }
  }
}

// Builds an RTM_NEWROUTE message out of the given attributes; the last
// attribute is never padded.
std::vector<char> makeRouteMessage(
    int family, const std::vector<std::pair<int, std::vector<char>>>& attrs) {
  std::vector<char> body;
  for (size_t i = 0; i < attrs.size(); i++) {
    appendAttr(body, attrs[i].first, attrs[i].second, i + 1 < attrs.size());
  }

  struct rtmsg message;
  memset(&message, 0, sizeof(message));
  message.rtm_family = family;
  message.rtm_dst_len = 32;
  message.rtm_table = RT_TABLE_MAIN;
  message.rtm_protocol = RTPROT_STATIC;
  message.rtm_scope = RT_SCOPE_UNIVERSE;
  message.rtm_type = RTN_UNICAST;

  std::vector<char> buffer(NLMSG_HDRLEN + sizeof(message) + body.size(), '\0');
  struct nlmsghdr header;
  memset(&header, 0, sizeof(header));
  header.nlmsg_len = static_cast<__u32>(buffer.size());
  header.nlmsg_type = RTM_NEWROUTE;
  header.nlmsg_flags = NLM_F_REQUEST;
  memcpy(buffer.data(), &header, sizeof(header));
  memcpy(buffer.data() + NLMSG_HDRLEN, &message, sizeof(message));
  memcpy(
      buffer.data() + NLMSG_HDRLEN + sizeof(message), body.data(), body.size());
  return buffer;
}

std::vector<char> bytes(std::initializer_list<unsigned char> init) {
  return std::vector<char>(init.begin(), init.end());
}

} // namespace

class RoutesNetlinkTests : public testing::Test {};

// Plays the kernel side of a route dump over a socket pair, which keeps
// datagram boundaries the same way a netlink socket does.
class RoutesDumpTests : public testing::Test {
 protected:
  static constexpr __u32 kSeq{7};

  void SetUp() override {
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds_), 0);
  }

  void TearDown() override {
    close(fds_[0]);
    close(fds_[1]);
  }

  static void appendMessage(std::vector<char>& datagram,
                            std::vector<char> message,
                            int type,
                            __u32 seq = kSeq,
                            int flags = NLM_F_MULTI) {
    auto* header = reinterpret_cast<struct nlmsghdr*>(message.data());
    header->nlmsg_type = type;
    header->nlmsg_flags = flags;
    header->nlmsg_seq = seq;
    header->nlmsg_pid = getpid();
    message.resize(NLMSG_ALIGN(message.size()));
    datagram.insert(datagram.end(), message.begin(), message.end());
  }

  static void appendRoutes(std::vector<char>& datagram,
                           size_t count,
                           __u32 seq = kSeq,
                           int flags = NLM_F_MULTI) {
    for (size_t i = 0; i < count; i++) {
      appendMessage(
          datagram,
          makeRouteMessage(AF_INET, {{RTA_DST, bytes({10, 0, 0, 1})}}),
          RTM_NEWROUTE,
          seq,
          flags);
    }
  }

  static void appendDone(std::vector<char>& datagram,
                         int dump_status = 0,
                         __u32 seq = kSeq) {
    std::vector<char> message(NLMSG_LENGTH(sizeof(dump_status)), '\0');
    struct nlmsghdr header;
    memset(&header, 0, sizeof(header));
    header.nlmsg_len = static_cast<__u32>(message.size());
    memcpy(message.data(), &header, sizeof(header));
    memcpy(message.data() + NLMSG_HDRLEN, &dump_status, sizeof(dump_status));
    appendMessage(datagram, message, NLMSG_DONE, seq);
  }

  void sendDone() {
    std::vector<char> datagram;
    appendDone(datagram);
    sendDatagram(datagram);
  }

  void sendDatagram(const std::vector<char>& datagram) {
    ASSERT_EQ(send(fds_[1], datagram.data(), datagram.size(), MSG_DONTWAIT),
              static_cast<ssize_t>(datagram.size()));
  }

  // Queues a whole dump, as the reply to the request with this number.
  void sendDump(__u32 seq, size_t routes, int flags = NLM_F_MULTI) {
    std::vector<char> datagram;
    appendRoutes(datagram, routes, seq, flags);
    appendDone(datagram, 0, seq);
    sendDatagram(datagram);
  }

  // Number of dump requests the reader sent.
  size_t countRequests() {
    size_t count = 0;
    char request[256];
    while (recv(fds_[1], request, sizeof(request), MSG_DONTWAIT) > 0) {
      count++;
    }
    return count;
  }

  Status read() {
    bool interrupted = false;
    return readNetlinkRoutes(fds_[0], kSeq, results_, interrupted);
  }

  int fds_[2]{-1, -1};
  QueryData results_;
};

// The dump is larger than the 64 KiB read buffer; every route must be there.
TEST_F(RoutesDumpTests, dump_larger_than_buffer) {
  constexpr size_t kDatagrams{5};
  constexpr size_t kRoutesPerDatagram{800};
  size_t total_bytes = 0;
  for (size_t i = 0; i < kDatagrams; i++) {
    std::vector<char> datagram;
    appendRoutes(datagram, kRoutesPerDatagram);
    total_bytes += datagram.size();
    sendDatagram(datagram);
  }
  ASSERT_GT(total_bytes, 2U * 64U * 1024U);
  sendDone();

  EXPECT_TRUE(read().ok());
  EXPECT_EQ(results_.size(), kDatagrams * kRoutesPerDatagram);
}

// The end of the dump can share a datagram with the last routes.
TEST_F(RoutesDumpTests, done_after_routes_in_same_datagram) {
  std::vector<char> datagram;
  appendRoutes(datagram, 2);
  appendDone(datagram);
  sendDatagram(datagram);

  EXPECT_TRUE(read().ok());
  EXPECT_EQ(results_.size(), 2U);
}

TEST_F(RoutesDumpTests, ignores_other_sequence_numbers) {
  std::vector<char> datagram;
  appendRoutes(datagram, 3, kSeq + 1);
  appendRoutes(datagram, 1);
  appendDone(datagram);
  sendDatagram(datagram);

  EXPECT_TRUE(read().ok());
  EXPECT_EQ(results_.size(), 1U);
}

// Routes changed during the first dump, so only the second one counts.
TEST_F(RoutesDumpTests, interrupted_dump_is_read_again) {
  sendDump(1, 2, NLM_F_MULTI | NLM_F_DUMP_INTR);
  sendDump(2, 1);

  EXPECT_TRUE(dumpNetlinkRoutes(fds_[0], results_).ok());
  EXPECT_EQ(results_.size(), 1U);
  EXPECT_EQ(countRequests(), 2U);
}

// Routes that never stop changing must not leave the table empty.
TEST_F(RoutesDumpTests, last_interrupted_dump_is_kept) {
  for (__u32 seq = 1; seq <= 4; seq++) {
    sendDump(seq, 2, NLM_F_MULTI | NLM_F_DUMP_INTR);
  }

  EXPECT_TRUE(dumpNetlinkRoutes(fds_[0], results_).ok());
  EXPECT_EQ(results_.size(), 2U);
  EXPECT_EQ(countRequests(), 3U);
}

// The failure tests also send the end of the dump. Without it, a reader that
// skips the bad message would still fail, on the timeout.

// An error after some routes must not pass as a complete dump.
TEST_F(RoutesDumpTests, error_after_routes_fails) {
  std::vector<char> datagram;
  appendRoutes(datagram, 2);
  appendMessage(datagram,
                makeRouteMessage(AF_INET, {{RTA_DST, bytes({10, 0, 0, 1})}}),
                NLMSG_ERROR);
  sendDatagram(datagram);
  sendDone();

  EXPECT_FALSE(read().ok());
}

TEST_F(RoutesDumpTests, done_with_error_fails) {
  std::vector<char> datagram;
  appendRoutes(datagram, 2);
  appendDone(datagram, -EMSGSIZE);
  sendDatagram(datagram);

  EXPECT_FALSE(read().ok());
}

// These messages are 32 bytes, so the 64 KiB buffer cuts the datagram between
// two of them and what is left still parses.
TEST_F(RoutesDumpTests, datagram_larger_than_buffer_fails) {
  std::vector<char> datagram;
  for (size_t i = 0; i < 2100; i++) {
    appendMessage(
        datagram, makeRouteMessage(AF_INET, {{RTA_DST, {}}}), RTM_NEWROUTE);
  }
  ASSERT_EQ(datagram.size(), 2100U * 32U);
  sendDatagram(datagram);
  sendDone();

  EXPECT_FALSE(read().ok());
}

TEST_F(RoutesDumpTests, malformed_length_fails) {
  std::vector<char> datagram;
  appendRoutes(datagram, 1);
  reinterpret_cast<struct nlmsghdr*>(datagram.data())->nlmsg_len = 4096;
  sendDatagram(datagram);
  sendDone();

  EXPECT_FALSE(read().ok());
}

// Without the length check, the fields of the next message are read as a route.
TEST_F(RoutesDumpTests, route_without_payload_fails) {
  std::vector<char> message(NLMSG_HDRLEN, '\0');
  reinterpret_cast<struct nlmsghdr*>(message.data())->nlmsg_len = NLMSG_HDRLEN;
  std::vector<char> datagram;
  appendMessage(datagram, message, RTM_NEWROUTE);
  appendDone(datagram);
  sendDatagram(datagram);

  EXPECT_FALSE(read().ok());
  EXPECT_TRUE(results_.empty());
}

// A truncated RTA_DST at the end of the message passes RTA_OK() with a
// two-byte payload; the destination read must not run past the message.
TEST_F(RoutesNetlinkTests, truncated_destination_payload) {
  auto buffer = makeRouteMessage(AF_INET, {{RTA_DST, bytes({0x64, 0x00})}});
  ASSERT_EQ(buffer.size(), 34U);
  QueryData results;
  genNetlinkRoutes(reinterpret_cast<const struct nlmsghdr*>(buffer.data()),
                   results);
  ASSERT_EQ(results.size(), 1U);
  // The address read is skipped, so the default-route fallback applies.
  EXPECT_EQ(results[0].at("destination"), "0.0.0.0");
}

// Same for the interface-index attribute: a two-byte payload must not be
// dereferenced as int.
TEST_F(RoutesNetlinkTests, truncated_oif_payload) {
  auto buffer = makeRouteMessage(AF_INET, {{RTA_OIF, bytes({0x01, 0x00})}});
  ASSERT_EQ(buffer.size(), 34U);
  QueryData results;
  genNetlinkRoutes(reinterpret_cast<const struct nlmsghdr*>(buffer.data()),
                   results);
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].count("interface"), 0U);
}

// A well-formed route still parses: destination and metric come from the
// attributes, unchanged from the previous behavior.
TEST_F(RoutesNetlinkTests, wellformed_route) {
  auto buffer = makeRouteMessage(AF_INET,
                                 {
                                     {RTA_DST, bytes({10, 0, 0, 0})},
                                     {RTA_OIF, bytes({1, 0, 0, 0})},
                                     {RTA_PRIORITY, bytes({100, 0, 0, 0})},
                                 });
  ASSERT_EQ(buffer.size(), 52U);
  QueryData results;
  genNetlinkRoutes(reinterpret_cast<const struct nlmsghdr*>(buffer.data()),
                   results);
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].at("destination"), "10.0.0.0");
  EXPECT_EQ(results[0].at("metric"), "100");
}

// The nested RTA_METRICS attributes get the same payload check; a truncated
// RTAX_MTU must not be dereferenced as int.
TEST_F(RoutesNetlinkTests, truncated_metrics_mtu) {
  std::vector<char> mtu_attr;
  struct rtattr inner;
  inner.rta_len = RTA_LENGTH(2);
  inner.rta_type = RTAX_MTU;
  const auto* inner_bytes = reinterpret_cast<const char*>(&inner);
  mtu_attr.insert(mtu_attr.end(), inner_bytes, inner_bytes + sizeof(inner));
  mtu_attr.push_back('\x01');
  mtu_attr.push_back('\x00');

  auto buffer = makeRouteMessage(AF_INET, {{RTA_METRICS, mtu_attr}});
  ASSERT_EQ(buffer.size(), 38U);
  QueryData results;
  genNetlinkRoutes(reinterpret_cast<const struct nlmsghdr*>(buffer.data()),
                   results);
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].at("mtu"), "0");
}

} // namespace tables
} // namespace osquery
