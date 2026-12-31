/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <vector>

#include <boost/algorithm/string/trim.hpp>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>

#include <osquery/tables/networking/posix/utils.h>

namespace osquery {
namespace tables {

// The kernel sends a route dump as a series of datagrams of up to 32 KiB each.
constexpr size_t kNetlinkBufferSize{64 * 1024};

constexpr auto kDefaultIpv6Route = "::";
constexpr auto kDefaultIpv4Route = "0.0.0.0";
constexpr int kMaxPollWaitInMS{5000}; // MAX poll wait in milliseconds
constexpr __u32 kMaxDumpAttempts{3};

std::string getNetlinkIP(int family, const char* buffer) {
  char dst[INET6_ADDRSTRLEN] = {0};

  if (inet_ntop(family, buffer, dst, INET6_ADDRSTRLEN) == nullptr) {
    LOG(ERROR) << "Unsupported address family: " << family;
    return "";
  }
  std::string address(dst);
  boost::trim(address);

  return address;
}

// Number of bytes inet_ntop() reads for the given address family.
size_t ipSizeForFamily(int family) {
  return family == AF_INET6 ? sizeof(struct in6_addr) : sizeof(struct in_addr);
}

std::string getDefaultRouteIP(int family) {
  switch (family) {
  case AF_INET:
    return kDefaultIpv4Route;
  case AF_INET6:
    return kDefaultIpv6Route;
  default:
    LOG(ERROR) << "Unsupported address family: " << family;
    return "";
  }
}

void genNetlinkRoutes(const struct nlmsghdr* netlink_msg, QueryData& results);

/**
 * @brief Read a whole route dump from a netlink socket.
 *
 * Each datagram is parsed before the next one is received, so the size of the
 * route table is not limited by the receive buffer.
 *
 * @param socket_fd socket the dump was requested on.
 * @param seq sequence number of the request, other messages are ignored.
 * @param results rows are appended here, and are incomplete on failure.
 * @param interrupted set if routes changed during the dump, which can leave
 * some out or repeat them.
 *
 * @return success only if the kernel reported the end of the dump.
 */
Status readNetlinkRoutes(int socket_fd,
                         __u32 seq,
                         QueryData& results,
                         bool& interrupted) {
  std::vector<char> buffer(kNetlinkBufferSize);
  pollfd fds[] = {{socket_fd, POLLIN, 0}};
  const auto pid = static_cast<__u32>(getpid());
  interrupted = false;

  // The limit is on the time without a reply. A limit on the whole dump would
  // fail on large route tables.
  auto last_reply = std::chrono::steady_clock::now();
  while (true) {
    const auto elapsed =
        static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - last_reply)
                             .count());
    if (elapsed >= kMaxPollWaitInMS) {
      return Status::failure("Netlink timeout");
    }

    const int poll_status = ::poll(fds, 1, kMaxPollWaitInMS - elapsed);
    if (poll_status == 0) {
      return Status::failure("Netlink timeout");
    }
    if (poll_status < 0) {
      if (errno == EINTR) {
        continue;
      }
      return Status::failure("poll() failed with error " +
                             std::to_string(errno));
    }

    iovec io_vector{buffer.data(), buffer.size()};
    msghdr message{};
    message.msg_iov = &io_vector;
    message.msg_iovlen = 1;
    const ssize_t bytes = ::recvmsg(socket_fd, &message, MSG_DONTWAIT);
    if (bytes < 0) {
      if (errno == EINTR || errno == EAGAIN) {
        continue;
      }
      return Status::failure("Could not read from NETLINK, error " +
                             std::to_string(errno));
    }
    if (bytes == 0) {
      return Status::failure("No data returned from NETLINK");
    }
    if ((message.msg_flags & MSG_TRUNC) != 0) {
      return Status::failure("NETLINK message larger than the read buffer");
    }

    // Signed: NLMSG_NEXT() subtracts the aligned length, which can be larger
    // than what is left after the last message.
    int remaining = static_cast<int>(bytes);
    const auto* header = reinterpret_cast<const nlmsghdr*>(buffer.data());
    for (; NLMSG_OK(header, remaining);
         header = NLMSG_NEXT(header, remaining)) {
      if (header->nlmsg_seq != seq || header->nlmsg_pid != pid) {
        continue;
      }
      last_reply = std::chrono::steady_clock::now();

      if ((header->nlmsg_flags & NLM_F_DUMP_INTR) != 0) {
        interrupted = true;
      }

      if (header->nlmsg_type == NLMSG_ERROR) {
        return Status::failure("NETLINK returned an error");
      }

      if (header->nlmsg_type == NLMSG_DONE) {
        // The kernel reports a dump that failed part way in this payload.
        int dump_status = 0;
        if (NLMSG_PAYLOAD(header, 0) >= sizeof(dump_status)) {
          std::memcpy(&dump_status, NLMSG_DATA(header), sizeof(dump_status));
        }
        if (dump_status < 0) {
          return Status::failure("NETLINK dump failed with error " +
                                 std::to_string(-dump_status));
        }
        return Status::success();
      }

      if (header->nlmsg_type == RTM_NEWROUTE) {
        // NLMSG_OK() only checks the netlink header.
        if (header->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg))) {
          return Status::failure("NETLINK route message is too short");
        }
        genNetlinkRoutes(header, results);
      }
    }

    if (remaining > 0) {
      return Status::failure("Read invalid NETLINK message");
    }
  }
}

/**
 * @brief Request a route dump, again if routes changed while it was read.
 *
 * On a host where routes change all the time every attempt can be interrupted,
 * so the last one is kept with a warning instead of returning no routes.
 */
Status dumpNetlinkRoutes(int socket_fd, QueryData& results) {
  // A zeroed rtmsg requests the routes of every address family and table
  struct {
    nlmsghdr header;
    rtmsg message;
  } request{};
  request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.message));
  request.header.nlmsg_type = RTM_GETROUTE; // routes from kernel routing table
  request.header.nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST | NLM_F_ATOMIC;
  request.header.nlmsg_pid = getpid();

  bool interrupted = true;
  for (__u32 attempt = 1; interrupted && attempt <= kMaxDumpAttempts;
       attempt++) {
    results.clear();
    request.header.nlmsg_seq = attempt;
    if (send(socket_fd, &request, request.header.nlmsg_len, 0) < 0) {
      return Status::failure("Could not write to NETLINK, error " +
                             std::to_string(errno));
    }

    const auto status =
        readNetlinkRoutes(socket_fd, attempt, results, interrupted);
    if (!status.ok()) {
      return status;
    }
  }

  if (interrupted) {
    LOG(WARNING) << "Routes kept changing while they were being read, the "
                    "routes table may be inconsistent";
  }
  return Status::success();
}

void genNetlinkRoutes(const struct nlmsghdr* netlink_msg, QueryData& results) {
  std::string address;
  int mask = 0;
  char interface[IF_NAMESIZE] = {0};

  struct rtmsg* message = static_cast<struct rtmsg*>(NLMSG_DATA(netlink_msg));
  struct rtattr* attr = static_cast<struct rtattr*>(RTM_RTA(message));
  // Signed: a truncated final attribute leaves fewer bytes than RTA_NEXT()
  // subtracts, and an unsigned counter would wrap and make the following
  // RTA_OK() dereference a header past the end of the message.
  int attr_size = RTM_PAYLOAD(netlink_msg);

  Row r;

  // Iterate over each route in the netlink message
  bool has_destination = false;
  r["metric"] = "0";
  r["hopcount"] = INTEGER(0);
  r["mtu"] = INTEGER(0);
  while (RTA_OK(attr, attr_size)) {
    switch (attr->rta_type) {
    case RTA_OIF:
      // RTA_OK() only validates the attribute header against the remaining
      // bytes; the typed reads below must check the payload length
      // themselves, or a truncated attribute reads past the message.
      if (RTA_PAYLOAD(attr) >= sizeof(int)) {
        if_indextoname(*(int*)RTA_DATA(attr), interface);
        r["interface"] = std::string(interface);
      }
      break;
    case RTA_GATEWAY:
      if (RTA_PAYLOAD(attr) >= ipSizeForFamily(message->rtm_family)) {
        address = getNetlinkIP(message->rtm_family, (char*)RTA_DATA(attr));
        r["gateway"] = address;
      }
      break;
    case RTA_PREFSRC:
      if (RTA_PAYLOAD(attr) >= ipSizeForFamily(message->rtm_family)) {
        address = getNetlinkIP(message->rtm_family, (char*)RTA_DATA(attr));
        r["source"] = address;
      }
      break;
    case RTA_DST:
      if (message->rtm_dst_len != 32 && message->rtm_dst_len != 128) {
        mask = (int)message->rtm_dst_len;
      }
      if (RTA_PAYLOAD(attr) >= ipSizeForFamily(message->rtm_family)) {
        address = getNetlinkIP(message->rtm_family, (char*)RTA_DATA(attr));
        r["destination"] = address;
        has_destination = true;
      }
      break;
    case RTA_PRIORITY:
      if (RTA_PAYLOAD(attr) >= sizeof(int)) {
        r["metric"] = INTEGER(*(int*)RTA_DATA(attr));
      }
      break;
    case RTA_METRICS:
      struct rtattr* xattr = static_cast<struct rtattr*> RTA_DATA(attr);
      int xattr_size = RTA_PAYLOAD(attr);
      while (RTA_OK(xattr, xattr_size)) {
        switch (xattr->rta_type) {
        case RTAX_MTU:
          if (RTA_PAYLOAD(xattr) >= sizeof(int)) {
            r["mtu"] = INTEGER(*reinterpret_cast<int*>(RTA_DATA(xattr)));
          }
          break;
        case RTAX_HOPLIMIT:
          if (RTA_PAYLOAD(xattr) >= sizeof(int)) {
            r["hopcount"] = INTEGER(*reinterpret_cast<int*>(RTA_DATA(xattr)));
          }
          break;
        }
        xattr = RTA_NEXT(xattr, xattr_size);
      }
      break;
    }
    attr = RTA_NEXT(attr, attr_size);
  }

  if (!has_destination) {
    r["destination"] = getDefaultRouteIP(message->rtm_family);
    if (message->rtm_dst_len) {
      mask = (int)message->rtm_dst_len;
    }
  }

  // Route type determination
  if (message->rtm_type == RTN_UNICAST) {
    r["type"] = "gateway";
  } else if (message->rtm_type == RTN_LOCAL) {
    r["type"] = "local";
  } else if (message->rtm_type == RTN_BROADCAST) {
    r["type"] = "broadcast";
  } else if (message->rtm_type == RTN_ANYCAST) {
    r["type"] = "anycast";
  } else {
    r["type"] = "other";
  }

  r["flags"] = INTEGER(message->rtm_flags);

  // This is the cidr-formatted mask
  r["netmask"] = INTEGER(mask);

  results.push_back(r);
}

QueryData genRoutes(QueryContext& context) {
  QueryData results;

  int socket_fd = socket(PF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE);
  if (socket_fd < 0) {
    VLOG(1) << "Cannot open NETLINK socket";
    return {};
  }

  const auto status = dumpNetlinkRoutes(socket_fd, results);
  close(socket_fd);
  if (!status.ok()) {
    // Part of the route table would look like a complete one
    LOG(WARNING) << "Cannot read the route table: " << status.getMessage();
    return {};
  }

  return results;
}
} // namespace tables
} // namespace osquery
