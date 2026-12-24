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
#include <netinet/in.h>
#include <resolv.h>
#include <sys/socket.h>

#include <cstring>
#include <vector>

#include <osquery/tables/networking/posix/utils.h>

namespace osquery {
namespace tables {

std::vector<sockaddr_storage> getNameservers(struct __res_state& state);

TEST(DnsResolversTests, returns_ipv4_and_ipv6_nameservers) {
  sockaddr_in v4{};
  v4.sin_family = AF_INET;
  inet_pton(AF_INET, "192.0.2.1", &v4.sin_addr);
  sockaddr_in6 v6{};
  v6.sin6_family = AF_INET6;
  inet_pton(AF_INET6, "2001:db8::1", &v6.sin6_addr);

  struct __res_state state;
  std::memset(&state, 0, sizeof(state));
#ifdef __APPLE__
  v4.sin_len = sizeof(v4);
  v6.sin6_len = sizeof(v6);
  ASSERT_EQ(res_ninit(&state), 0);
  union res_sockaddr_union servers[2] = {};
  servers[0].sin6 = v6;
  servers[1].sin = v4;
  res_setservers(&state, servers, 2);
#else
  state.nscount = 2;
  state._u._ext.nsaddrs[0] = &v6;
  // Stale IPv4 entry in the slot the IPv6 server occupies: IPv6 must win.
  state.nsaddr_list[0] = v4;
  state.nsaddr_list[1] = v4;
#endif

  auto result = getNameservers(state);
#ifdef __APPLE__
  res_ndestroy(&state);
#endif
  ASSERT_EQ(result.size(), 2U);
  EXPECT_EQ(ipAsString(reinterpret_cast<sockaddr*>(&result[0])), "2001:db8::1");
  EXPECT_EQ(ipAsString(reinterpret_cast<sockaddr*>(&result[1])), "192.0.2.1");
}

} // namespace tables
} // namespace osquery
