/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <netinet/in.h>
#include <sys/socket.h>

#include <resolv.h>

#include <cstring>
#include <vector>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/networking/posix/dns_resolvers.h>
#include <osquery/tables/networking/posix/utils.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>

namespace osquery {
namespace tables {

// nsaddr_list only holds IPv4 servers. Each platform keeps IPv6 elsewhere.
std::vector<sockaddr_storage> getNameservers(struct __res_state& state) {
  std::vector<sockaddr_storage> servers;
#ifdef __APPLE__
  union res_sockaddr_union addresses[MAXNS] = {};
  const int count = res_getservers(&state, addresses, MAXNS);
  for (int i = 0; i < count && i < MAXNS; i++) {
    sockaddr_storage server{};
    const auto family = addresses[i].sin.sin_family;
    std::memcpy(
        &server,
        &addresses[i],
        family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in));
    servers.push_back(server);
  }
#else
  for (int i = 0; i < state.nscount && i < MAXNS; i++) {
    sockaddr_storage server{};
    // glibc stores IPv6 servers in the extension and zeroes
    // nsaddr_list[i].sin_family in that slot, so check the extension first.
    if (const auto* v6 = state._u._ext.nsaddrs[i]) {
      std::memcpy(&server, v6, sizeof(*v6));
    } else {
      std::memcpy(&server, &state.nsaddr_list[i], sizeof(sockaddr_in));
    }
    servers.push_back(server);
  }
#endif
  return servers;
}

QueryData genDNSResolversImpl(QueryContext& context, Logger& logger) {
  QueryData results;

  // Use a local state: on macOS _res is shared between threads, and the HTTP
  // client's res_init() can free the IPv6 servers while we read them.
  struct __res_state state {};
  if (res_ninit(&state) != 0) {
    return {};
  }

  const auto servers = getNameservers(state);
  for (size_t i = 0; i < servers.size(); i++) {
    Row r;
    r["id"] = INTEGER(i);
    r["type"] = "nameserver";
    r["address"] = ipAsString(reinterpret_cast<const sockaddr*>(&servers[i]));
    r["netmask"] = servers[i].ss_family == AF_INET6 ? "128" : "32";
    // Options applies to every resolver.
    r["options"] = BIGINT(state.options);
    r["pid_with_namespace"] = "0";
    results.push_back(r);
  }

  if (state.nsort > 0) {
    for (size_t i = 0; i < static_cast<size_t>(state.nsort); i++) {
      Row r;
      r["id"] = INTEGER(i);
      r["type"] = "sortlist";
      r["address"] =
          ipAsString((const struct sockaddr*)&state.sort_list[i].addr);
      r["netmask"] = INTEGER(state.sort_list[i].mask);
      r["options"] = BIGINT(state.options);
      r["pid_with_namespace"] = "0";
      results.push_back(r);
    }
  }

  for (size_t i = 0; i < MAXDNSRCH; i++) {
    if (state.dnsrch[i] != nullptr) {
      Row r;
      r["id"] = INTEGER(i);
      r["type"] = "search";
      r["address"] = std::string(state.dnsrch[i]);
      r["options"] = BIGINT(state.options);
      r["pid_with_namespace"] = "0";
      results.push_back(r);
    }
  }

  // macOS: res_nclose() doesn't free the IPv6 extension; glibc has no
  // res_ndestroy().
#ifdef __APPLE__
  res_ndestroy(&state);
#else
  res_nclose(&state);
#endif
  return results;
}

QueryData genDNSResolvers(QueryContext& context) {
  if (hasNamespaceConstraint(context)) {
    return generateInNamespace(context, "dns_resolvers", genDNSResolversImpl);
  } else {
    GLOGLogger logger;
    return genDNSResolversImpl(context, logger);
  }
}
} // namespace tables
} // namespace osquery
