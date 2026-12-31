/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <vector>

#include <netinet/in.h>
#include <resolv.h>
#include <sys/socket.h>

namespace osquery {
namespace tables {
// Return the IPv4 and IPv6 nameservers in a resolver state.
std::vector<sockaddr_storage> getNameservers(struct __res_state& state);
} // namespace tables
} // namespace osquery
