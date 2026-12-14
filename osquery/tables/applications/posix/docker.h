/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <string>

#include <boost/optional/optional.hpp>

namespace osquery {
namespace tables {

const std::string kDefaultDockerSocketPath = "/var/run/docker.sock";

std::string resolveDockerSocketPath(
    const std::string& configured_socket,
    const std::string& default_socket,
    const boost::optional<std::string>& home_directory);

std::string getDockerSocketPath();

} // namespace tables
} // namespace osquery
