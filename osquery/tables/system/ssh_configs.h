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

#include <boost/filesystem/path.hpp>

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

/// Parse one ssh_config file and append a row for each option in it.
void genSshConfig(const std::string& uid,
                  const std::string& gid,
                  const boost::filesystem::path& filepath,
                  QueryData& results);

} // namespace tables
} // namespace osquery
