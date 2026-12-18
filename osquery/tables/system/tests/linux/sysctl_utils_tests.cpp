/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/core/tables.h>
#include <osquery/tables/system/posix/sysctl_utils.h>

namespace osquery {
namespace tables {

class SysctlUtilsTests : public testing::Test {};

TEST_F(SysctlUtilsTests, oid_constraint_returns_no_rows) {
  // Linux controls have no numeric MIB: the binary sysctl syscall was removed
  // in Linux 5.5 (and sysctl() in glibc 2.32). An oid constraint must return
  // no rows, whatever it names.
  const std::map<std::string, std::string> config;

  int kern_ostype[2] = {1, 1};
  QueryData known;
  genControlInfo(kern_ostype, 2, known, config);
  EXPECT_TRUE(known.empty());

  int zeros[CTL_DEBUG_MAXID] = {0};
  QueryData unknown;
  genControlInfo(zeros, CTL_DEBUG_MAXID, unknown, config);
  EXPECT_TRUE(unknown.empty());
}

} // namespace tables
} // namespace osquery
