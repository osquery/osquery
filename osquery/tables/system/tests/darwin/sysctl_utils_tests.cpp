/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <map>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <osquery/core/sql/query_data.h>
#include <osquery/core/tables.h>
#include <osquery/tables/system/posix/sysctl_utils.h>

namespace osquery {
namespace tables {

class SysctlUtilsTests : public testing::Test {};

TEST_F(SysctlUtilsTests, control_info_rejects_oid_longer_than_ctl_maxname) {
  // genControlInfoFromOIDString() takes the OID from the table's oid
  // constraint and lets through CTL_DEBUG_MAXID components, which is more
  // than the request array in genControlInfo() holds.
  ASSERT_GT(CTL_DEBUG_MAXID, CTL_MAXNAME);

  std::vector<int> oid(CTL_DEBUG_MAXID, 1);
  QueryData results;
  std::map<std::string, std::string> config;
  genControlInfo(oid.data(), oid.size(), results, config);

  EXPECT_TRUE(results.empty());
}

TEST_F(SysctlUtilsTests, control_info_reports_a_mib_of_two_components) {
  int oid[2] = {CTL_KERN, KERN_OSTYPE};
  QueryData results;
  std::map<std::string, std::string> config;
  genControlInfo(oid, 2, results, config);

  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].at("oid"), "1.1");
  EXPECT_EQ(results[0].at("name"), "kern.ostype");
  EXPECT_EQ(results[0].at("subsystem"), "kern");
}

} // namespace tables
} // namespace osquery
