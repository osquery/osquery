/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for dns_resolvers
// Spec file: specs/posix/dns_resolvers.table

#include <osquery/tests/integration/tables/helper.h>

namespace osquery {
namespace table_tests {

class dnsResolvers : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

TEST_F(dnsResolvers, test_sanity) {
  auto const data = execute_query("select * from dns_resolvers");
  ValidationMap row_map = {
      {"id", NonNegativeInt},
      {"type", SpecificValuesCheck{"nameserver", "sortlist", "search"}},
      {"address", NormalType},
      {"netmask", IntOrEmpty},
      {"options", IntOrEmpty},
  };
  validate_rows(data, row_map);

  // IPv4 nameservers are /32 and IPv6 nameservers are /128.
  for (const auto& row : data) {
    if (row.at("type") == "nameserver") {
      EXPECT_TRUE(verifyIpAddress(row.at("address")));
      const bool is_ipv6 = row.at("address").find(':') != std::string::npos;
      EXPECT_EQ(row.at("netmask"), is_ipv6 ? "128" : "32");
    }
  }
}

} // namespace table_tests
} // namespace osquery
