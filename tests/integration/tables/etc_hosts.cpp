/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for etc_hosts
// Spec file: specs/etc_hosts.table

#include <osquery/tests/integration/tables/helper.h>

namespace osquery {
namespace table_tests {

class etcHosts : public testing::Test {
  protected:
    void SetUp() override {
      setUpEnvironment();
    }
};

TEST_F(etcHosts, test_sanity) {
  auto const data = execute_query("select * from etc_hosts");

  // A hosts file may have no entries, so there is no check on the number of
  // rows. An address never contains whitespace or the start of a comment.
  auto valid_address = [](const std::string& value) {
    return !value.empty() &&
           value.find_first_of(" \t\r\n#") == std::string::npos;
  };

  // Hostnames are separated by one space and are never part of a comment
  auto valid_hostnames = [](const std::string& value) {
    return value.find_first_of("\t\r\n#") == std::string::npos &&
           value.find("  ") == std::string::npos &&
           (value.empty() || (value.front() != ' ' && value.back() != ' '));
  };

  ValidationMap row_map = {
      {"address", CustomCheckerType(valid_address)},
      {"hostnames", CustomCheckerType(valid_hostnames)},
  };
  validate_rows(data, row_map);
}

TEST_F(etcHosts, test_hosts_alias) {
  // "hosts" is another name for the same table
  auto const data = execute_query("select * from etc_hosts");
  auto const alias_data = execute_query("select * from hosts");
  EXPECT_EQ(data, alias_data);
}

} // namespace table_tests
} // namespace osquery
