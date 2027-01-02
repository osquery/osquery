/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for etc_services
// Spec file: specs/etc_services.table

#include <osquery/tests/integration/tables/helper.h>

#include <osquery/utils/conversions/tryto.h>

namespace osquery {
namespace table_tests {

class etcServices : public testing::Test {
  protected:
    void SetUp() override {
      setUpEnvironment();
    }
};

TEST_F(etcServices, test_sanity) {
  auto const data = execute_query("select * from etc_services");

  // A host may have no services file, so there is no check on the number of
  // rows.
  auto valid_port = [](const std::string& value) {
    auto port = tryTo<int>(value, 10);
    return port.isValue() && port.get() >= 0 && port.get() <= 65535;
  };

  // A name is one word and is never part of a comment. Some names contain
  // a slash ("cl/1"); a protocol doesn't.
  auto valid_name = [](const std::string& value) {
    return !value.empty() &&
           value.find_first_of(" \t\r\n#") == std::string::npos;
  };

  auto valid_protocol = [](const std::string& value) {
    return !value.empty() &&
           value.find_first_of(" \t\r\n#/") == std::string::npos;
  };

  // Aliases are separated by one space and are never part of a comment
  auto valid_aliases = [](const std::string& value) {
    return value.find_first_of("\t\r\n#") == std::string::npos &&
           value.find("  ") == std::string::npos &&
           (value.empty() || (value.front() != ' ' && value.back() != ' '));
  };

  ValidationMap row_map = {
      {"name", CustomCheckerType(valid_name)},
      {"port", CustomCheckerType(valid_port)},
      {"protocol", CustomCheckerType(valid_protocol)},
      {"aliases", CustomCheckerType(valid_aliases)},
      {"comment", NormalType},
  };
  validate_rows(data, row_map);
}

TEST_F(etcServices, test_port_and_protocol_filter) {
  auto const data = execute_query(
      "select * from etc_services where port = 22 and protocol = 'tcp'");

  for (const auto& row : data) {
    EXPECT_EQ(row.at("port"), "22");
    EXPECT_EQ(row.at("protocol"), "tcp");
  }
}

} // namespace table_tests
} // namespace osquery
