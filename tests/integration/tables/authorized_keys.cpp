/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for authorized_keys
// Spec file: specs/posix/authorized_keys.table

#include <unistd.h>

#include <string>

#include <boost/filesystem/path.hpp>

#include <osquery/tests/integration/tables/helper.h>

namespace osquery {
namespace table_tests {

class authorizedKeys : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

namespace {
ValidationMap authorizedKeysRowMap() {
  // A field never contains whitespace; a line with only the
  // zos-key-ring-label option has no key type and no key
  auto valid_field = [](const std::string& value) {
    return value.find_first_of(" \t\r\n") == std::string::npos;
  };

  auto valid_key_file = [](const std::string& value) {
    auto file_name = boost::filesystem::path(value).filename().string();
    return file_name == "authorized_keys" || file_name == "authorized_keys2";
  };

  return {
      {"uid", NonNegativeInt},
      {"algorithm", CustomCheckerType(valid_field)},
      {"key", CustomCheckerType(valid_field)},
      {"options", NormalType},
      {"comment", NormalType},
      {"key_file", CustomCheckerType(valid_key_file)},
  };
}
} // namespace

TEST_F(authorizedKeys, test_sanity) {
  // The table has rows only for users who have an authorized_keys file, so
  // there is no check on the number of rows.
  auto const data = execute_query("select * from authorized_keys");
  validate_rows(data, authorizedKeysRowMap());

  for (const auto& row : data) {
    // A row has a key type and a key, or neither
    EXPECT_EQ(row.at("algorithm").empty(), row.at("key").empty());
  }
}

TEST_F(authorizedKeys, test_uid_constraint) {
  auto const uid = std::to_string(getuid());
  auto const data =
      execute_query("select * from authorized_keys where uid = " + uid);
  validate_rows(data, authorizedKeysRowMap());

  for (const auto& row : data) {
    EXPECT_EQ(row.at("uid"), uid);
  }
}

} // namespace table_tests
} // namespace osquery
