/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for shadow
// Spec file: specs/linux/shadow.table

#include <osquery/tests/integration/tables/helper.h>

namespace osquery {
namespace table_tests {

class shadow : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

namespace {
ValidationMap shadowRowMap() {
  auto valid_status = [](const std::string& value) {
    return value == "active" || value == "locked" || value == "empty" ||
           value == "not_set";
  };

  // A hash is never reported, only the name of its algorithm
  auto valid_algorithm = [](const std::string& value) {
    return value.size() < 32U && value.find('$') == std::string::npos;
  };

  return {
      {"password_status", CustomCheckerType(valid_status)},
      {"hash_alg", CustomCheckerType(valid_algorithm)},
      {"last_change", IntType},
      {"min", IntType},
      {"max", IntType},
      {"warning", IntType},
      {"inactive", IntType},
      {"expire", IntType},
      {"flag", IntType},
      {"username", NonEmptyString},
  };
}
} // namespace

TEST_F(shadow, test_sanity) {
  // The table has rows only when the test can read /etc/shadow, which
  // normally needs root. The rows that do exist are checked.
  auto const data = execute_query("select * from shadow");
  validate_rows(data, shadowRowMap());
}

TEST_F(shadow, test_username_constraint) {
  auto const data =
      execute_query("select * from shadow where username = 'root'");
  ASSERT_LE(data.size(), 1U);
  validate_rows(data, shadowRowMap());

  for (const auto& row : data) {
    EXPECT_EQ(row.at("username"), "root");
  }

  auto const missing = execute_query(
      "select * from shadow where username = 'no-such-user-for-osquery'");
  EXPECT_TRUE(missing.empty());
}

} // namespace table_tests
} // namespace osquery
