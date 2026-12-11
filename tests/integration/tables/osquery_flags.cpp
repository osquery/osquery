/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for osquery_flags
// Spec file: specs/utility/osquery_flags.table

#include <osquery/core/flags.h>
#include <osquery/tests/integration/tables/helper.h>

namespace osquery {

SECRET_FLAG(string,
            osquery_flags_test_secret,
            "",
            "Secret flag used by the osquery_flags table test");

namespace table_tests {

class osqueryFlags : public testing::Test {
  protected:
    void SetUp() override {
      setUpEnvironment();
    }
};


TEST_F(osqueryFlags, test_sanity) {
  // 1. Query data
  auto const data = execute_query("select * from osquery_flags");
  // 2. Check size before validation
  // ASSERT_GE(data.size(), 0ul);
  // ASSERT_EQ(data.size(), 1ul);
  // ASSERT_EQ(data.size(), 0ul);
  // 3. Build validation map
  // See helper.h for available flags
  // Or use custom DataCheck object
  // ValidationMap row_map = {
  //      {"name", NormalType}
  //      {"type", NormalType}
  //      {"description", NormalType}
  //      {"default_value", NormalType}
  //      {"value", NormalType}
  //      {"shell_only", IntType}
  //}
  // 4. Perform validation
  // validate_rows(data, row_map);
}

TEST_F(osqueryFlags, test_secret_flag_is_redacted) {
  auto const query =
      "select default_value, value from osquery_flags "
      "where name = 'osquery_flags_test_secret'";

  // An unset secret flag still shows that it is empty.
  auto data = execute_query(query);
  ASSERT_EQ(data.size(), 1ul);
  EXPECT_EQ(data[0]["default_value"], "");
  EXPECT_EQ(data[0]["value"], "");

  // A set secret flag shows a placeholder, never the value.
  ASSERT_TRUE(Flag::updateValue("osquery_flags_test_secret", "hunter2").ok());
  data = execute_query(query);
  ASSERT_EQ(data.size(), 1ul);
  EXPECT_EQ(data[0]["value"], kRedactedFlagValue);

  ASSERT_TRUE(Flag::updateValue("osquery_flags_test_secret", "").ok());
}

} // namespace table_tests
} // namespace osquery
