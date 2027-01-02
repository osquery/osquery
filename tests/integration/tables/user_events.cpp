/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for user_events
// Spec file: specs/posix/user_events.table

#include <osquery/tests/integration/tables/helper.h>

namespace osquery {
namespace table_tests {

class userEvents : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

TEST_F(userEvents, test_sanity) {
  // The table only has rows when audit based events are enabled, so most
  // hosts return nothing here. The rows that do exist are checked.
  auto const data = execute_query("select * from user_events");

  ValidationMap row_map = {
      {"uid", IntOrEmpty},
      {"auid", IntOrEmpty},
      {"pid", IntOrEmpty},
      {"message", NormalType},
      {"type", IntOrEmpty},
      {"path", NormalType},
      {"address", NormalType},
      {"terminal", NormalType},
      {"time", NonNegativeInt},
      {"uptime", NonNegativeInt},
  };
  validate_rows(data, row_map);
}

} // namespace table_tests
} // namespace osquery
