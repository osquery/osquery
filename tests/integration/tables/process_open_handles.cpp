/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for process_open_handles
// Spec file: specs/windows/process_open_handles.table

#include <osquery/tests/integration/tables/helper.h>

namespace osquery {
namespace table_tests {

class processOpenHandles : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

TEST_F(processOpenHandles, test_sanity) {
  auto const data =
      execute_query("select count(*) as c from process_open_handles");
  ASSERT_EQ(data.size(), 1ul);

  // Every Windows process holds at least one handle, so the table must
  // return some rows on any live system.
  EXPECT_GT(std::stoi(data[0].at("c")), 0);

  auto const rows = execute_query("select * from process_open_handles");
  ValidationMap row_map = {
      {"pid", NonNegativeInt},
      {"value", NonNegativeInt},
      {"type", NormalType},
      {"access", NormalType},
      {"name", NormalType},
      {"attributes", NormalType},
      {"count", NonNegativeInt},
      {"raw_pointer_count", NonNegativeInt},
      {"error_stage", NormalType},
      {"error_code", NonNegativeInt},
  };
  validate_rows(rows, row_map);
}

} // namespace table_tests
} // namespace osquery
