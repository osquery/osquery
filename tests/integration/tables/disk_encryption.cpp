/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for disk_encryption
// Spec file: specs/posix/disk_encryption.table

#include <osquery/tests/integration/tables/helper.h>

namespace osquery {
namespace table_tests {

class diskEncryption : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

TEST_F(diskEncryption, test_sanity) {
  auto const data = execute_query("select * from disk_encryption");

  // The table can be empty: on Linux it returns no rows unless it runs as
  // root, and a container may have no block devices.
  ValidationMap row_map = {
      {"name", NonEmptyString},
      {"uuid", NormalType},
#ifdef __APPLE__
      // macOS leaves the column unset when it can't get a volume's status.
      {"encrypted", SpecificValuesCheck{"0", "1", ""}},
#else
      {"encrypted", SpecificValuesCheck{"0", "1"}},
#endif
      {"type", NormalType},
      {"encryption_status",
       SpecificValuesCheck{"encrypted", "not encrypted", "undefined"}},
#ifdef __APPLE__
      {"uid", IntOrEmpty},
      {"user_uuid", NormalType},
      {"filevault_status", SpecificValuesCheck{"on", "off", "unknown"}},
#endif
  };
  validate_rows(data, row_map);

  for (const auto& row : data) {
    const auto& name = row.at("name");
    EXPECT_EQ(name.rfind("/dev/", 0), 0U) << name;

    // The two ways of reporting the status have to agree.
    EXPECT_EQ(row.at("encrypted") == "1",
              row.at("encryption_status") == "encrypted")
        << name;

    if (row.at("encrypted") != "1") {
      EXPECT_TRUE(row.at("type").empty()) << name;
    }

#ifdef __APPLE__
    if (row.at("encrypted") == "1") {
      EXPECT_FALSE(row.at("type").empty()) << name;
    }
#endif
  }
}

TEST_F(diskEncryption, test_name_constraint) {
  auto const all = execute_query("select name from disk_encryption");
  if (all.empty()) {
    GTEST_SKIP() << "The disk_encryption table has no rows on this host";
  }

  auto const& name = all.front().at("name");
  auto const data = execute_query(
      "select * from disk_encryption where name = '" + name + "'");
  ASSERT_EQ(data.size(), 1U);
  EXPECT_EQ(data.front().at("name"), name);
}

} // namespace table_tests
} // namespace osquery
