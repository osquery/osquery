/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <stdlib.h>

#include <filesystem>
#include <fstream>
#include <set>
#include <string>

#include <osquery/utils/linux/block_device_enumeration.h>

namespace fs = std::filesystem;

namespace osquery {

class BlockDeviceEnumerationTests : public testing::Test {
 protected:
  void SetUp() override {
    original_cwd_ = fs::current_path();
    // mkdtemp creates a new directory atomically, so TearDown only ever
    // removes a directory this fixture made.
    auto pattern =
        (fs::temp_directory_path() / "osquery-block-device-tests-XXXXXX")
            .string();
    ASSERT_NE(mkdtemp(pattern.data()), nullptr);
    // Resolve symlinks in TMPDIR so the cwd comparison matches.
    temp_dir_ = fs::canonical(pattern);
    fs::current_path(temp_dir_);
  }

  void TearDown() override {
    fs::current_path(original_cwd_);
    if (!temp_dir_.empty()) {
      std::error_code ec;
      fs::remove_all(temp_dir_, ec);
    }
  }

  fs::path original_cwd_;
  fs::path temp_dir_;
};

TEST_F(BlockDeviceEnumerationTests, test_working_directory_is_unchanged) {
  // The host needs at least one block device for the result check below.
  std::error_code ec;
  if (fs::is_empty("/sys/class/block", ec) || ec) {
    GTEST_SKIP() << "No block devices in /sys/class/block";
  }

  // A relative path opened before the enumeration, as osqueryd does with a
  // relative --database_path.
  {
    std::ofstream before("before.txt");
    ASSERT_TRUE(before.good());
  }

  std::set<std::string> context;
  auto devices = enumerateBlockDevices(context, false);
  EXPECT_FALSE(devices.empty());

  EXPECT_EQ(fs::current_path(), temp_dir_);

  // Relative paths still resolve under the starting directory, both for an
  // existing file and for a file created after the enumeration.
  EXPECT_TRUE(std::ifstream("before.txt").good());
  {
    std::ofstream after("after.txt");
    ASSERT_TRUE(after.good());
  }
  EXPECT_TRUE(fs::exists(temp_dir_ / "after.txt"));
}

} // namespace osquery
