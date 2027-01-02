/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/config/tests/test_utils.h>
#include <osquery/core/sql/query_data.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/utils/darwin/plist.h>

#include <boost/filesystem.hpp>

#include <algorithm>
#include <string>
#include <vector>

namespace fs = boost::filesystem;
namespace pt = boost::property_tree;

namespace osquery {
namespace tables {

// From the launchd table implementation.
void genLaunchdPaths(const fs::path& directory,
                     std::vector<std::string>& paths);
void genLaunchdItem(const pt::ptree& tree,
                    const fs::path& path,
                    QueryData& results);

class LaunchdTests : public testing::Test {
 protected:
  void SetUp() override {
    directory_ = fs::canonical(fs::temp_directory_path()) /
                 fs::unique_path("osquery.launchd_tests.%%%%-%%%%");
    ASSERT_TRUE(fs::create_directories(directory_));
  }

  void TearDown() override {
    fs::remove_all(directory_);
  }

  fs::path directory_;
};

TEST_F(LaunchdTests, test_hidden_files_are_listed) {
  const auto agents = directory_ / "LaunchAgents";
  ASSERT_TRUE(fs::create_directories(agents / ".directory"));
  for (const auto& name : {"visible.plist", ".hidden.plist"}) {
    ASSERT_TRUE(writeTextFile(agents / name, "").ok());
  }

  // The directory itself may be a symlink, the canonical paths are reported.
  const auto link = directory_ / "link";
  fs::create_directory_symlink(agents, link);

  const std::vector<std::string> expected = {
      (agents / ".hidden.plist").string(),
      (agents / "visible.plist").string(),
  };
  for (const auto& directory : {agents, link}) {
    std::vector<std::string> paths;
    genLaunchdPaths(directory, paths);
    std::sort(paths.begin(), paths.end());
    EXPECT_EQ(expected, paths) << directory;
  }
}

TEST_F(LaunchdTests, test_missing_directory) {
  std::vector<std::string> paths;
  genLaunchdPaths(directory_ / "missing", paths);
  EXPECT_TRUE(paths.empty());
}

TEST_F(LaunchdTests, test_parse_launchd_item) {
  // Read the contents of our testing launchd plist.
  pt::ptree tree;
  auto launchd_path = getTestConfigDirectory() / "test_launchd.plist";
  auto status = osquery::parsePlist(launchd_path, tree);
  ASSERT_TRUE(status.ok());

  // Parse the contents into a launchd table row.
  QueryData results;
  genLaunchdItem(tree, launchd_path, results);
  ASSERT_EQ(results.size(), 1U);

  Row expected = {
      {"path", (getTestConfigDirectory() / "test_launchd.plist").string()},
      {"name", "test_launchd.plist"},
      {"label", "com.apple.mDNSResponder"},
      {"run_at_load", ""},
      {"keep_alive", ""},
      {"on_demand", "0"},
      {"disabled", ""},
      {"username", "_mdnsresponder"},
      {"groupname", "_mdnsresponder"},
      {"stdout_path", ""},
      {"stderr_path", ""},
      {"start_interval", ""},
      {"program_arguments", "/usr/sbin/mDNSResponder"},
      {"program", ""},
      {"watch_paths", ""},
      {"queue_directories", ""},
      {"inetd_compatibility", ""},
      {"start_on_mount", ""},
      {"root_directory", ""},
      {"working_directory", ""},
      {"process_type", ""},
  };

  // We could compare the entire map, but iterating the columns will produce
  // better error text as most likely parsing for a certain column/type changed.
  for (const auto& column : expected) {
    EXPECT_EQ(results[0][column.first], column.second);
  }
}
}
}
