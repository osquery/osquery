/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <boost/filesystem.hpp>
#include <gtest/gtest.h>

#include <osquery/core/tables.h>
#include <osquery/tables/system/posix/sysctl_utils.h>

namespace osquery {
namespace tables {

// Internal helpers exposed for testing the Linux /proc/sys traversal.
void genControlInfoUnder(const std::string& root,
                         const std::string& mib_path,
                         QueryData& results,
                         const std::map<std::string, std::string>& config);

void genControlInfoFromNameUnder(
    const std::string& root,
    const std::string& name,
    QueryData& results,
    const std::map<std::string, std::string>& config);

namespace fs = boost::filesystem;

class SysctlUtilsTests : public testing::Test {
 protected:
  void SetUp() override {
    auto root = fs::temp_directory_path() /
                fs::unique_path("osquery.sysctl_tests.%%%%-%%%%");
    ASSERT_TRUE(fs::create_directories(root));
    root_ = fs::canonical(root);
  }

  void TearDown() override {
    boost::system::error_code ec;
    fs::remove_all(root_, ec);
  }

  void writeFile(const std::string& relative_path, const std::string& content) {
    auto file = root_ / relative_path;
    fs::create_directories(file.parent_path());
    std::ofstream(file.string()) << content;
  }

  QueryData genAll() {
    QueryData results;
    genControlInfoUnder(root_.string(), root_.string(), results, empty_config_);
    return results;
  }

  const Row& rowByName(const QueryData& results, const std::string& name) {
    for (const auto& row : results) {
      if (row.at("name") == name) {
        return row;
      }
    }
    static const Row empty;
    return empty;
  }

  fs::path root_;
  const std::map<std::string, std::string> empty_config_;
};

TEST_F(SysctlUtilsTests, nested_tree_reports_each_control_once) {
  writeFile("kernel/ostype", "Linux\n");
  writeFile("kernel/hostname", "testhost\n");
  writeFile("net/ipv4/ip_forward", "0\n");
  writeFile("net/ipv4/conf/all/forwarding", "1\n");
  writeFile("net/ipv4/conf/default/forwarding", "0\n");
  writeFile("net/ipv6/conf/all/forwarding", "0\n");

  const auto results = genAll();
  EXPECT_EQ(results.size(), 6U);

  std::set<std::string> names;
  for (const auto& row : results) {
    names.insert(row.at("name"));
  }
  EXPECT_EQ(names,
            (std::set<std::string>{"kernel.ostype",
                                   "kernel.hostname",
                                   "net.ipv4.ip_forward",
                                   "net.ipv4.conf.all.forwarding",
                                   "net.ipv4.conf.default.forwarding",
                                   "net.ipv6.conf.all.forwarding"}));

  const auto& ostype = rowByName(results, "kernel.ostype");
  EXPECT_EQ(ostype.at("subsystem"), "kernel");
  EXPECT_EQ(ostype.at("current_value"), "Linux");
  EXPECT_EQ(ostype.at("type"), "string");

  const auto& forwarding = rowByName(results, "net.ipv4.conf.all.forwarding");
  EXPECT_EQ(forwarding.at("subsystem"), "net");
  EXPECT_EQ(forwarding.at("current_value"), "1");
}

TEST_F(SysctlUtilsTests, deeply_nested_control_is_not_duplicated) {
  writeFile("a/b/c/d/e/control", "value\n");

  const auto results = genAll();
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results.at(0).at("name"), "a.b.c.d.e.control");
  EXPECT_EQ(results.at(0).at("current_value"), "value");
}

TEST_F(SysctlUtilsTests, config_value_is_applied_by_control_name) {
  writeFile("kernel/ostype", "Linux\n");

  const std::map<std::string, std::string> config = {
      {"kernel.ostype", "configured"}};
  QueryData results;
  genControlInfoUnder(root_.string(), root_.string(), results, config);

  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results.at(0).at("config_value"), "configured");
}

TEST_F(SysctlUtilsTests, name_lookup_reads_existing_control) {
  writeFile("kernel/ostype", "Linux\n");

  QueryData results;
  genControlInfoFromNameUnder(
      root_.string(), "kernel.ostype", results, empty_config_);

  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results.at(0).at("name"), "kernel.ostype");
  EXPECT_EQ(results.at(0).at("current_value"), "Linux");
}

TEST_F(SysctlUtilsTests, name_lookup_rejects_path_escape) {
  writeFile("kernel/ostype", "Linux\n");

  for (const std::string& name : {"",
                                  ".",
                                  "..",
                                  "/",
                                  "/etc/passwd",
                                  "../secret",
                                  "kernel/ostype",
                                  "kernel..ostype",
                                  "kernel.",
                                  ".kernel"}) {
    QueryData results;
    genControlInfoFromNameUnder(root_.string(), name, results, empty_config_);
    EXPECT_TRUE(results.empty()) << "accepted invalid name: " << name;
  }

  QueryData results;
  genControlInfoFromNameUnder(
      root_.string(), "kernel.ostype", results, empty_config_);
  EXPECT_EQ(results.size(), 1U);
}

TEST_F(SysctlUtilsTests, oid_constraint_returns_no_rows) {
  // Linux controls have no numeric MIB: the binary sysctl syscall was removed
  // in Linux 5.5 (and sysctl() in glibc 2.32). An oid constraint must return
  // no rows, whatever it names.
  const std::map<std::string, std::string> config;

  int kern_ostype[2] = {1, 1};
  QueryData known;
  genControlInfo(kern_ostype, 2, known, config);
  EXPECT_TRUE(known.empty());

  int zeros[CTL_DEBUG_MAXID] = {0};
  QueryData unknown;
  genControlInfo(zeros, CTL_DEBUG_MAXID, unknown, config);
  EXPECT_TRUE(unknown.empty());
}

} // namespace tables
} // namespace osquery
