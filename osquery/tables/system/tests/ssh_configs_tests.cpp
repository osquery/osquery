/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <string>

#include <boost/filesystem.hpp>

#include <gtest/gtest.h>

#include <osquery/tables/system/ssh_configs.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

class SshConfigsTests : public testing::Test {
 protected:
  void SetUp() override {
    directory_ = fs::temp_directory_path() /
                 fs::unique_path("osquery.ssh_configs_tests.%%%%-%%%%");
    ASSERT_TRUE(fs::create_directories(directory_));
    config_path_ = directory_ / "config";
  }

  void TearDown() override {
    boost::system::error_code ec;
    fs::remove_all(directory_, ec);
  }

  /// Write the content to the test's config file and parse it.
  QueryData parse(const std::string& content, const std::string& uid = "501") {
    {
      // Binary mode, so that Windows doesn't rewrite the line endings.
      std::ofstream out(config_path_.string(),
                        std::ios::binary | std::ios::trunc);
      out << content;
    }

    QueryData results;
    genSshConfig(uid, "20", config_path_, results);
    return results;
  }

  void expectRow(const Row& row,
                 const std::string& block,
                 const std::string& option,
                 const std::string& uid = "501") {
    EXPECT_EQ(row.size(), 4U);
    EXPECT_EQ(row.at("uid"), uid);
    EXPECT_EQ(row.at("block"), block);
    EXPECT_EQ(row.at("option"), option);
    EXPECT_EQ(row.at("ssh_config_file"), config_path_.string());
  }

  fs::path directory_;
  fs::path config_path_;
};

TEST_F(SshConfigsTests, test_options_are_grouped_by_block) {
  auto rows = parse(
      "ServerAliveInterval 60\n"
      "\n"
      "Host bastion\n"
      "  User admin\n"
      "  Port 2222\n"
      "\n"
      "Match host *.example.com user deploy\n"
      "  ForwardAgent yes\n"
      "\n"
      "Host *\n"
      "  StrictHostKeyChecking no");

  ASSERT_EQ(rows.size(), 5U);
  // Options before the first Host or Match line apply to every host.
  expectRow(rows[0], "", "serveraliveinterval 60");
  expectRow(rows[1], "host bastion", "user admin");
  expectRow(rows[2], "host bastion", "port 2222");
  expectRow(
      rows[3], "match host *.example.com user deploy", "forwardagent yes");
  // The last line has no newline.
  expectRow(rows[4], "host *", "stricthostkeychecking no");
}

TEST_F(SshConfigsTests, test_comments_and_blank_lines_are_skipped) {
  auto rows = parse(
      "# A comment\n"
      "   \n"
      "Host a\n"
      "\t# An indented comment\n"
      "    User alice   \n"
      "#Host b\n"
      "\tPort 22\n");

  ASSERT_EQ(rows.size(), 2U);
  // Leading and trailing whitespace is removed.
  expectRow(rows[0], "host a", "user alice");
  // A commented-out Host line doesn't start a block.
  expectRow(rows[1], "host a", "port 22");
}

TEST_F(SshConfigsTests, test_blocks_and_options_are_lowercased) {
  // This records the table's long-standing output. The whole line is
  // lowercased, which includes argument values such as file paths.
  auto rows = parse(
      "HOST Build-Server\n"
      "  IdentityFile ~/.ssh/ID_Work\n"
      "MATCH User Root\n"
      "  PermitLocalCommand YES\n");

  ASSERT_EQ(rows.size(), 2U);
  expectRow(rows[0], "host build-server", "identityfile ~/.ssh/id_work");
  expectRow(rows[1], "match user root", "permitlocalcommand yes");
}

TEST_F(SshConfigsTests, test_keywords_that_start_with_host_are_options) {
  auto rows = parse(
      "Host a\n"
      "  HostName a.example.com\n"
      "  HostKeyAlias a-alias\n"
      "  HostbasedAuthentication no\n");

  ASSERT_EQ(rows.size(), 3U);
  expectRow(rows[0], "host a", "hostname a.example.com");
  expectRow(rows[1], "host a", "hostkeyalias a-alias");
  expectRow(rows[2], "host a", "hostbasedauthentication no");
}

TEST_F(SshConfigsTests, test_tab_and_equals_separators_start_a_block) {
  // ssh accepts a tab, or optional whitespace and one '=', between a keyword
  // and its arguments.
  auto rows = parse(
      "Host first\n"
      "  User one\n"
      "Host\tsecond\n"
      "\tUser\ttwo\n"
      "Host=third\n"
      "  User=three\n"
      "Match\tuser root\n"
      "  User four\n"
      "Host = fifth\n"
      "  User five\n");

  ASSERT_EQ(rows.size(), 5U);
  expectRow(rows[0], "host first", "user one");
  expectRow(rows[1], "host\tsecond", "user\ttwo");
  expectRow(rows[2], "host=third", "user=three");
  expectRow(rows[3], "match\tuser root", "user four");
  expectRow(rows[4], "host = fifth", "user five");
}

TEST_F(SshConfigsTests, test_windows_line_endings) {
  auto rows = parse(
      "Host a\r\n"
      "  User alice\r\n"
      "\r\n"
      "Host b\r\n"
      "  User bob\r\n");

  ASSERT_EQ(rows.size(), 2U);
  expectRow(rows[0], "host a", "user alice");
  expectRow(rows[1], "host b", "user bob");
}

TEST_F(SshConfigsTests, test_files_without_options_give_no_rows) {
  EXPECT_TRUE(parse("").empty());
  EXPECT_TRUE(parse("\n\n").empty());
  EXPECT_TRUE(parse("# Only a comment\n").empty());
  // A block with no options gives no rows either.
  EXPECT_TRUE(parse("Host a\nHost b\n").empty());
}

TEST_F(SshConfigsTests, test_unreadable_paths_give_no_rows) {
  QueryData results;
  genSshConfig("501", "20", directory_ / "does-not-exist", results);
  EXPECT_TRUE(results.empty());

  // A directory in place of the file.
  genSshConfig("501", "20", directory_, results);
  EXPECT_TRUE(results.empty());
}

TEST_F(SshConfigsTests, test_rows_are_appended_with_the_given_uid) {
  auto results = parse("Host a\n  User alice\n", "0");
  ASSERT_EQ(results.size(), 1U);
  expectRow(results[0], "host a", "user alice", "0");

  // A second file adds to the existing rows, and starts without a block.
  auto second_path = directory_ / "second";
  {
    std::ofstream out(second_path.string(), std::ios::binary);
    out << "Port 2200\n";
  }
  genSshConfig("1000", "1000", second_path, results);
  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[1].at("uid"), "1000");
  EXPECT_EQ(results[1].at("block"), "");
  EXPECT_EQ(results[1].at("option"), "port 2200");
  EXPECT_EQ(results[1].at("ssh_config_file"), second_path.string());
}

} // namespace tables
} // namespace osquery
