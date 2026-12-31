/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <streambuf>

#include <boost/filesystem.hpp>
#include <boost/property_tree/ini_parser.hpp>

#include <gtest/gtest.h>

#include <osquery/sql/sql.h>
#include <osquery/worker/logging/glog/glog_logger.h>

namespace osquery {
namespace tables {

void parseYumConf(const std::string&,
                  std::istream&,
                  QueryData& ults,
                  std::string& repos_dir);

std::vector<std::string> findRepoFiles(const std::string& repos_dirs,
                                       Logger& logger);

class YumSourcesTests : public testing::Test {};

TEST_F(YumSourcesTests, parse_empty_yum_conf) {
  QueryData results;
  std::string repos_dir;
  const std::string& repo_file_name = "/etc/yum.conf";
  std::istringstream stream1("");
  parseYumConf(repo_file_name, stream1, results, repos_dir);
  // Default is used when no main.reposdir is set
  ASSERT_EQ(repos_dir, "/etc/yum.repos.d");
  ASSERT_EQ(results.size(), (unsigned long)0);
}

TEST_F(YumSourcesTests, parse_yum_conf) {
  QueryData results;
  std::string repos_dir;
  const std::string& repo_file_name = "/etc/local/yum.repos.d/example.repo";
  std::istringstream stream2(R"STRLIT(
# Some comment

[main]
cachedir=/var/cache/yum
# This should override the default
reposdir=/etc/local/yum.repos.d

[personal]
baseurl=http://my.repo.url/1/v2/3
enabled=1
name=My personal repo
reposdir=/ignored/path
mirrorlist=http://url.to.mirror.list
metalink=http://url.to.metalink

[math]
baseurl=http://some.math.repo.url
enabled=0
name=Mathematic library repo
gpgcheck=0
gpgkey=ftp://repokeys/mykey
mirrorlist=http://url.to.mirror.list
metalink=http://url.to.metalink
)STRLIT");

  parseYumConf(repo_file_name, stream2, results, repos_dir);
  ASSERT_EQ(repos_dir, "/etc/local/yum.repos.d");
  ASSERT_EQ(results.size(), (unsigned long)2);

  ASSERT_EQ(results.at(0).at("baseurl"), "http://my.repo.url/1/v2/3");
  ASSERT_EQ(results.at(0).at("mirrorlist"), "http://url.to.mirror.list");
  ASSERT_EQ(results.at(0).at("metalink"), "http://url.to.metalink");
  ASSERT_EQ(results.at(0).at("enabled"), "1");
  ASSERT_EQ(results.at(0).at("name"), "My personal repo");
  ASSERT_EQ(results.at(0).at("source"), "/etc/local/yum.repos.d/example.repo");
  ASSERT_EQ(results.at(0).find("gpgcheck"), results.at(0).end());
  ASSERT_EQ(results.at(0).find("gpgkey"), results.at(0).end());

  ASSERT_EQ(results.at(1).at("baseurl"), "http://some.math.repo.url");
  ASSERT_EQ(results.at(1).at("mirrorlist"), "http://url.to.mirror.list");
  ASSERT_EQ(results.at(1).at("metalink"), "http://url.to.metalink");
  ASSERT_EQ(results.at(1).at("enabled"), "0");
  ASSERT_EQ(results.at(1).at("name"), "Mathematic library repo");
  ASSERT_EQ(results.at(1).at("source"), "/etc/local/yum.repos.d/example.repo");
  ASSERT_EQ(results.at(1).at("gpgcheck"), "0");
  ASSERT_EQ(results.at(1).at("gpgkey"), "ftp://repokeys/mykey");
}

TEST_F(YumSourcesTests, parse_continuation_lines) {
  QueryData results;
  std::string repos_dir;
  std::istringstream stream(
      "[multi]\n"
      "name=Several URLs\n"
      "baseurl=http://one.example.com/?a=b\n"
      "        http://two.example.com/?a=b\n"
      "gpgkey=\n"
      "\tfile:///key1\n"
      "   \n"
      "\tfile:///key2\r\n"
      "enabled=1\n"
      "  [next]\n"
      "name=Next\n"
      "baseurl=http://three.example.com/\n");

  parseYumConf("/etc/yum.repos.d/multi.repo", stream, results, repos_dir);
  ASSERT_EQ(results.size(), 2U);

  EXPECT_EQ(results.at(0).at("name"), "Several URLs");
  EXPECT_EQ(results.at(0).at("baseurl"),
            "http://one.example.com/?a=b http://two.example.com/?a=b");
  EXPECT_EQ(results.at(0).at("gpgkey"), "file:///key1 file:///key2");
  EXPECT_EQ(results.at(0).at("enabled"), "1");

  EXPECT_EQ(results.at(1).at("name"), "Next");
  EXPECT_EQ(results.at(1).at("baseurl"), "http://three.example.com/");
}

TEST_F(YumSourcesTests, continuation_after_line_without_equals) {
  QueryData results;
  std::string repos_dir;
  std::istringstream stream(
      "[broken]\n"
      "baseurl\n"
      "  http://one.example.com/?a=b\n");

  EXPECT_THROW(
      parseYumConf("/etc/yum.repos.d/a.repo", stream, results, repos_dir),
      boost::property_tree::ini_parser::ini_parser_error);
}

TEST_F(YumSourcesTests, read_error) {
  // Returns a complete section, then fails.
  class FailingBuffer : public std::streambuf {
   public:
    FailingBuffer() {
      setg(&data_[0], &data_[0], &data_[0] + data_.size());
    }

   protected:
    int_type underflow() override {
      throw std::runtime_error("read failed");
    }

   private:
    std::string data_{"[one]\nname=One\n"};
  };

  QueryData results;
  std::string repos_dir;
  FailingBuffer buffer;
  std::istream stream(&buffer);

  EXPECT_THROW(
      parseYumConf("/etc/yum.repos.d/a.repo", stream, results, repos_dir),
      boost::property_tree::ini_parser::ini_parser_error);
  EXPECT_TRUE(results.empty());
}

TEST_F(YumSourcesTests, several_repos_dirs) {
  namespace fs = boost::filesystem;
  auto root = fs::canonical(fs::temp_directory_path()) /
              fs::unique_path("osquery.yum_sources.%%%%-%%%%");
  std::vector<std::string> expected;
  for (const auto* name : {"a", "b", "c"}) {
    fs::create_directories(root / name);
    auto file = root / name / "test.repo";
    std::ofstream(file.string()) << "[test]\n";
    expected.push_back(file.string());
  }

  QueryData results;
  std::string repos_dirs;
  std::istringstream stream("[main]\nreposdir=" + (root / "a").string() + "," +
                            (root / "b").string() + "\n  " +
                            (root / "c").string() + "\n");
  parseYumConf("/etc/yum.conf", stream, results, repos_dirs);

  GLOGLogger logger;
  EXPECT_EQ(findRepoFiles(repos_dirs, logger), expected);

  // A repeated directory adds nothing
  EXPECT_EQ(findRepoFiles(repos_dirs + ",\t," + repos_dirs, logger), expected);

  fs::remove_all(root);
}

} // namespace tables
} // namespace osquery
