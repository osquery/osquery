/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#ifndef WIN32
#include <cstring>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <osquery/config/config.h>
#include <osquery/config/tests/test_utils.h>
#include <osquery/core/flags.h>
#include <osquery/core/system.h>
#include <osquery/database/database.h>
#include <osquery/events/events.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/registry/registry.h>
#include <osquery/sql/sql.h>
#include <osquery/tables/events/event_utils.h>

namespace osquery {

DECLARE_bool(ignore_registry_exceptions);

class FileEventSubscriber;

class FileEventsTableTests : public testing::Test {
 public:
  void SetUp() override {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();

    Config::get().reset();

    // Promote registry access exceptions when testing tables and SQL.
    exceptions_ = FLAGS_ignore_registry_exceptions;
    FLAGS_ignore_registry_exceptions = false;

    // Setup configuration parsers for file paths accesses.
    Registry::get().registry("config_parser")->setUp();
  }

  void TearDown() override {
    FLAGS_ignore_registry_exceptions = exceptions_;
  }

 protected:
  Status load() {
    return Config::get().load();
  }

 private:
  bool exceptions_{false};
};

#ifndef WIN32
TEST_F(FileEventsTableTests, test_decorate_file_event_skips_hash_for_fifo) {
  // Regression test: decorateFileEvent must not hash non-regular files.
  // Before the fix, FIFOs (e.g. GNU make's jobserver pipe) would be opened
  // and drained by readFile() via hashMultiFromFile().
  const std::string fifo_path =
      "/tmp/osquery_fim_fifo_test_" + std::to_string(::getpid());
  ::unlink(fifo_path.c_str());
  ASSERT_EQ(0, ::mkfifo(fifo_path.c_str(), 0600))
      << "mkfifo failed: " << std::strerror(errno);

  Row r;
  decorateFileEvent(fifo_path, /* hash */ true, r);

  EXPECT_EQ(r.at("hashed"), "0");
  EXPECT_EQ(r.count("md5"), 0u);
  EXPECT_EQ(r.count("sha1"), 0u);
  EXPECT_EQ(r.count("sha256"), 0u);

  ::unlink(fifo_path.c_str());
}

TEST_F(FileEventsTableTests, test_decorate_file_event_hashes_regular_file) {
  const std::string file_path =
      "/tmp/osquery_fim_file_test_" + std::to_string(::getpid());
  {
    std::ofstream f(file_path);
    f << "osquery test content";
  }

  Row r;
  decorateFileEvent(file_path, /* hash */ true, r);

  EXPECT_NE(r.at("hashed"), "0");
  EXPECT_FALSE(r.at("md5").empty());
  EXPECT_FALSE(r.at("sha1").empty());
  EXPECT_FALSE(r.at("sha256").empty());

  ::unlink(file_path.c_str());
}

TEST_F(FileEventsTableTests, test_decorate_file_event_stat_columns) {
  const std::string file_path =
      "/tmp/osquery_fim_stat_test_" + std::to_string(::getpid());
  {
    std::ofstream f(file_path);
    f << "osquery test content";
  }
  ASSERT_EQ(0, ::chmod(file_path.c_str(), 0640));

  struct stat file_stat {};
  ASSERT_EQ(0, ::stat(file_path.c_str(), &file_stat));

  Row r;
  decorateFileEvent(file_path, /* hash */ false, r);
  EXPECT_EQ(r.at("inode"), BIGINT(file_stat.st_ino));
  EXPECT_EQ(r.at("uid"), BIGINT(file_stat.st_uid));
  EXPECT_EQ(r.at("gid"), BIGINT(file_stat.st_gid));
  EXPECT_EQ(r.at("mode"), lsperms(file_stat.st_mode));
  EXPECT_EQ(r.at("size"), BIGINT(file_stat.st_size));
  EXPECT_EQ(r.at("atime"), BIGINT(file_stat.st_atime));
  EXPECT_EQ(r.at("mtime"), BIGINT(file_stat.st_mtime));
  EXPECT_EQ(r.at("ctime"), BIGINT(file_stat.st_ctime));
  EXPECT_EQ(r.count("md5"), 0u);

  // A symlink reports the target's stat.
  const std::string link_path = file_path + ".link";
  ::unlink(link_path.c_str());
  ASSERT_EQ(0, ::symlink(file_path.c_str(), link_path.c_str()));
  Row link_row;
  decorateFileEvent(link_path, /* hash */ false, link_row);
  EXPECT_EQ(link_row.at("inode"), BIGINT(file_stat.st_ino));
  ::unlink(link_path.c_str());

  // A dangling symlink reports the link's own stat.
  const std::string dangling_path = file_path + ".dangling";
  ::unlink(dangling_path.c_str());
  const std::string missing_path = file_path + ".missing";
  ASSERT_EQ(0, ::symlink(missing_path.c_str(), dangling_path.c_str()));
  struct stat dangling_stat {};
  ASSERT_EQ(0, ::lstat(dangling_path.c_str(), &dangling_stat));
  Row dangling_row;
  decorateFileEvent(dangling_path, /* hash */ false, dangling_row);
  EXPECT_EQ(dangling_row.at("inode"), BIGINT(dangling_stat.st_ino));
  ::unlink(dangling_path.c_str());

  // A path that cannot be stat-ed sets none of the common columns.
  Row missing_row;
  decorateFileEvent(missing_path, /* hash */ false, missing_row);
  for (const auto& column : kCommonFileColumns) {
    EXPECT_EQ(missing_row.count(column), 0u) << column;
  }

  ::unlink(file_path.c_str());
}

TEST_F(FileEventsTableTests, test_subscriber_exists) {
  ASSERT_TRUE(Registry::get().exists("event_subscriber", "file_events"));

  // Note: do not perform a reinterpret cast like this.
  auto plugin = Registry::get().plugin("event_subscriber", "file_events");
  auto* subscriber =
      reinterpret_cast<std::shared_ptr<FileEventSubscriber>*>(&plugin);
  EXPECT_NE(subscriber, nullptr);
}
#endif

TEST_F(FileEventsTableTests, test_table_empty) {
  // Attach/create the publishers.
  attachEvents();

  auto results = SQL::selectAllFrom("file_events");
  EXPECT_EQ(results.size(), 0U);
}

class FileEventsTestsConfigPlugin : public ConfigPlugin {
 public:
  Status genConfig(std::map<std::string, std::string>& config) override {
    auto doc = getUnrestrictedPack();
    return doc.toString(config["data"]);
  }
};

#ifndef WIN32
TEST_F(FileEventsTableTests, test_configure_subscriptions) {
  // Attach/create the publishers.
  attachEvents();

  // Load a configuration with file paths, verify subscriptions.
  auto registry = RegistryFactory::get().registry("config");
  registry->add("file_events_tests",
                std::make_shared<FileEventsTestsConfigPlugin>());
  RegistryFactory::get().setActive("config", "file_events_tests");
  this->load();

  // Explicitly request a configure for subscribers.
  Registry::get().registry("event_subscriber")->configure();

  std::string q = "select * from osquery_events where name = 'file_events'";

  {
    SQL results(q);
    ASSERT_EQ(results.rows().size(), 1U);
    auto& row = results.rows()[0];
    // Expect the paths within "unrestricted_pack" to be created as
    // subscriptions.
    EXPECT_EQ(row.at("subscriptions"), "2");
  }

  // The most important part, make sure a reconfigure removes the subscriptions.
  Config::get().update({{"data", "{}"}});

  {
    SQL results(q);
    auto& row2 = results.rows()[0];
    EXPECT_EQ(row2.at("subscriptions"), "0");
  }
}
#endif /* WIN32 */
} // namespace osquery
