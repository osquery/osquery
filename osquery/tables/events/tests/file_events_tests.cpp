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

#ifdef __linux__
#include <sys/inotify.h>

#include <osquery/tables/events/linux/file_events.h>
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

#ifdef __linux__
namespace {
constexpr unsigned int kTestNoEventMask = 0;
} // namespace

TEST_F(FileEventsTableTests, test_file_event_should_hash) {
  FilePathRateLimiter limiter(30);

  // Creation and close are always hashed.
  EXPECT_TRUE(fileEventShouldHash("CREATED", kTestNoEventMask, "/a", limiter));
  EXPECT_TRUE(fileEventShouldHash("UPDATED", IN_CLOSE_WRITE, "/a", limiter));
  EXPECT_TRUE(fileEventShouldHash("UPDATED", IN_CLOSE_WRITE, "/a", limiter));

  // Creation and close count as a hash for their interval, so the write
  // that follows a create, and the first write after a close, are skipped.
  EXPECT_TRUE(fileEventShouldHash("CREATED", kTestNoEventMask, "/c", limiter));
  EXPECT_FALSE(fileEventShouldHash("UPDATED", kTestNoEventMask, "/c", limiter));
  EXPECT_TRUE(fileEventShouldHash("UPDATED", IN_CLOSE_WRITE, "/c", limiter));
  EXPECT_FALSE(fileEventShouldHash("UPDATED", kTestNoEventMask, "/c", limiter));

  // A write in progress is hashed at most once per interval.
  EXPECT_TRUE(fileEventShouldHash("UPDATED", kTestNoEventMask, "/b", limiter));
  EXPECT_FALSE(fileEventShouldHash("UPDATED", kTestNoEventMask, "/b", limiter));

  // Other actions are not hashed.
  EXPECT_FALSE(fileEventShouldHash("MOVED_TO", IN_MOVED_TO, "/a", limiter));
  EXPECT_FALSE(fileEventShouldHash("OPENED", IN_OPEN, "/a", limiter));
}

TEST_F(FileEventsTableTests, test_file_path_rate_limiter) {
  FilePathRateLimiter limiter(3600);

  EXPECT_TRUE(limiter.allow("/a"));
  EXPECT_FALSE(limiter.allow("/a"));
  EXPECT_TRUE(limiter.allow("/b"));

  limiter.clear();
  EXPECT_TRUE(limiter.allow("/a"));

  // A dropped path is allowed again immediately.
  FilePathRateLimiter forgotten(3600);
  EXPECT_TRUE(forgotten.allow("/gone"));
  forgotten.forget("/gone");
  EXPECT_TRUE(forgotten.allow("/gone"));

  // Recording outside the limiter suppresses the next allowance.
  FilePathRateLimiter recorded(3600);
  recorded.record("/done-elsewhere");
  EXPECT_FALSE(recorded.allow("/done-elsewhere"));

  // A zero interval disables the limiting.
  FilePathRateLimiter unlimited(0);
  EXPECT_TRUE(unlimited.allow("/a"));
  EXPECT_TRUE(unlimited.allow("/a"));
}

TEST_F(FileEventsTableTests, test_file_path_rate_limiter_intervals) {
  // A controllable clock, so the interval boundaries are deterministic.
  std::int64_t now = 1000;
  FilePathRateLimiter limiter(30, [&now] { return now; });

  // Suppressed before the interval, eligible again at and past it.
  EXPECT_TRUE(limiter.allow("/a"));
  now = 1029;
  EXPECT_FALSE(limiter.allow("/a"));
  now = 1030;
  EXPECT_TRUE(limiter.allow("/a"));

  // Stale entries are dropped by the sweep, at most once per interval,
  // so the map stays bounded by the paths seen in the last interval.
  EXPECT_EQ(limiter.size(), 1u);
  now = 1031;
  EXPECT_TRUE(limiter.allow("/b"));
  EXPECT_EQ(limiter.size(), 2u);
  now = 1060;
  EXPECT_TRUE(limiter.allow("/c"));
  // The sweep at 1060 dropped /a (age 30) and kept /b (age 29);
  // /a's absence is not observable through allow(), but the bound is.
  EXPECT_EQ(limiter.size(), 2u);
}
#endif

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
