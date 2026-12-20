/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <chrono>
#include <fstream>
#include <future>
#include <memory>
#include <string>
#include <thread>

#include <sys/stat.h>

#include <boost/filesystem.hpp>
#include <gtest/gtest.h>

#include <osquery/sql/sqlite_util.h>
#include <osquery/utils/status/status.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

Status openSQLiteFileCopy(const std::string& path, sqlite3** db);

namespace {

void execute(sqlite3* db, const std::string& sql) {
  char* error = nullptr;
  ASSERT_EQ(sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &error), SQLITE_OK)
      << (error != nullptr ? error : "");
}

/// Creates a database at path with one row in table t.
void createDatabase(const fs::path& path, bool wal) {
  sqlite3* db = nullptr;
  ASSERT_EQ(sqlite3_open(path.string().c_str(), &db), SQLITE_OK);
  if (wal) {
    execute(db, "PRAGMA journal_mode=WAL;");
  }
  execute(db, "CREATE TABLE t(x TEXT); INSERT INTO t VALUES ('row');");
  if (wal) {
    execute(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  }
  sqlite3_close(db);
}

std::string readOneValue(sqlite3* db) {
  sqlite3_stmt* stmt = nullptr;
  std::string value;
  if (sqlite3_prepare_v2(db, "SELECT x FROM t", -1, &stmt, nullptr) ==
          SQLITE_OK &&
      sqlite3_step(stmt) == SQLITE_ROW) {
    value = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
  }
  sqlite3_finalize(stmt);
  return value;
}

/// Runs openSQLiteFileCopy on another thread, so a call that blocks fails the
/// test instead of hanging it.
bool opensWithinTimeout(const std::string& path, Status& status) {
  auto promise = std::make_shared<std::promise<Status>>();
  auto result = promise->get_future();
  std::thread([path, promise]() {
    sqlite3* db = nullptr;
    auto s = openSQLiteFileCopy(path, &db);
    if (db != nullptr) {
      sqlite3_close(db);
    }
    promise->set_value(s);
  }).detach();

  if (result.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
    return false;
  }
  status = result.get();
  return true;
}

size_t countEntries(const fs::path& dir) {
  return std::distance(fs::directory_iterator(dir), fs::directory_iterator());
}

} // namespace

class QuicklookCacheTests : public testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           fs::unique_path("osquery.quicklook.%%%%-%%%%");
    fs::create_directories(dir_);
  }

  void TearDown() override {
    fs::remove_all(dir_);
  }

  fs::path dir_;
};

TEST_F(QuicklookCacheTests, reads_a_copy_of_the_database) {
  for (bool wal : {false, true}) {
    auto path = dir_ / (wal ? "wal.sqlite" : "rollback.sqlite");
    createDatabase(path, wal);
    auto entries = countEntries(dir_);

    sqlite3* db = nullptr;
    auto status = openSQLiteFileCopy(path.string(), &db);
    ASSERT_TRUE(status.ok()) << status.getMessage();
    EXPECT_EQ(readOneValue(db), "row");
    sqlite3_close(db);

    // Nothing was created beside the database: no journal, WAL or shm file.
    EXPECT_EQ(countEntries(dir_), entries);
  }
}

TEST_F(QuicklookCacheTests, refuses_a_fifo_without_blocking) {
  auto fifo = dir_ / "index.sqlite";
  ASSERT_EQ(::mkfifo(fifo.string().c_str(), 0600), 0);
  auto link = dir_ / "link.sqlite";
  fs::create_symlink(fifo, link);

  for (const auto& path : {fifo, link}) {
    Status status;
    ASSERT_TRUE(opensWithinTimeout(path.string(), status))
        << "blocked opening " << path;
    EXPECT_FALSE(status.ok()) << path;
  }
}

TEST_F(QuicklookCacheTests, refuses_what_is_not_a_database) {
  auto text = dir_ / "text.sqlite";
  std::ofstream(text.string()) << std::string(4096, 'x');
  auto tiny = dir_ / "tiny.sqlite";
  std::ofstream(tiny.string()) << "SQLite";

  // A missing file cannot be read, and a short file fails the size check.
  sqlite3* db = nullptr;
  for (const auto& path : {tiny, dir_ / "missing.sqlite"}) {
    auto status = openSQLiteFileCopy(path.string(), &db);
    EXPECT_FALSE(status.ok()) << path;
    EXPECT_EQ(db, nullptr) << path;
    db = nullptr;
  }

  // A file large enough to be a database opens; SQLite only finds out it is
  // not one when the copy is read.
  auto status = openSQLiteFileCopy(text.string(), &db);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  EXPECT_EQ(readOneValue(db), "");
  sqlite3_close(db);
}

} // namespace tables
} // namespace osquery
