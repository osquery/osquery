/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <sys/stat.h>
#include <unistd.h>

#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <boost/filesystem.hpp>

#include <osquery/filesystem/filesystem.h>
#include <osquery/tables/system/posix/authorized_keys.h>
#include <osquery/tables/system/posix/known_hosts.h>
#include <osquery/tables/system/posix/shell_history.h>
#include <osquery/tables/system/posix/ssh_keys.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/worker/logging/glog/glog_logger.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

void genSshConfigForUser(const std::string& uid,
                         const std::string& gid,
                         const std::string& directory,
                         QueryData& results);

/// The files in the home directory of a user without an account. Only root can
/// create it, and only root reads the files of other users.
class UserFilesTests : public testing::Test {
 protected:
  const uid_t kUid{65533};
  const gid_t kGid{65533};
  const std::string uid_{std::to_string(kUid)};
  const std::string gid_{std::to_string(kGid)};

  void SetUp() override {
    if (getuid() != 0) {
      GTEST_SKIP() << "Only root can read the files of other users";
    }

    // Everybody can reach /tmp, unlike some temporary directories of root. It
    // is a symlink on macOS.
    base_ = fs::canonical("/tmp") /
            fs::unique_path("osquery.user_files_tests.%%%%-%%%%");
    home_ = base_ / "home";
    fs::create_directories(home_ / ".ssh");
    ASSERT_EQ(::chmod(base_.c_str(), 0755), 0);
    giveToUser(home_);
    giveToUser(home_ / ".ssh");
  }

  void TearDown() override {
    if (!base_.empty()) {
      fs::remove_all(base_);
    }
  }

  void giveToUser(const fs::path& path) {
    ASSERT_EQ(::lchown(path.c_str(), kUid, kGid), 0);
  }

  void createFile(const fs::path& path,
                  const std::string& content,
                  mode_t mode) {
    ASSERT_TRUE(writeTextFile(path, content, mode).ok());
    ASSERT_EQ(::chmod(path.c_str(), mode), 0);
  }

  void createLink(const fs::path& target, const fs::path& link) {
    fs::create_symlink(target, link);
    giveToUser(link);
  }

  /// The content of a file as openUserFile finds it, or "nothing".
  std::string readAsUser(const fs::path& path) {
    auto file = openUserFile(uid_, gid_, home_, path);
    std::string content;
    if (file == nullptr || !readFile(*file, content).ok()) {
      content = "nothing";
    }

    // The privileges are back in any case.
    EXPECT_EQ(geteuid(), getuid());
    EXPECT_EQ(getegid(), getgid());
    return content;
  }

  fs::path base_;
  fs::path home_;
};

TEST_F(UserFilesTests, test_root_open_user_file) {
  createFile(home_ / "own", "own", 0600);
  giveToUser(home_ / "own");
  createFile(home_ / "of_root", "of root", 0600);
  createFile(base_ / "public", "public", 0644);
  createFile(base_ / "secret", "secret", 0640);
  // Everybody can read this file, but not reach it.
  fs::create_directory(base_ / "private");
  ASSERT_EQ(::chmod((base_ / "private").c_str(), 0700), 0);
  createFile(base_ / "private" / "file", "private", 0644);

  // Files in the directory itself
  EXPECT_EQ(readAsUser(home_ / "own"), "own");
  EXPECT_EQ(readAsUser(home_ / "of_root"), "of root");
  EXPECT_EQ(readAsUser(home_ / "missing"), "nothing");

  // A symlink to a file, or in place of a directory
  createLink("own", home_ / "to_own");
  createLink(base_ / "public", home_ / "to_public");
  createLink(base_ / "secret", home_ / "to_secret");
  createLink(base_ / "private", home_ / "to_private");
  createLink(base_ / "private" / "file", home_ / "to_private_file");
  EXPECT_EQ(readAsUser(home_ / "to_own"), "own");
  EXPECT_EQ(readAsUser(home_ / "to_public"), "public");
  EXPECT_EQ(readAsUser(home_ / "to_secret"), "nothing");
  EXPECT_EQ(readAsUser(home_ / "to_private" / "file"), "nothing");
  EXPECT_EQ(readAsUser(home_ / "to_private_file"), "nothing");

  // A path outside of the directory, as globbing returns it for a symlink
  EXPECT_EQ(readAsUser(base_ / "private" / "file"), "nothing");
  EXPECT_EQ(readAsUser(home_ / ".." / "secret"), "nothing");
}

TEST_F(UserFilesTests, test_root_linked_home) {
  // The home directory may be behind a symlink, which is not the user's.
  createFile(home_ / "of_root", "of root", 0600);
  fs::create_symlink(home_, base_ / "linked_home");
  auto linked_home = base_ / "linked_home";

  EXPECT_NE(openUserFile(uid_, gid_, linked_home, linked_home / "of_root"),
            nullptr);
  // The path as globbing returns it
  EXPECT_NE(openUserFile(uid_, gid_, linked_home, home_ / "of_root"), nullptr);

  // A trailing slash in the account database
  auto home = home_.string() + "/";
  EXPECT_NE(openUserFile(uid_, gid_, home, fs::path(home) / "of_root"),
            nullptr);
}

TEST_F(UserFilesTests, test_root_tables) {
  auto secret = base_ / "secret";
  createFile(secret, "ssh-rsa AAAA\nhost secret\n", 0600);

  QueryData results;
  GLOGLogger logger;
  std::vector<std::string> commands;
  auto predicate = [&commands](DynamicTableRowHolder& r) {
    commands.push_back(r["command"]);
  };
  auto generate = [&]() {
    results.clear();
    commands.clear();
    auto home = home_.string();
    impl::genSSHkeysForHosts(uid_, gid_, home, results);
    genSSHkeysForUser(uid_, gid_, home, results, logger);
    genSSHkeyForHosts(uid_, gid_, home, results, logger);
    genSshConfigForUser(uid_, gid_, home, results);
    genShellHistoryForUser(uid_, gid_, home, predicate);
    genShellHistoryFromBashSessions(uid_, gid_, home, predicate);
  };

  // Nothing comes from a file that the user cannot read.
  createLink(secret, home_ / ".ssh" / "known_hosts");
  createLink(secret, home_ / ".ssh" / "authorized_keys");
  createLink(secret, home_ / ".ssh" / "config");
  createLink(secret, home_ / ".bash_history");
  fs::create_directory(base_ / "sessions");
  ASSERT_EQ(::chmod((base_ / "sessions").c_str(), 0700), 0);
  createFile(base_ / "sessions" / "1.history", "secret\n", 0644);
  createLink(base_ / "sessions", home_ / ".bash_sessions");
  generate();
  EXPECT_TRUE(results.empty());
  EXPECT_TRUE(commands.empty());

  // One such file does not hide the next one.
  createFile(home_ / ".ssh" / "authorized_keys2", "ssh-rsa BBBB\n", 0600);
  giveToUser(home_ / ".ssh" / "authorized_keys2");
  generate();
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["key"], "BBBB");

  // The same files are read if the user can read them.
  ASSERT_EQ(::chmod(secret.c_str(), 0644), 0);
  ASSERT_EQ(::chmod((base_ / "sessions").c_str(), 0755), 0);
  generate();
  // Two hosts, a key in each of both files and an option
  EXPECT_EQ(results.size(), 2U + 2U + 1U);
  // Two lines of the history and one of the session
  EXPECT_EQ(commands.size(), 2U + 1U);
}

} // namespace tables
} // namespace osquery
