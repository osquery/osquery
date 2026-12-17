/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <cctype>
#include <string>

#include <boost/filesystem.hpp>
#include <gtest/gtest.h>

#include <osquery/filesystem/local_path.h>

namespace fs = boost::filesystem;

namespace osquery {

class LocalPathTests : public testing::Test {};

TEST_F(LocalPathTests, windows_local_drive_paths) {
  EXPECT_TRUE(isLocalWindowsPath("C:\\Users\\me\\ext"));
  EXPECT_TRUE(isLocalWindowsPath("c:/Users/me/ext"));
  EXPECT_TRUE(isLocalWindowsPath("C:\\"));
  // Names that only start like a device name are files.
  EXPECT_TRUE(isLocalWindowsPath("C:\\x\\CONSOLE"));
  EXPECT_TRUE(isLocalWindowsPath("C:\\x\\COM10"));
  EXPECT_TRUE(isLocalWindowsPath("C:\\x\\nul_file"));
}

TEST_F(LocalPathTests, windows_remote_and_device_paths) {
  for (const auto& path : {
           "\\\\server\\share\\ext",
           "//server/share/ext",
           "\\/server\\share\\ext",
           "\\\\?\\UNC\\server\\share\\ext",
           "\\\\.\\UNC\\server\\share\\ext",
           "\\\\?\\GLOBALROOT\\Device\\Mup\\server\\share\\ext",
           "\\\\server@SSL@443\\dav\\ext",
           "\\\\server@8080\\dav\\ext",
           "\\\\.\\pipe\\name",
           "\\\\.\\COM1",
           "\\\\?\\C:\\x",
           "\\Users\\me\\ext",
           "C:Users\\me\\ext",
           "Users\\me\\ext",
           "",
           "C:",
           "C:\\x\\CON",
           "C:\\x\\con.txt",
           "C:\\x\\NUL .txt",
           "C:\\COM1\\x",
           "C:\\x\\lpt9.log",
           "C:\\x\\CONOUT$",
           "C:\\x\\COM\xC2\xB9",
       }) {
    EXPECT_FALSE(isLocalWindowsPath(path)) << path;
  }
}

#ifndef WIN32

class LocalPathWalkTests : public testing::Test {
 protected:
  void SetUp() override {
    base_ = fs::canonical(fs::temp_directory_path()) /
            fs::unique_path("osquery.local_path.%%%%-%%%%");
    fs::create_directories(base_ / "auto" / "mounted");
    fs::create_directories(base_ / "auto" / "unmounted");
    fs::create_directories(base_ / "local" / "ext");

    // base/auto stands in for an automount point like /net, with
    // base/auto/mounted already mounted, like a logged-in user's home.
    mounts_.automount_points = {(base_ / "auto").string()};
    mounts_.mount_points = {
        "/", (base_ / "auto").string(), (base_ / "auto" / "mounted").string()};
  }

  void TearDown() override {
    fs::remove_all(base_);
  }

  std::optional<std::string> resolve(const fs::path& path) {
    return resolvePathOutsideAutomounts(path.string(), mounts_);
  }

  fs::path base_;
  MountTable mounts_;
};

TEST_F(LocalPathWalkTests, resolves_local_paths) {
  EXPECT_EQ(resolve(base_ / "local" / "ext"), (base_ / "local/ext").string());
  EXPECT_EQ(resolve(base_ / "local" / "." / "ext"),
            (base_ / "local/ext").string());
  EXPECT_EQ(resolvePathOutsideAutomounts("/", mounts_), "/");

  // What is already mounted inside an automount point resolves as usual.
  EXPECT_EQ(resolve(base_ / "auto" / "mounted" / "missing"),
            (base_ / "auto/mounted/missing").string());

  // A missing component ends the walk; the rest is only text.
  EXPECT_EQ(resolve(base_ / "local" / "missing" / ".." / "ext"),
            (base_ / "local/ext").string());
}

TEST_F(LocalPathWalkTests, resolves_symlinks) {
  fs::create_symlink("ext", base_ / "local" / "relative");
  fs::create_symlink(base_ / "local" / "ext", base_ / "local" / "absolute");

  EXPECT_EQ(resolve(base_ / "local" / "relative"),
            (base_ / "local/ext").string());
  EXPECT_EQ(resolve(base_ / "local" / "absolute" / "manifest.json"),
            (base_ / "local/ext/manifest.json").string());
}

TEST_F(LocalPathWalkTests, refuses_unmounted_names_in_automount_points) {
  EXPECT_FALSE(resolve(base_ / "auto" / "unmounted"));
  EXPECT_FALSE(resolve(base_ / "auto" / "unmounted" / "ext"));
  // Refused before it is looked up, so whether it exists does not matter.
  EXPECT_FALSE(resolve(base_ / "auto" / "missing-host" / "export"));
  EXPECT_FALSE(resolve(base_ / "local" / ".." / "auto" / "unmounted"));
  // The name is looked up before the "..", as the kernel would.
  EXPECT_FALSE(resolve(base_ / "auto" / "unmounted" / ".." / ".." / "local"));
}

TEST_F(LocalPathWalkTests, refuses_dotdot_escape_into_automount_points) {
  // A missing component ends the walk, but a ".." after it can still climb
  // back into an automount point.
  EXPECT_FALSE(resolve(base_ / "missing" / ".." / "auto" / "unmounted"));
  EXPECT_FALSE(resolve(base_ / "local" / "missing" / ".." / ".." / "auto" /
                       "unmounted"));
  // What is already mounted still resolves.
  EXPECT_EQ(resolve(base_ / "missing" / ".." / "auto" / "mounted" / "ext"),
            (base_ / "auto/mounted/ext").string());
}

TEST_F(LocalPathWalkTests, refuses_symlinks_into_automount_points) {
  fs::create_symlink(base_ / "auto" / "unmounted", base_ / "local" / "abs");
  fs::create_symlink("../auto/unmounted", base_ / "local" / "rel");
  fs::create_symlink("abs", base_ / "local" / "chained");

  EXPECT_FALSE(resolve(base_ / "local" / "abs" / "ext"));
  EXPECT_FALSE(resolve(base_ / "local" / "rel" / "ext"));
  EXPECT_FALSE(resolve(base_ / "local" / "chained"));
}

TEST_F(LocalPathWalkTests, refuses_relative_paths_and_symlink_loops) {
  EXPECT_FALSE(resolvePathOutsideAutomounts("local/ext", mounts_));
  EXPECT_FALSE(resolvePathOutsideAutomounts("", mounts_));

  fs::create_symlink("loop", base_ / "local" / "loop");
  EXPECT_FALSE(resolve(base_ / "local" / "loop"));
}

#ifdef __APPLE__
TEST_F(LocalPathWalkTests, compares_mount_points_without_case_on_macos) {
  auto upper = (base_ / "auto" / "unmounted").string();
  std::transform(
      upper.begin(), upper.end(), upper.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
      });
  boost::system::error_code ec;
  if (!fs::exists(upper, ec)) {
    GTEST_SKIP() << "the temporary directory is on a case-sensitive volume";
  }
  EXPECT_FALSE(resolvePathOutsideAutomounts(upper, mounts_));
}
#endif

TEST_F(LocalPathWalkTests, reads_the_mount_table) {
  auto table = getMountTable();
  EXPECT_EQ(table.mount_points.count("/"), 1U);
  for (const auto& point : table.automount_points) {
    EXPECT_EQ(table.mount_points.count(point), 1U) << point;
  }
  EXPECT_EQ(resolveLocalPath(base_.string()), base_.string());
}

#endif

} // namespace osquery
