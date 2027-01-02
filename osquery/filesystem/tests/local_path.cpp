/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#ifndef WIN32
#include <sys/stat.h>
#endif

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <memory>
#include <set>
#include <sstream>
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
  // A stream of an ordinary file is not a device.
  EXPECT_TRUE(isLocalWindowsPath("C:\\x\\file.txt:stream"));
}

TEST_F(LocalPathTests, mountinfo_indirect_map) {
  // autofs -hosts on /net, with one server's export mounted inside it.
  std::istringstream mountinfo(
      "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
      "40 22 0:35 / /net rw,relatime shared:20 - autofs /etc/auto.net "
      "rw,fd=6,pgrp=900,timeout=300,minproto=5,maxproto=5,indirect\n"
      "41 40 0:40 / /net/fileserver/export rw,relatime shared:21 - nfs4 "
      "fileserver:/export rw,vers=4.2\n");
  auto table = parseMountInfo(mountinfo);

  EXPECT_EQ(table.automount_points, std::set<std::string>({"/net"}));
  EXPECT_EQ(table.mount_points,
            std::set<std::string>({"/", "/net", "/net/fileserver/export"}));
}

TEST_F(LocalPathTests, mountinfo_mounted_direct_automount) {
  // A systemd automount unit (or an autofs direct map) on /home: once it has
  // mounted, the file system sits on the automount point itself. /srv/data is
  // the same kind of automount point, with nothing mounted yet.
  std::istringstream mountinfo(
      "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
      "50 22 0:41 / /home rw,relatime shared:30 - autofs systemd-1 "
      "rw,fd=40,pgrp=1,timeout=0,minproto=5,maxproto=5,direct\n"
      "51 50 0:42 / /home rw,relatime shared:31 - nfs4 "
      "fileserver:/export/home rw,vers=4.2\n"
      "52 22 0:43 / /srv/data rw,relatime shared:32 - autofs systemd-1 "
      "rw,fd=41,pgrp=1,timeout=0,minproto=5,maxproto=5,direct\n"
      "53 22 0:44 / /mnt/with\\040space rw - autofs /etc/auto.misc rw\n");
  auto table = parseMountInfo(mountinfo);

  EXPECT_EQ(table.automount_points,
            std::set<std::string>({"/srv/data", "/mnt/with space"}));
  EXPECT_EQ(table.mount_points.count("/home"), 1U);
}

TEST_F(LocalPathTests, mountinfo_unrelated_mount_does_not_cover) {
  // A mount at the same path covers an automount point only when it is
  // mounted on it: 61 is on the root file system and under the automount.
  std::istringstream mountinfo(
      "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
      "61 22 0:50 / /data rw - xfs /dev/sdb1 rw\n"
      "60 61 0:51 / /data rw - autofs systemd-1 rw,direct\n");
  auto table = parseMountInfo(mountinfo);

  EXPECT_EQ(table.automount_points, std::set<std::string>({"/data"}));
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
           // A trailing colon or a stream name still names the device.
           "C:\\x\\NUL:",
           "C:\\x\\com1:",
           "C:\\x\\con:stream",
           "C:\\x\\AUX .txt:stream",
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

  // Below a missing component the path is only text, and a ".." that leaves
  // the missing part goes back to looking names up.
  EXPECT_EQ(resolve(base_ / "local" / "missing" / ".." / "ext"),
            (base_ / "local/ext").string());
  EXPECT_EQ(resolve(base_ / "local" / "missing" / "deeper"),
            (base_ / "local/missing/deeper").string());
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

TEST_F(LocalPathWalkTests, resolves_inside_a_mounted_direct_automount) {
  // base/auto as a direct automount point: once its file system is mounted
  // on it, every name inside it is on that file system.
  auto point = (base_ / "auto").string();
  auto automount =
      "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
      "50 22 0:41 / " +
      point + " rw - autofs systemd-1 rw,direct\n";

  std::istringstream unmounted(automount);
  auto table = parseMountInfo(unmounted);
  EXPECT_FALSE(
      resolvePathOutsideAutomounts((base_ / "auto/unmounted").string(), table));

  std::istringstream mounted(automount + "51 50 0:42 / " + point +
                             " rw - nfs4 fileserver:/export rw\n");
  table = parseMountInfo(mounted);
  EXPECT_EQ(resolvePathOutsideAutomounts(
                (base_ / "auto/unmounted/ext").string(), table),
            (base_ / "auto/unmounted/ext").string());
}

TEST_F(LocalPathWalkTests, uses_the_mount_table_set_for_testing) {
  auto path = (base_ / "auto" / "unmounted").string();
  EXPECT_EQ(resolveLocalPath(path), path);

  setMountTableForTesting(std::make_shared<const MountTable>(mounts_));
  EXPECT_FALSE(resolveLocalPath(path));

  setMountTableForTesting(nullptr);
  EXPECT_EQ(resolveLocalPath(path), path);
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

TEST_F(LocalPathWalkTests, resolves_symlinks_after_leaving_a_missing_part) {
  fs::create_symlink(base_ / "auto" / "unmounted", base_ / "local" / "remote");
  fs::create_symlink("ext", base_ / "local" / "relative");

  // Once a ".." leaves the missing part, names are looked up again, so a
  // symlink after it is followed and checked like any other.
  const auto missing = base_ / "local" / "missing";
  EXPECT_FALSE(resolve(missing / ".." / "remote" / "manifest.json"));
  EXPECT_FALSE(resolve(missing / "deeper" / ".." / ".." / "remote"));
  EXPECT_EQ(resolve(missing / ".." / "relative" / "manifest.json"),
            (base_ / "local/ext/manifest.json").string());
}

TEST_F(LocalPathWalkTests, refuses_paths_ending_on_an_automount_point) {
  // Opening an automount point with nothing mounted on it, as listing a
  // folder does, would mount what it names.
  EXPECT_FALSE(resolve(base_ / "auto"));
  fs::create_symlink(base_ / "auto", base_ / "local" / "to-auto");
  EXPECT_FALSE(resolve(base_ / "local" / "to-auto"));

  // A direct automount point is refused until its file system is mounted on
  // it, and then resolves as usual.
  auto point = (base_ / "auto").string();
  auto automount =
      "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
      "50 22 0:41 / " +
      point + " rw - autofs systemd-1 rw,direct\n";
  std::istringstream unmounted(automount);
  auto table = parseMountInfo(unmounted);
  EXPECT_FALSE(resolvePathOutsideAutomounts(point, table));

  std::istringstream mounted(automount + "51 50 0:42 / " + point +
                             " rw - nfs4 fileserver:/export rw\n");
  table = parseMountInfo(mounted);
  EXPECT_EQ(resolvePathOutsideAutomounts(point, table), point);
}

TEST_F(LocalPathWalkTests, refuses_every_path_without_a_mount_table) {
  // Every mount table lists "/", so an empty one could not be read, and
  // nothing in it can be checked.
  EXPECT_FALSE(resolvePathOutsideAutomounts((base_ / "local/ext").string(),
                                            MountTable{}));
  EXPECT_FALSE(resolvePathOutsideAutomounts("/", MountTable{}));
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

TEST_F(LocalPathWalkTests, recognizes_an_automount_point_by_its_device) {
  // A mount table that lists no automount point by a path in this tree, only
  // the device of one: what the table looks like when the path reaches an
  // automount point by a spelling that the table does not use.
  struct stat base_stat = {};
  ASSERT_EQ(::lstat(base_.c_str(), &base_stat), 0);

  MountTable table;
  table.mount_points = {"/"};
  table.automount_devices = {static_cast<std::uint64_t>(base_stat.st_dev)};

  // The folders above the tree may be on the same device, so list each of
  // them as mounted; only names inside the tree are left to the check.
  for (auto folder = base_; folder.has_relative_path();
       folder = folder.parent_path()) {
    table.mount_points.insert(folder.string());
  }

  // A name in a folder on that device is refused, whether or not it exists:
  // it is never looked up.
  EXPECT_FALSE(resolvePathOutsideAutomounts((base_ / "local").string(), table));
  EXPECT_FALSE(
      resolvePathOutsideAutomounts((base_ / "local" / "ext").string(), table));
  EXPECT_FALSE(
      resolvePathOutsideAutomounts((base_ / "no-such-name").string(), table));

  // So is the folder itself, which a caller would open, and a symlink to it.
  EXPECT_FALSE(resolvePathOutsideAutomounts(base_.string(), table));
  auto link = fs::canonical(fs::temp_directory_path()) /
              fs::unique_path("osquery.local_path.link.%%%%-%%%%");
  fs::create_symlink(base_, link);
  table.mount_points.insert(link.string());
  EXPECT_FALSE(resolvePathOutsideAutomounts(link.string(), table));
  EXPECT_FALSE(resolvePathOutsideAutomounts((link / "local").string(), table));
  fs::remove(link);

  // A table with some other device changes nothing.
  table.automount_devices = {~static_cast<std::uint64_t>(base_stat.st_dev)};
  EXPECT_EQ(
      resolvePathOutsideAutomounts((base_ / "local" / "ext").string(), table),
      (base_ / "local" / "ext").string());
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
#ifdef __APPLE__
  // Every mount is listed, not only the first: /dev is always one of them.
  EXPECT_EQ(table.mount_points.count("/dev"), 1U);
#endif
  for (const auto& point : table.automount_points) {
    EXPECT_EQ(table.mount_points.count(point), 1U) << point;

#ifdef __APPLE__
    // The device listed for the automount point is the one its folder has.
    struct stat point_stat = {};
    ASSERT_EQ(::lstat(point.c_str(), &point_stat), 0) << point;
    EXPECT_EQ(table.automount_devices.count(
                  static_cast<std::uint64_t>(point_stat.st_dev)),
              1U)
        << point;
#endif
  }
#ifdef __APPLE__
  EXPECT_EQ(table.automount_devices.size(), table.automount_points.size());
#endif
  EXPECT_EQ(resolveLocalPath(base_.string()), base_.string());
}

#endif

} // namespace osquery
