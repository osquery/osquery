/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdio>
#include <memory>
#include <string>

#include <gtest/gtest.h>

#include <osquery/tables/system/linux/zfs_encryption.h>

namespace osquery {
namespace tables {
namespace {

const std::string kMounts =
    "rpool/root / zfs rw,relatime,xattr,posixacl,casesensitive 0 0\n"
    "/dev/nvme0n1p1 /boot vfat rw,relatime,fmask=0022 0 0\n"
    "rpool/nix /nix zfs rw,relatime,xattr,posixacl,casesensitive 0 0\n"
    // A dataset can be mounted more than once, e.g. through a bind mount.
    "rpool/nix /nix/store zfs ro,relatime,xattr,posixacl 0 0\n"
    "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"
    // Snapshots are automounted when accessed.
    "rpool/root@daily /.zfs/snapshot/daily zfs ro,relatime 0 0\n"
    // Spaces in dataset names are escaped in /proc/mounts.
    "tank/my\\040data /data zfs rw,relatime 0 0\n";

std::set<std::string> getDatasets(const std::string& mounts,
                                  const std::set<std::string>& names) {
  std::unique_ptr<std::FILE, decltype(&std::fclose)> file(
      fmemopen(const_cast<char*>(mounts.data()), mounts.size(), "r"),
      &std::fclose);
  EXPECT_NE(file, nullptr);
  if (file == nullptr) {
    return {};
  }

  return getMountedZfsDatasets(file.get(), names);
}

} // namespace

class ZfsEncryptionTests : public testing::Test {};

TEST_F(ZfsEncryptionTests, test_mounted_datasets) {
  auto datasets = getDatasets(kMounts, {});

  std::set<std::string> expected{"rpool/nix", "rpool/root", "tank/my data"};
  EXPECT_EQ(datasets, expected);
}

TEST_F(ZfsEncryptionTests, test_mounted_datasets_filtered_by_name) {
  auto datasets =
      getDatasets(kMounts, {"rpool/nix", "/dev/nvme0n1p1", "other"});

  std::set<std::string> expected{"rpool/nix"};
  EXPECT_EQ(datasets, expected);
}

TEST_F(ZfsEncryptionTests, test_no_mounted_datasets) {
  EXPECT_TRUE(getDatasets("/dev/sda1 / ext4 rw,relatime 0 0\n", {}).empty());
}

TEST_F(ZfsEncryptionTests, test_empty_mounts) {
  // fmemopen cannot open an empty buffer, use an empty temporary file.
  std::unique_ptr<std::FILE, decltype(&std::fclose)> file(std::tmpfile(),
                                                          &std::fclose);
  ASSERT_NE(file, nullptr);

  EXPECT_TRUE(getMountedZfsDatasets(file.get(), {}).empty());
}

TEST_F(ZfsEncryptionTests, test_encrypted_dataset_row) {
  auto r = genZfsDatasetEncryptionRow("rpool/root", "aes-256-gcm");

  EXPECT_EQ(r["name"], "rpool/root");
  EXPECT_EQ(r["uuid"], "");
  EXPECT_EQ(r["encrypted"], "1");
  EXPECT_EQ(r["encryption_status"], "encrypted");
  EXPECT_EQ(r["type"], "zfs-aes-256-gcm");
}

TEST_F(ZfsEncryptionTests, test_unencrypted_dataset_row) {
  auto r = genZfsDatasetEncryptionRow("tank/data", "off");

  EXPECT_EQ(r["name"], "tank/data");
  EXPECT_EQ(r["encrypted"], "0");
  EXPECT_EQ(r["encryption_status"], "not encrypted");
  EXPECT_EQ(r["type"], "");
}

TEST_F(ZfsEncryptionTests, test_unreadable_dataset_row) {
  auto r = genZfsDatasetEncryptionRow("tank/data", "");

  EXPECT_EQ(r["name"], "tank/data");
  EXPECT_EQ(r["encrypted"], "0");
  EXPECT_EQ(r["encryption_status"], "undefined");
  EXPECT_EQ(r["type"], "");
}

} // namespace tables
} // namespace osquery
