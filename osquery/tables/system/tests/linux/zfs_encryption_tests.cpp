/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/tables/system/linux/zfs_encryption.h>

namespace osquery {
namespace tables {
namespace {

MountInformation makeMount(const std::string& type,
                           const std::string& device,
                           const std::string& path) {
  MountInformation mount_info;
  mount_info.type = type;
  mount_info.device = device;
  mount_info.device_alias = device;
  mount_info.path = path;
  return mount_info;
}

const MountedFilesystems kMounts{
    makeMount("zfs", "rpool/root", "/"),
    makeMount("vfat", "/dev/nvme0n1p1", "/boot"),
    makeMount("zfs", "rpool/nix", "/nix"),
    // A dataset can be mounted more than once, e.g. through a bind mount.
    makeMount("zfs", "rpool/nix", "/nix/store"),
    makeMount("tmpfs", "tmpfs", "/tmp"),
    makeMount("zfs", "rpool/root@daily", "/.zfs/snapshot/daily"),
};

} // namespace

class ZfsEncryptionTests : public testing::Test {};

TEST_F(ZfsEncryptionTests, test_mounted_datasets) {
  auto datasets = getMountedZfsDatasets(kMounts, {});

  std::set<std::string> expected{"rpool/nix", "rpool/root", "rpool/root@daily"};
  EXPECT_EQ(datasets, expected);
}

TEST_F(ZfsEncryptionTests, test_mounted_datasets_filtered_by_name) {
  auto datasets =
      getMountedZfsDatasets(kMounts, {"rpool/nix", "/dev/nvme0n1p1", "other"});

  std::set<std::string> expected{"rpool/nix"};
  EXPECT_EQ(datasets, expected);
}

TEST_F(ZfsEncryptionTests, test_no_mounted_datasets) {
  MountedFilesystems mounts{makeMount("ext4", "/dev/sda1", "/")};

  EXPECT_TRUE(getMountedZfsDatasets(mounts, {}).empty());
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
