/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <map>
#include <set>
#include <string>

#include <gtest/gtest.h>

#include <osquery/tables/system/linux/disk_encryption.h>
#include <osquery/tables/system/posix/disk_encryption.h>

namespace osquery {
namespace tables {
namespace {

// None of these devices exist, so libcryptsetup never reports one of them as
// an active crypt device. That leaves the part of the table that can be tested
// without a real encrypted disk: how a device takes its status from its
// parent.
const std::string kDisk = "/dev/osquery-test-disk";
const std::string kPartition = "/dev/osquery-test-disk1";
const std::string kVolume = "/dev/osquery-test-volume";

BlockDevice makeDevice(const std::string& name,
                       const std::string& parent = "",
                       const std::string& uuid = "") {
  BlockDevice device(name);
  device.parent = parent;
  device.uuid = uuid;
  return device;
}

Row makeEncryptedRow(const std::string& name) {
  return Row{{"name", name},
             {"uuid", ""},
             {"encrypted", "1"},
             {"encryption_status", kEncryptionStatusEncrypted},
             {"type", "LUKS2-aes-xts-plain64"}};
}

void expectNotEncrypted(const Row& row,
                        const std::string& name,
                        const std::string& uuid = "") {
  EXPECT_EQ(row.size(), 5U);
  EXPECT_EQ(row.at("name"), name);
  EXPECT_EQ(row.at("uuid"), uuid);
  EXPECT_EQ(row.at("encrypted"), "0");
  EXPECT_EQ(row.at("encryption_status"), kEncryptionStatusNotEncrypted);
  EXPECT_EQ(row.at("type"), "");
}

void expectEncrypted(const Row& row,
                     const std::string& name,
                     const std::string& uuid = "") {
  EXPECT_EQ(row.size(), 5U);
  EXPECT_EQ(row.at("name"), name);
  EXPECT_EQ(row.at("uuid"), uuid);
  EXPECT_EQ(row.at("encrypted"), "1");
  EXPECT_EQ(row.at("encryption_status"), kEncryptionStatusEncrypted);
  EXPECT_EQ(row.at("type"), "LUKS2-aes-xts-plain64");
}

} // namespace

class DiskEncryptionTests : public testing::Test {};

TEST_F(DiskEncryptionTests, test_device_without_parent_is_not_encrypted) {
  std::set<BlockDevice> devices = {makeDevice(kDisk, "", "1234-abcd")};
  std::map<std::string, Row> status;

  genFDEStatusForBlockDevice(*devices.begin(), devices, status);

  ASSERT_EQ(status.size(), 1U);
  expectNotEncrypted(status.at(kDisk), kDisk, "1234-abcd");
}

TEST_F(DiskEncryptionTests, test_device_takes_status_of_encrypted_parent) {
  auto volume = makeDevice(kVolume, kPartition, "5678-ef01");
  std::set<BlockDevice> devices = {makeDevice(kPartition), volume};
  std::map<std::string, Row> status = {
      {kPartition, makeEncryptedRow(kPartition)}};

  genFDEStatusForBlockDevice(volume, devices, status);

  ASSERT_EQ(status.size(), 2U);
  // The name and UUID stay the device's own.
  expectEncrypted(status.at(kVolume), kVolume, "5678-ef01");
}

TEST_F(DiskEncryptionTests, test_parent_status_is_worked_out_first) {
  auto partition = makeDevice(kPartition, kDisk);
  std::set<BlockDevice> devices = {makeDevice(kDisk), partition};
  std::map<std::string, Row> status;

  genFDEStatusForBlockDevice(partition, devices, status);

  // The parent had no row yet, so it gets one too.
  ASSERT_EQ(status.size(), 2U);
  expectNotEncrypted(status.at(kDisk), kDisk);
  expectNotEncrypted(status.at(kPartition), kPartition);
}

TEST_F(DiskEncryptionTests, test_status_passes_down_several_levels) {
  auto partition = makeDevice(kPartition, kDisk);
  auto volume = makeDevice(kVolume, kPartition);
  std::set<BlockDevice> devices = {makeDevice(kDisk), partition, volume};
  std::map<std::string, Row> status = {{kDisk, makeEncryptedRow(kDisk)}};

  genFDEStatusForBlockDevice(volume, devices, status);

  ASSERT_EQ(status.size(), 3U);
  expectEncrypted(status.at(kPartition), kPartition);
  expectEncrypted(status.at(kVolume), kVolume);
}

TEST_F(DiskEncryptionTests, test_existing_parent_row_is_not_replaced) {
  auto volume = makeDevice(kVolume, kPartition);
  // The parent is in the device set, where it would be worked out as not
  // encrypted, but it already has a row.
  std::set<BlockDevice> devices = {makeDevice(kPartition), volume};
  std::map<std::string, Row> status = {
      {kPartition, makeEncryptedRow(kPartition)}};

  genFDEStatusForBlockDevice(volume, devices, status);

  expectEncrypted(status.at(kPartition), kPartition);
  expectEncrypted(status.at(kVolume), kVolume);
}

TEST_F(DiskEncryptionTests, test_unknown_parent_keeps_own_status) {
  // The parent is neither in the device set nor in the status map.
  auto partition = makeDevice(kPartition, kDisk);
  std::set<BlockDevice> devices = {partition};
  std::map<std::string, Row> status;

  genFDEStatusForBlockDevice(partition, devices, status);

  // No row is invented for the parent.
  ASSERT_EQ(status.size(), 1U);
  expectNotEncrypted(status.at(kPartition), kPartition);
}

} // namespace tables
} // namespace osquery
