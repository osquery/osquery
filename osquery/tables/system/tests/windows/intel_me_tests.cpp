/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

// clang-format off
#include <osquery/utils/system/system.h>
#include <SetupAPI.h>
// clang-format on

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace osquery {

std::wstring devicePathFromDetailData(
    const SP_DEVICE_INTERFACE_DETAIL_DATA* device_details,
    std::size_t buffer_size);

namespace {

// Builds the buffer SetupDiGetDeviceInterfaceDetail fills in for a device
// interface: the cbSize field, then the path and its terminator.
std::vector<std::uint8_t> makeDetailBuffer(const std::wstring& path) {
  std::vector<std::uint8_t> buffer(sizeof(DWORD) +
                                   (path.size() + 1U) * sizeof(WCHAR));

  auto device_details =
      reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA*>(buffer.data());
  device_details->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA);

  std::memcpy(device_details->DevicePath,
              path.c_str(),
              (path.size() + 1U) * sizeof(WCHAR));

  return buffer;
}

const SP_DEVICE_INTERFACE_DETAIL_DATA* detailData(
    const std::vector<std::uint8_t>& buffer) {
  return reinterpret_cast<const SP_DEVICE_INTERFACE_DETAIL_DATA*>(
      buffer.data());
}

const std::wstring kHECIDevicePath =
    L"\\\\?\\pci#ven_8086&dev_a360#3&11583659&0&b0#"
    L"{e2d1ff34-3458-49a9-88da-8e6915ce9be5}";

} // namespace

TEST(IntelMETests, test_device_path) {
  auto buffer = makeDetailBuffer(kHECIDevicePath);

  EXPECT_EQ(devicePathFromDetailData(detailData(buffer), buffer.size()),
            kHECIDevicePath);
}

TEST(IntelMETests, test_device_path_stays_within_the_buffer) {
  auto buffer = makeDetailBuffer(kHECIDevicePath);

  // The characters that fit after cbSize are half the bytes left in the
  // buffer, so a count taken in bytes would read past the end of it.
  const auto max_chars = (buffer.size() - sizeof(DWORD)) / sizeof(WCHAR);
  EXPECT_EQ(max_chars, kHECIDevicePath.size() + 1U);

  auto path = devicePathFromDetailData(detailData(buffer), buffer.size());
  EXPECT_LE(path.size(), max_chars);
}

TEST(IntelMETests, test_unterminated_device_path) {
  auto buffer = makeDetailBuffer(kHECIDevicePath);
  buffer.resize(buffer.size() - sizeof(WCHAR));

  // A path that reaches the end of the buffer without a terminator is read
  // only up to that end.
  EXPECT_EQ(devicePathFromDetailData(detailData(buffer), buffer.size()),
            kHECIDevicePath);
}

TEST(IntelMETests, test_device_path_without_room_for_characters) {
  std::vector<std::uint8_t> buffer(sizeof(DWORD));

  EXPECT_TRUE(
      devicePathFromDetailData(detailData(buffer), buffer.size()).empty());
}

} // namespace osquery
