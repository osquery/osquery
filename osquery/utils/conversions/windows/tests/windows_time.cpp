/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <string>

#include <gtest/gtest.h>

#include <osquery/utils/conversions/windows/windows_time.h>

#include <time.h>
#include <winbase.h>
#include <winnt.h>

namespace osquery {

class ConversionsTests : public testing::Test {};

TEST_F(ConversionsTests, test_filetime_to_unixtime) {
  FILETIME ft;
  time_t curr_time = 1593496251;
  LONGLONG ll = Int32x32To64(curr_time, 10000000) + 116444736000000000;
  ft.dwLowDateTime = static_cast<DWORD>(ll);
  ft.dwHighDateTime = ll >> 32;

  auto converted = filetimeToUnixtime(ft);
  EXPECT_EQ(converted, curr_time);
}

TEST_F(ConversionsTests, test_long_int_to_unixtime) {
  LARGE_INTEGER li;
  li.HighPart = 30821541;
  li.LowPart = 2060031803;

  auto converted = longIntToUnixtime(li);
  EXPECT_EQ(converted, 1593277666);
}

TEST_F(ConversionsTests, test_little_endian_to_unixtime) {
  std::string filetime = "8083a8b32d14d201";

  auto converted = littleEndianToUnixTime(filetime);
  EXPECT_EQ(converted, 1474478966);
}

TEST_F(ConversionsTests, test_little_endian_to_unixtime_odd_length) {
  // The same field truncated by one character. Only the complete pairs are
  // swapped, so the value keeps every character the record still has.
  std::string filetime = "8083a8b32d14d20";

  auto converted = littleEndianToUnixTime(filetime);
  EXPECT_EQ(converted, 2903942633LL);
}

TEST_F(ConversionsTests, test_fattime_to_unixtime) {
  std::string fattime = "24450000";

  auto converted = parseFatTime(fattime);
  EXPECT_EQ(converted, 1409788800);
}

} // namespace osquery
