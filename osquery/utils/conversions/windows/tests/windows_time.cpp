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

TEST_F(ConversionsTests, test_odd_length_little_endian_to_unixtime) {
  // Registry data that is not binary reaches this with any length, so the
  // string can end in the middle of a byte.
  std::string time = "00c0bdd640c6cf0";

  auto converted = littleEndianToUnixTime(time);
  EXPECT_EQ(converted, 96631998237LL);
}

TEST_F(ConversionsTests, test_fattime_to_unixtime) {
  std::string fattime = "24450000";

  auto converted = parseFatTime(fattime);
  EXPECT_EQ(converted, 1409788800);
}

TEST_F(ConversionsTests, test_parse_date_us_format) {
  // US format: M/D/YYYY
  auto converted = parseDateToUnixTime("6/25/2010");
  // 2010-06-25 00:00:00 UTC = 1277424000
  EXPECT_EQ(converted, 1277424000);

  // With leading zeros
  converted = parseDateToUnixTime("06/25/2010");
  EXPECT_EQ(converted, 1277424000);
}

TEST_F(ConversionsTests, test_parse_date_iso_format) {
  // ISO format: YYYY-MM-DD
  auto converted = parseDateToUnixTime("2010-06-25");
  EXPECT_EQ(converted, 1277424000);
}

TEST_F(ConversionsTests, test_parse_date_european_format) {
  // European format: D-M-YYYY
  auto converted = parseDateToUnixTime("25-06-2010");
  EXPECT_EQ(converted, 1277424000);
}

TEST_F(ConversionsTests, test_parse_date_invalid) {
  // Empty string
  EXPECT_EQ(parseDateToUnixTime(""), 0);
  // Invalid format
  EXPECT_EQ(parseDateToUnixTime("not-a-date"), 0);
  // Invalid values
  EXPECT_EQ(parseDateToUnixTime("13/32/2010"), 0); // month 13, day 32
  // Year out of range
  EXPECT_EQ(parseDateToUnixTime("6/25/1969"), 0);
}

} // namespace osquery
