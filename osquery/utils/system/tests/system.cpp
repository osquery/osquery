/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <chrono>

#ifdef OSQUERY_LINUX
#include <cstdlib>
#include <unistd.h>
#endif

#include <gtest/gtest.h>

#include <osquery/utils/system/system.h>

namespace osquery {

class SystemTests : public testing::Test {};

#ifdef OSQUERY_LINUX
TEST_F(SystemTests, test_fortified_libc_calls) {
  char hostname[256];
  ASSERT_EQ(gethostname(hostname, sizeof(hostname)), 0);

  char* resolved_path = realpath("/", nullptr);
  ASSERT_NE(resolved_path, nullptr);
  EXPECT_STREQ(resolved_path, "/");
  std::free(resolved_path);

  int fds[2];
  ASSERT_EQ(pipe(fds), 0);
  const char expected = 'a';
  ASSERT_EQ(write(fds[1], &expected, sizeof(expected)), 1);
  char actual = 0;
  EXPECT_EQ(read(fds[0], &actual, sizeof(actual)), 1);
  EXPECT_EQ(actual, expected);
  EXPECT_EQ(close(fds[0]), 0);
  EXPECT_EQ(close(fds[1]), 0);
}
#endif

TEST_F(SystemTests, test_self_resource_usage) {
  SelfResourceUsage before;
  ASSERT_TRUE(getSelfResourceUsage(before));
  EXPECT_GT(before.resident_size, 0U);

  // Burn some CPU so the user time moves by more than one scheduler tick.
  auto start = std::chrono::steady_clock::now();
  volatile std::uint64_t sink = 0;
  while (std::chrono::steady_clock::now() - start <
         std::chrono::milliseconds(200)) {
    sink += 1;
  }

  SelfResourceUsage after;
  ASSERT_TRUE(getSelfResourceUsage(after));
  EXPECT_GT(after.user_time_ms, before.user_time_ms);
  EXPECT_GE(after.system_time_ms, before.system_time_ms);
  EXPECT_GT(after.resident_size, 0U);
}

} // namespace osquery
