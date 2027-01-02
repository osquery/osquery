/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <iostream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

namespace osquery {

// The build turns on the bounds checks of the C++ standard library for all
// build types, see cmake/flags.cmake. The indexes are volatile so the compiler
// can't see that they are out of range.
class BoundsChecksDeathTests : public testing::Test {};

TEST_F(BoundsChecksDeathTests, test_vector_index) {
  const std::vector<int> numbers(4);
  volatile size_t index = numbers.size() - 1;
  EXPECT_EQ(numbers[index], 0);

  index = numbers.size();
  EXPECT_DEATH(std::cerr << numbers[index], "");
}

TEST_F(BoundsChecksDeathTests, test_string_index) {
  const std::string text(100, 'a');
  volatile size_t index = text.size() - 1;
  EXPECT_EQ(text[index], 'a');

  index = text.size() + 1;
  EXPECT_DEATH(std::cerr << text[index], "");
}

} // namespace osquery
