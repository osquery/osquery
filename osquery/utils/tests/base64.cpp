/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/utils/base64.h>

namespace osquery {

class Base64Tests : public testing::Test {};

TEST_F(Base64Tests, test_base64) {
  std::string_view unencoded("HELLO");
  auto encoded = base64::encode(unencoded);
  EXPECT_NE(encoded.size(), 0U);

  // Decode input as a string_view.
  auto unencoded2 = base64::decode(std::string_view(encoded));
  EXPECT_EQ(unencoded, unencoded2);

  // Skip line breaks while decoding.
  std::string encoded_with_line_breaks = "\n" + encoded + "\r\n==";
  auto unencoded3 = base64::decode(encoded_with_line_breaks);
  EXPECT_EQ(unencoded3, unencoded2);

  // Check that the string_view input with line breaks still can be decoded.
  auto unencoded4 = base64::decode(std::string_view(encoded_with_line_breaks));
  EXPECT_EQ(unencoded4, unencoded2);

  // Decode rvalue reference from the encoded string.
  auto unencoded5 = base64::decode(std::move(encoded_with_line_breaks));
  EXPECT_EQ(unencoded5, unencoded2);
}

// Verify the zero-copy decode fast path for inputs that contain no padding
// ('=') or line-break ('\r', '\n') characters. A multiple-of-3 byte input
// produces unpadded base64, ensuring decode(std::string_view) decodes
// directly without copying the input buffer.
TEST_F(Base64Tests, test_base64_fast_path) {
  std::string_view unencoded("HELLO!");
  auto encoded = base64::encode(unencoded);
  EXPECT_EQ(encoded.find('='), std::string::npos);
  EXPECT_NE(encoded.size(), 0U);

  // Decode input as a string_view.
  auto unencoded2 = base64::decode(std::string_view(encoded));
  EXPECT_EQ(unencoded, unencoded2);

  // Decode input as a string.
  auto unencoded3 = base64::decode(encoded);
  EXPECT_EQ(unencoded, unencoded3);
}

TEST_F(Base64Tests, test_base64_empty) {
  EXPECT_EQ(base64::encode(""), "");
  EXPECT_EQ(base64::decode(std::string_view("")), "");
  EXPECT_EQ(base64::decode(std::string("")), "");
  EXPECT_EQ(base64::decode(std::string("\r\n==")), "");
}

} // namespace osquery
