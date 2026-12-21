/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <Foundation/Foundation.h>

#include <gtest/gtest.h>

#include <string>

namespace osquery {
namespace tables {

NSPredicate* parseLogPredicate(const std::string& format);

class UnifiedLogTests : public testing::Test {};

TEST_F(UnifiedLogTests, accepts_log_predicates) {
  for (const auto& format : {
           // The table's documented examples.
           "process = \"osqueryd\" OR process = \"Santa\"",
           "processImagePath = "
           "\"/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd\"",
           // Forms from `log help predicates`.
           "subsystem BEGINSWITH \"com.apple\" AND category == \"x\"",
           "eventMessage CONTAINS[cd] \"error\"",
           "composedMessage MATCHES \".*timeout.*\"",
           "messageType == error",
           "eventType == logEvent",
           "processIdentifier == 123",
           "process IN {\"a\", \"b\"}",
           "NOT (process == \"a\")",
           "senderImagePath ENDSWITH \"/libfoo.dylib\"",
           "TRUEPREDICATE",
       }) {
    EXPECT_NE(parseLogPredicate(format), nil) << format;
  }
}

TEST_F(UnifiedLogTests, refuses_method_calls) {
  for (const auto& format : {
           "FUNCTION(\"a\", \"lowercaseString\") == \"a\"",
           "composedMessage == FUNCTION(\"a\", \"lowercaseString\")",
           "CAST(\"NSObject\", \"Class\") != nil",
           "process == \"a\" AND FUNCTION(\"a\", \"lowercaseString\") == \"a\"",
           "SUBQUERY(composedMessage, x, x == \"a\").@count > 0",
           "composedMessage.uppercaseString CONTAINS \"A\"",
           "process.@count > 0",
           "SELF == \"x\"",
           "process IN {\"a\", FUNCTION(\"b\", \"lowercaseString\")}",
           "TERNARY(process == \"a\", \"b\", \"c\") == \"b\"",
       }) {
    EXPECT_EQ(parseLogPredicate(format), nil) << format;
  }
}

TEST_F(UnifiedLogTests, refuses_format_arguments_and_invalid_syntax) {
  EXPECT_EQ(parseLogPredicate("process == %@"), nil);
  EXPECT_EQ(parseLogPredicate("process == $name"), nil);
  EXPECT_EQ(parseLogPredicate("process =="), nil);
  EXPECT_EQ(parseLogPredicate(""), nil);
}

} // namespace tables
} // namespace osquery
