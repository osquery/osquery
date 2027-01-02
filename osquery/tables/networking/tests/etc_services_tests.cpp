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

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

QueryData parseEtcServicesContent(const std::string& content);

class EtcServicesTests : public testing::Test {};

TEST_F(EtcServicesTests, test_service_with_aliases_and_comment) {
  auto results = parseEtcServicesContent(
      "http\t\t80/tcp\t\twww www-http\t# WorldWideWeb HTTP\n");
  ASSERT_EQ(results.size(), 1U);

  const auto& row = results[0];
  EXPECT_EQ(row.at("name"), "http");
  EXPECT_EQ(row.at("port"), "80");
  EXPECT_EQ(row.at("protocol"), "tcp");
  EXPECT_EQ(row.at("aliases"), "www www-http");
  EXPECT_EQ(row.at("comment"), "WorldWideWeb HTTP");
  EXPECT_EQ(row.size(), 5U);
}

TEST_F(EtcServicesTests, test_service_without_aliases_or_comment) {
  auto results = parseEtcServicesContent("ssh 22/tcp\n");
  ASSERT_EQ(results.size(), 1U);

  const auto& row = results[0];
  EXPECT_EQ(row.at("name"), "ssh");
  EXPECT_EQ(row.at("port"), "22");
  EXPECT_EQ(row.at("protocol"), "tcp");
  EXPECT_EQ(row.at("aliases"), "");

  // A service with no comment is reported without the comment column
  EXPECT_EQ(row.count("comment"), 0U);
}

TEST_F(EtcServicesTests, test_one_row_for_each_protocol) {
  auto results = parseEtcServicesContent(
      "domain 53/tcp # Domain Name Server\n"
      "domain 53/udp\n"
      "rtmp 1/ddp #Routing Table Maintenance Protocol\n"
      "sctp-tunneling 9899/sctp\n");
  ASSERT_EQ(results.size(), 4U);

  EXPECT_EQ(results[0].at("name"), "domain");
  EXPECT_EQ(results[0].at("port"), "53");
  EXPECT_EQ(results[0].at("protocol"), "tcp");
  EXPECT_EQ(results[0].at("comment"), "Domain Name Server");

  EXPECT_EQ(results[1].at("name"), "domain");
  EXPECT_EQ(results[1].at("port"), "53");
  EXPECT_EQ(results[1].at("protocol"), "udp");

  // The comment doesn't need a space after the '#'
  EXPECT_EQ(results[2].at("protocol"), "ddp");
  EXPECT_EQ(results[2].at("comment"), "Routing Table Maintenance Protocol");

  EXPECT_EQ(results[3].at("name"), "sctp-tunneling");
  EXPECT_EQ(results[3].at("port"), "9899");
  EXPECT_EQ(results[3].at("protocol"), "sctp");
}

TEST_F(EtcServicesTests, test_comments) {
  auto results = parseEtcServicesContent(
      "# a comment line\n"
      "   # a comment line after spaces\n"
      "#ftp 21/tcp\n"
      "telnet 23/tcp #\n"
      "smtp 25/tcp mail#no space before the comment\n"
      "time 37/tcp timserver # one # two #three\n");
  ASSERT_EQ(results.size(), 3U);

  // An empty comment is the same as no comment
  EXPECT_EQ(results[0].at("name"), "telnet");
  EXPECT_EQ(results[0].count("comment"), 0U);

  EXPECT_EQ(results[1].at("name"), "smtp");
  EXPECT_EQ(results[1].at("aliases"), "mail");
  EXPECT_EQ(results[1].at("comment"), "no space before the comment");

  // A '#' inside a comment is kept, with one space on each side
  EXPECT_EQ(results[2].at("name"), "time");
  EXPECT_EQ(results[2].at("aliases"), "timserver");
  EXPECT_EQ(results[2].at("comment"), "one # two # three");
}

TEST_F(EtcServicesTests, test_whitespace) {
  auto results = parseEtcServicesContent(
      "\n"
      "   \n"
      "  ntp \t 123/udp\t  alias1   alias2 \t \n"
      "imap 143/tcp");
  ASSERT_EQ(results.size(), 2U);

  EXPECT_EQ(results[0].at("name"), "ntp");
  EXPECT_EQ(results[0].at("port"), "123");
  EXPECT_EQ(results[0].at("protocol"), "udp");

  // Aliases are joined with one space each
  EXPECT_EQ(results[0].at("aliases"), "alias1 alias2");

  // The last line doesn't need a newline
  EXPECT_EQ(results[1].at("name"), "imap");
  EXPECT_EQ(results[1].at("port"), "143");
  EXPECT_EQ(results[1].at("protocol"), "tcp");
}

TEST_F(EtcServicesTests, test_windows_line_endings) {
  auto results = parseEtcServicesContent(
      "# Copyright (c) 1993-2004 Microsoft Corp.\r\n"
      "\r\n"
      "echo                7/tcp\r\n"
      "kerberos           88/tcp    krb5 kerberos-sec      #Kerberos\r\n");
  ASSERT_EQ(results.size(), 2U);

  EXPECT_EQ(results[0].at("name"), "echo");
  EXPECT_EQ(results[0].at("port"), "7");
  EXPECT_EQ(results[0].at("protocol"), "tcp");
  EXPECT_EQ(results[0].at("aliases"), "");

  EXPECT_EQ(results[1].at("name"), "kerberos");
  EXPECT_EQ(results[1].at("port"), "88");
  EXPECT_EQ(results[1].at("protocol"), "tcp");
  EXPECT_EQ(results[1].at("aliases"), "krb5 kerberos-sec");
  EXPECT_EQ(results[1].at("comment"), "Kerberos");
}

TEST_F(EtcServicesTests, test_incomplete_lines_are_skipped) {
  auto results = parseEtcServicesContent(
      "name-only\n"
      "no-protocol 80\n"
      "no-port /tcp\n"
      "too-many-parts 80/tcp/udp\n"
      "# name 80/tcp\n"
      "good 80/tcp\n");
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].at("name"), "good");
}

TEST_F(EtcServicesTests, test_no_entries) {
  EXPECT_TRUE(parseEtcServicesContent("").empty());
  EXPECT_TRUE(parseEtcServicesContent("\n\n").empty());
  EXPECT_TRUE(parseEtcServicesContent("# only\n# comments\n").empty());
}
} // namespace tables
} // namespace osquery
