/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <string>

#include <shadow.h>

#include <gtest/gtest.h>

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

void genShadowForAccount(const struct spwd* spwd, QueryData& results);

namespace {
// Returns the row for an account that has the given password field
Row rowForPassword(const char* password) {
  std::string username{"alice"};
  std::string password_copy{password != nullptr ? password : ""};

  struct spwd entry = {};
  entry.sp_namp = &username[0];
  entry.sp_pwdp = password != nullptr ? &password_copy[0] : nullptr;

  QueryData results;
  genShadowForAccount(&entry, results);

  EXPECT_EQ(results.size(), 1U);
  return results.empty() ? Row{} : results[0];
}
} // namespace

class ShadowTests : public testing::Test {};

TEST_F(ShadowTests, test_account_columns) {
  std::string username{"alice"};
  std::string password{"$6$c2FsdA$aGFzaA"};

  struct spwd entry = {};
  entry.sp_namp = &username[0];
  entry.sp_pwdp = &password[0];
  entry.sp_lstchg = 20455;
  entry.sp_min = 1;
  entry.sp_max = 99999;
  entry.sp_warn = 7;
  entry.sp_inact = 30;
  entry.sp_expire = 20820;
  entry.sp_flag = 0;

  QueryData results;
  genShadowForAccount(&entry, results);
  ASSERT_EQ(results.size(), 1U);

  const auto& row = results[0];
  EXPECT_EQ(row.at("username"), "alice");
  EXPECT_EQ(row.at("password_status"), "active");
  EXPECT_EQ(row.at("hash_alg"), "6");
  EXPECT_EQ(row.at("last_change"), "20455");
  EXPECT_EQ(row.at("min"), "1");
  EXPECT_EQ(row.at("max"), "99999");
  EXPECT_EQ(row.at("warning"), "7");
  EXPECT_EQ(row.at("inactive"), "30");
  EXPECT_EQ(row.at("expire"), "20820");
  EXPECT_EQ(row.at("flag"), "0");

  // The password hash itself is never reported
  EXPECT_EQ(row.size(), 10U);
  for (const auto& column : row) {
    EXPECT_EQ(column.second.find("aGFzaA"), std::string::npos);
  }
}

TEST_F(ShadowTests, test_empty_fields) {
  // The C library reports an empty numeric field as -1
  std::string username{"daemon"};
  std::string password{"*"};

  struct spwd entry = {};
  entry.sp_namp = &username[0];
  entry.sp_pwdp = &password[0];
  entry.sp_lstchg = 19000;
  entry.sp_min = -1;
  entry.sp_max = -1;
  entry.sp_warn = -1;
  entry.sp_inact = -1;
  entry.sp_expire = -1;
  entry.sp_flag = ~0UL;

  QueryData results;
  genShadowForAccount(&entry, results);
  ASSERT_EQ(results.size(), 1U);

  const auto& row = results[0];
  EXPECT_EQ(row.at("last_change"), "19000");
  EXPECT_EQ(row.at("min"), "-1");
  EXPECT_EQ(row.at("max"), "-1");
  EXPECT_EQ(row.at("warning"), "-1");
  EXPECT_EQ(row.at("inactive"), "-1");
  EXPECT_EQ(row.at("expire"), "-1");

  // The flag field is unsigned in the C library, which reports an empty one
  // as the largest value. The column is a signed integer.
  EXPECT_EQ(row.at("flag"), "-1");
}

TEST_F(ShadowTests, test_password_status) {
  EXPECT_EQ(rowForPassword("$6$c2FsdA$aGFzaA").at("password_status"), "active");

  // A traditional DES hash has no prefix
  EXPECT_EQ(rowForPassword("abJnggxhB/yWI").at("password_status"), "active");

  EXPECT_EQ(rowForPassword("").at("password_status"), "empty");
  EXPECT_EQ(rowForPassword(nullptr).at("password_status"), "empty");

  EXPECT_EQ(rowForPassword("!!").at("password_status"), "not_set");

  EXPECT_EQ(rowForPassword("!").at("password_status"), "locked");
  EXPECT_EQ(rowForPassword("*").at("password_status"), "locked");
  EXPECT_EQ(rowForPassword("x").at("password_status"), "locked");

  // usermod -L and passwd -l put one or two '!' in front of the hash
  EXPECT_EQ(rowForPassword("!$6$c2FsdA$aGFzaA").at("password_status"),
            "locked");
  EXPECT_EQ(rowForPassword("!!$6$c2FsdA$aGFzaA").at("password_status"),
            "locked");
}

TEST_F(ShadowTests, test_hash_algorithm) {
  EXPECT_EQ(rowForPassword("$1$c2FsdA$aGFzaA").at("hash_alg"), "1");
  EXPECT_EQ(rowForPassword("$5$rounds=5000$c2FsdA$aGFzaA").at("hash_alg"), "5");
  EXPECT_EQ(rowForPassword("$6$c2FsdA$aGFzaA").at("hash_alg"), "6");
  EXPECT_EQ(rowForPassword("$2b$12$c2FsdAc2FsdAc2FsdAaGFzaA").at("hash_alg"),
            "2b");
  EXPECT_EQ(rowForPassword("$y$j9T$c2FsdA$aGFzaA").at("hash_alg"), "y");
  EXPECT_EQ(rowForPassword("$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA")
                .at("hash_alg"),
            "argon2id");

  // No algorithm is reported for a password with no prefix
  EXPECT_EQ(rowForPassword("abJnggxhB/yWI").count("hash_alg"), 0U);
  EXPECT_EQ(rowForPassword("").count("hash_alg"), 0U);
  EXPECT_EQ(rowForPassword("*").count("hash_alg"), 0U);
  EXPECT_EQ(rowForPassword("!!").count("hash_alg"), 0U);
  EXPECT_EQ(rowForPassword(nullptr).count("hash_alg"), 0U);
}

TEST_F(ShadowTests, test_missing_username) {
  std::string password{"*"};

  struct spwd entry = {};
  entry.sp_namp = nullptr;
  entry.sp_pwdp = &password[0];

  QueryData results;
  genShadowForAccount(&entry, results);
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].at("username"), "");
}

TEST_F(ShadowTests, test_rows_are_appended) {
  std::string first{"alice"};
  std::string second{"bob"};
  std::string password{"*"};

  struct spwd entry = {};
  entry.sp_pwdp = &password[0];

  QueryData results;
  entry.sp_namp = &first[0];
  genShadowForAccount(&entry, results);
  entry.sp_namp = &second[0];
  genShadowForAccount(&entry, results);

  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[0].at("username"), "alice");
  EXPECT_EQ(results[1].at("username"), "bob");
}
} // namespace tables
} // namespace osquery
