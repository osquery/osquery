/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>

#include <boost/filesystem.hpp>

#include <gtest/gtest.h>

#include <osquery/sql/sql.h>
#include <osquery/tables/system/posix/authorized_keys.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/utils/scope_guard.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

class AuthorizedKeysTests : public testing::Test {};

TEST_F(AuthorizedKeysTests, basic_authorized_keys) {
  auto work_directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.authorized_keys_tests.%%%%-%%%%");

  auto directory = work_directory / ".ssh";

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto authorized_keys_file = directory / fs::path("authorized_keys");

  {
    auto fout = std::ofstream(authorized_keys_file.native());
    fout << "# This is a comment\n"
         << "ssh-rsa "
            "AAAAB3NzaC1yc2EAAA...41Ev521Ei2hvz7S2QNr1zAiVaOFy5Lwc8Lo+Jk=\n"
         << "ssh-rsa AAAAB3NzaC1yc2EAAA...zAiVaOFy5Lwc8Lo+Jk=  Fred @ Project "
            "FOOBAR\n"
         << "command=\"/usr/bin/tinyfugue\" ssh-rsa "
            "AAAAB3NzaC1yc2EAAA...OFy5Lwc8Lo+Jk=\n"
         << "environment=\"PATH=/bin:/usr/bin/:/opt/gtm/bin\" ssh-rsa "
            "AAAAB3N...4Y2t1j= user@hostname\n"
         << "from=\"*.example.com\",zos-key-ring-label=\"KeyRingOwner/"
            "SSHAuthKeysRing uniq-ssh-dsa\"\n" // valid line
         << "ssh23rsa AAAA...== jane@example.net\n" // invalid key type
         << "from=\"*.sales.example.net,!pc.sales.example.net\",command=\"dump "
            "/home\",no-pty,no-port-forwarding\n"; // key type is missing
  }

  auto results = QueryData{};
  GLOGLogger logger;
  genSSHkeysForUser("0", "0", work_directory.string(), results, logger);

  ASSERT_EQ(results.size(), 5);

  EXPECT_EQ(results[0].at("key_file"), authorized_keys_file.string());
  EXPECT_EQ(results[0].at("algorithm"), "ssh-rsa");
  EXPECT_EQ(results[0].at("key"),
            "AAAAB3NzaC1yc2EAAA...41Ev521Ei2hvz7S2QNr1zAiVaOFy5Lwc8Lo+Jk=");
  EXPECT_TRUE(results[0].find("comment") == results[0].end());
  EXPECT_TRUE(results[0].find("options") == results[0].end());

  EXPECT_EQ(results[1].at("key_file"), authorized_keys_file.string());
  EXPECT_EQ(results[1].at("algorithm"), "ssh-rsa");
  EXPECT_EQ(results[1].at("key"), "AAAAB3NzaC1yc2EAAA...zAiVaOFy5Lwc8Lo+Jk=");
  EXPECT_EQ(results[1].at("comment"), "Fred @ Project FOOBAR");
  EXPECT_TRUE(results[1].find("options") == results[1].end());

  EXPECT_EQ(results[2].at("key_file"), authorized_keys_file.string());
  EXPECT_EQ(results[2].at("algorithm"), "ssh-rsa");
  EXPECT_EQ(results[2].at("key"), "AAAAB3NzaC1yc2EAAA...OFy5Lwc8Lo+Jk=");
  EXPECT_EQ(results[2].at("options"), "command=\"/usr/bin/tinyfugue\"");
  EXPECT_TRUE(results[2].find("comment") == results[2].end());

  EXPECT_EQ(results[3].at("key_file"), authorized_keys_file.string());
  EXPECT_EQ(results[3].at("algorithm"), "ssh-rsa");
  EXPECT_EQ(results[3].at("key"), "AAAAB3N...4Y2t1j=");
  EXPECT_EQ(results[3].at("comment"), "user@hostname");
  EXPECT_EQ(results[3].at("options"),
            "environment=\"PATH=/bin:/usr/bin/:/opt/gtm/bin\"");

  EXPECT_EQ(results[4].at("key_file"), authorized_keys_file.string());
  EXPECT_EQ(results[4].at("options"),
            "from=\"*.example.com\",zos-key-ring-label=\"KeyRingOwner/"
            "SSHAuthKeysRing uniq-ssh-dsa\"");
}

TEST_F(AuthorizedKeysTests, key_type_outside_the_key_field) {
  auto work_directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.authorized_keys_tests.%%%%-%%%%");

  auto directory = work_directory / ".ssh";

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto authorized_keys_file = directory / fs::path("authorized_keys");

  {
    auto fout = std::ofstream(authorized_keys_file.native());
    fout << "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5REALKEY ssh-rsa decoy\n"
         << "command=\"echo ssh-rsa AAAAFAKE\" ssh-ed25519 "
            "AAAAC3NzaREALKEY user@hostname\n"
         << "command=\"echo \\\\\" ssh-rsa AAAAFAKE \\\\\"\" "
            "ssh-ed25519 AAAAC3NzaESCAPEDKEY user@hostname\n"
         << "command=\"ssh-ed25519-wrapper\" ssh-ed25519 "
            "AAAAC3NzaWRAPPERKEY user@hostname\n";
  }

  auto results = QueryData{};
  GLOGLogger logger;
  genSSHkeysForUser("0", "0", work_directory.string(), results, logger);

  ASSERT_EQ(results.size(), 4);

  // A key type in the comment does not name the key.
  EXPECT_EQ(results[0].at("algorithm"), "ssh-ed25519");
  EXPECT_EQ(results[0].at("key"), "AAAAC3NzaC1lZDI1NTE5REALKEY");
  EXPECT_EQ(results[0].at("comment"), "ssh-rsa decoy");
  EXPECT_TRUE(results[0].find("options") == results[0].end());

  // Nor does one inside a quoted option value.
  EXPECT_EQ(results[1].at("algorithm"), "ssh-ed25519");
  EXPECT_EQ(results[1].at("key"), "AAAAC3NzaREALKEY");
  EXPECT_EQ(results[1].at("comment"), "user@hostname");
  EXPECT_EQ(results[1].at("options"), "command=\"echo ssh-rsa AAAAFAKE\"");

  // A backslash escapes a double quote and nothing else, so the pair of
  // backslashes before each quote leaves the quoted value open across them.
  EXPECT_EQ(results[2].at("algorithm"), "ssh-ed25519");
  EXPECT_EQ(results[2].at("key"), "AAAAC3NzaESCAPEDKEY");
  EXPECT_EQ(results[2].at("comment"), "user@hostname");
  EXPECT_EQ(results[2].at("options"),
            "command=\"echo \\\\\" ssh-rsa AAAAFAKE \\\\\"\"");

  // A key type that is only part of a longer word in an option is not a field,
  // and the real key type after the options still is.
  EXPECT_EQ(results[3].at("algorithm"), "ssh-ed25519");
  EXPECT_EQ(results[3].at("key"), "AAAAC3NzaWRAPPERKEY");
  EXPECT_EQ(results[3].at("comment"), "user@hostname");
  EXPECT_EQ(results[3].at("options"), "command=\"ssh-ed25519-wrapper\"");
}

// DSA and XMSS keys are recognized, in the first field and after options.
TEST_F(AuthorizedKeysTests, dsa_and_xmss_keys) {
  auto work_directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.authorized_keys_tests.%%%%-%%%%");
  auto directory = work_directory / ".ssh";
  ASSERT_TRUE(fs::create_directories(directory));
  auto const path_guard = scope_guard::create(
      [work_directory]() { fs::remove_all(work_directory); });

  {
    auto fout = std::ofstream((directory / "authorized_keys").native());
    fout << "ssh-dss AAAAB3NzaC1kc3MAAA...dss= dsa@host\n"
         << "from=\"10.0.0.0/8\" ssh-dss AAAAB3NzaC1kc3MAAA...opt= opt@host\n"
         << "ssh-xmss@openssh.com AAAAFHNzaC14bXNz...xmss= xmss@host\n";
  }

  auto results = QueryData{};
  GLOGLogger logger;
  genSSHkeysForUser("0", "0", work_directory.string(), results, logger);
  ASSERT_EQ(results.size(), 3u);

  EXPECT_EQ(results[0].at("algorithm"), "ssh-dss");
  EXPECT_EQ(results[0].at("key"), "AAAAB3NzaC1kc3MAAA...dss=");
  EXPECT_EQ(results[0].at("comment"), "dsa@host");

  EXPECT_EQ(results[1].at("algorithm"), "ssh-dss");
  EXPECT_EQ(results[1].at("key"), "AAAAB3NzaC1kc3MAAA...opt=");
  EXPECT_EQ(results[1].at("options"), "from=\"10.0.0.0/8\"");

  EXPECT_EQ(results[2].at("algorithm"), "ssh-xmss@openssh.com");
  EXPECT_EQ(results[2].at("key"), "AAAAFHNzaC14bXNz...xmss=");
}

} // namespace tables
} // namespace osquery
