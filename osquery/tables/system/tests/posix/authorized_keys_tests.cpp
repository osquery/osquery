/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include <boost/filesystem.hpp>

#include <gtest/gtest.h>

#include <osquery/sql/sql.h>
#include <osquery/tables/system/posix/authorized_keys.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/utils/scope_guard.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

namespace {
using KeyFileList = std::vector<std::pair<std::string, std::string>>;

// The same user as in the tests above
const std::string kTestUid{"0"};

// Creates a home directory with the given files in its .ssh directory, and
// returns the rows that the table generates for that user
QueryData rowsForKeyFiles(const KeyFileList& key_files,
                          fs::path* home_directory = nullptr) {
  auto home = fs::temp_directory_path() /
              fs::unique_path("osquery.authorized_keys_tests.%%%%-%%%%");
  auto const home_guard =
      scope_guard::create([home]() { fs::remove_all(home); });

  EXPECT_TRUE(fs::create_directories(home / ".ssh"));
  for (const auto& key_file : key_files) {
    std::ofstream fout((home / ".ssh" / key_file.first).native(),
                       std::ios::binary);
    fout << key_file.second;
  }

  if (home_directory != nullptr) {
    *home_directory = home;
  }

  QueryData results;
  GLOGLogger logger;
  genSSHkeysForUser(kTestUid, "0", home.string(), results, logger);
  return results;
}

// The same, for one authorized_keys file
QueryData rowsForContent(const std::string& content) {
  return rowsForKeyFiles({{"authorized_keys", content}});
}
} // namespace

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

TEST_F(AuthorizedKeysTests, row_columns) {
  fs::path home;
  auto results = rowsForKeyFiles(
      {{"authorized_keys",
        "no-pty,from=\"192.0.2.1\" ssh-ed25519 AAAAC3NzaFULLROW alice@host\n"}},
      &home);
  ASSERT_EQ(results.size(), 1U);

  const auto& row = results[0];
  EXPECT_EQ(row.at("uid"), kTestUid);
  EXPECT_EQ(row.at("key_file"), (home / ".ssh" / "authorized_keys").string());
  EXPECT_EQ(row.at("options"), "no-pty,from=\"192.0.2.1\"");
  EXPECT_EQ(row.at("algorithm"), "ssh-ed25519");
  EXPECT_EQ(row.at("key"), "AAAAC3NzaFULLROW");
  EXPECT_EQ(row.at("comment"), "alice@host");
  EXPECT_EQ(row.at("pid_with_namespace"), "0");
  EXPECT_EQ(row.size(), 7U);
}

// Every key type is recognized as the first field and after options
TEST_F(AuthorizedKeysTests, all_key_types) {
  const std::vector<std::string> key_types = {
      "ssh-rsa",
      "ssh-dss",
      "ssh-ed25519",
      "ecdsa-sha2-nistp256",
      "ecdsa-sha2-nistp384",
      "ecdsa-sha2-nistp521",
      "sk-ecdsa-sha2-nistp256@openssh.com",
      "sk-ssh-ed25519@openssh.com",
      "ssh-xmss@openssh.com",
  };

  std::string content;
  for (const auto& key_type : key_types) {
    content += key_type + " AAAAPLAINKEY plain@host\n";
    content += "restrict " + key_type + " AAAAOPTIONKEY option@host\n";
  }

  auto results = rowsForContent(content);
  ASSERT_EQ(results.size(), key_types.size() * 2U);

  for (size_t i = 0; i < key_types.size(); ++i) {
    const auto& plain_row = results[i * 2U];
    EXPECT_EQ(plain_row.at("algorithm"), key_types[i]);
    EXPECT_EQ(plain_row.at("key"), "AAAAPLAINKEY");
    EXPECT_EQ(plain_row.at("comment"), "plain@host");
    EXPECT_EQ(plain_row.count("options"), 0U);

    const auto& option_row = results[i * 2U + 1U];
    EXPECT_EQ(option_row.at("algorithm"), key_types[i]);
    EXPECT_EQ(option_row.at("key"), "AAAAOPTIONKEY");
    EXPECT_EQ(option_row.at("comment"), "option@host");
    EXPECT_EQ(option_row.at("options"), "restrict");
  }
}

// sshd reads authorized_keys2 as well, so the table does too
TEST_F(AuthorizedKeysTests, both_key_files) {
  fs::path home;
  auto results = rowsForKeyFiles(
      {{"authorized_keys2", "ssh-rsa AAAASECONDFILE second@host\n"},
       {"authorized_keys", "ssh-ed25519 AAAAFIRSTFILE first@host\n"}},
      &home);
  ASSERT_EQ(results.size(), 2U);

  EXPECT_EQ(results[0].at("key"), "AAAAFIRSTFILE");
  EXPECT_EQ(results[0].at("key_file"),
            (home / ".ssh" / "authorized_keys").string());

  EXPECT_EQ(results[1].at("key"), "AAAASECONDFILE");
  EXPECT_EQ(results[1].at("key_file"),
            (home / ".ssh" / "authorized_keys2").string());

  // The second file is read when the first one doesn't exist
  results = rowsForKeyFiles(
      {{"authorized_keys2", "ssh-rsa AAAASECONDFILE second@host\n"}}, &home);
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].at("key"), "AAAASECONDFILE");
  EXPECT_EQ(results[0].at("key_file"),
            (home / ".ssh" / "authorized_keys2").string());
}

TEST_F(AuthorizedKeysTests, no_keys) {
  // No key files in the .ssh directory
  EXPECT_TRUE(rowsForKeyFiles({}).empty());

  // Files with other names are not read
  EXPECT_TRUE(
      rowsForKeyFiles({{"authorized_keys3", "ssh-rsa AAAAOTHERFILE\n"},
                       {"authorized_keys.bak", "ssh-rsa AAAAOTHERFILE\n"}})
          .empty());

  // Empty files, and files with only comments
  EXPECT_TRUE(rowsForContent("").empty());
  EXPECT_TRUE(rowsForContent("\n\n").empty());
  EXPECT_TRUE(rowsForContent("# ssh-rsa AAAACOMMENTEDOUT\n").empty());

  // A home directory with no .ssh directory
  auto home = fs::temp_directory_path() /
              fs::unique_path("osquery.authorized_keys_tests.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directories(home));
  auto const home_guard =
      scope_guard::create([home]() { fs::remove_all(home); });

  QueryData results;
  GLOGLogger logger;
  genSSHkeysForUser(kTestUid, "0", home.string(), results, logger);
  EXPECT_TRUE(results.empty());
}

TEST_F(AuthorizedKeysTests, whitespace_and_line_endings) {
  auto results = rowsForContent(
      "\n"
      "   \n"
      "  \t# a comment after whitespace\n"
      "  \tssh-ed25519\tAAAATABS\tcomment one\n"
      "ssh-rsa   AAAASPACES    two  words  \n"
      "restrict\tssh-rsa\tAAAAOPTIONTAB\n"
      "restrict   ssh-rsa AAAAOPTIONSPACES\n"
      "ssh-ed25519 AAAAWINDOWS windows@host\r\n"
      "\r\n"
      "ssh-ed25519 AAAALASTLINE");
  ASSERT_EQ(results.size(), 6U);

  // Whitespace before the key type is skipped; fields may be separated by tabs
  EXPECT_EQ(results[0].at("algorithm"), "ssh-ed25519");
  EXPECT_EQ(results[0].at("key"), "AAAATABS");
  EXPECT_EQ(results[0].at("comment"), "comment one");
  EXPECT_EQ(results[0].count("options"), 0U);

  // Whitespace inside a comment is kept, whitespace after it is not
  EXPECT_EQ(results[1].at("key"), "AAAASPACES");
  EXPECT_EQ(results[1].at("comment"), "two  words");

  EXPECT_EQ(results[2].at("options"), "restrict");
  EXPECT_EQ(results[2].at("key"), "AAAAOPTIONTAB");
  EXPECT_EQ(results[2].count("comment"), 0U);

  EXPECT_EQ(results[3].at("options"), "restrict");
  EXPECT_EQ(results[3].at("key"), "AAAAOPTIONSPACES");

  // A carriage return is not part of the comment
  EXPECT_EQ(results[4].at("key"), "AAAAWINDOWS");
  EXPECT_EQ(results[4].at("comment"), "windows@host");

  // The last line doesn't need a newline
  EXPECT_EQ(results[5].at("key"), "AAAALASTLINE");
  EXPECT_EQ(results[5].count("comment"), 0U);
}

TEST_F(AuthorizedKeysTests, several_options) {
  auto results = rowsForContent(
      "no-pty,no-port-forwarding,from=\"192.0.2.1,192.0.2.2\","
      "command=\"/bin/echo hello world\" ssh-ed25519 AAAAOPTIONS ops@host\n"
      "cert-authority,principals=\"alice,bob\" ssh-rsa AAAACAKEY ca@host\n"
      "environment=\"NAME=a value\",environment=\"OTHER=b\" "
      "ecdsa-sha2-nistp256 AAAAENVIRONMENT\n");
  ASSERT_EQ(results.size(), 3U);

  // Commas and spaces inside a quoted value are part of the options
  EXPECT_EQ(results[0].at("options"),
            "no-pty,no-port-forwarding,from=\"192.0.2.1,192.0.2.2\","
            "command=\"/bin/echo hello world\"");
  EXPECT_EQ(results[0].at("algorithm"), "ssh-ed25519");
  EXPECT_EQ(results[0].at("key"), "AAAAOPTIONS");
  EXPECT_EQ(results[0].at("comment"), "ops@host");

  EXPECT_EQ(results[1].at("options"),
            "cert-authority,principals=\"alice,bob\"");
  EXPECT_EQ(results[1].at("algorithm"), "ssh-rsa");
  EXPECT_EQ(results[1].at("key"), "AAAACAKEY");

  EXPECT_EQ(results[2].at("options"),
            "environment=\"NAME=a value\",environment=\"OTHER=b\"");
  EXPECT_EQ(results[2].at("algorithm"), "ecdsa-sha2-nistp256");
  EXPECT_EQ(results[2].at("key"), "AAAAENVIRONMENT");
  EXPECT_EQ(results[2].count("comment"), 0U);
}

TEST_F(AuthorizedKeysTests, lines_without_a_key) {
  auto results = rowsForContent(
      // A key type with no key after it
      "ssh-rsa\n"
      "ssh-rsa   \n"
      "restrict ssh-rsa\n"
      // Key types that sshd doesn't know; they are case sensitive
      "ssh-unknown AAAAUNKNOWNTYPE\n"
      "SSH-RSA AAAAUPPERCASE\n"
      "ssh-rsa2 AAAALONGERNAME\n"
      "restrict ssh-rsa2 AAAALONGERNAME\n"
      // No separator between the key type and the key
      "ssh-rsaAAAANOSEPARATOR\n"
      // Options only
      "no-pty,command=\"/bin/true\"\n"
      // The key type is the third field
      "restrict no-pty ssh-rsa AAAATHIRDFIELD\n"
      "ssh-ed25519 AAAAGOODKEY good@host\n");

  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].at("key"), "AAAAGOODKEY");
}

TEST_F(AuthorizedKeysTests, key_ring_label_option) {
  fs::path home;
  auto results = rowsForKeyFiles(
      {{"authorized_keys",
        "zos-key-ring-label=\"KeyRingOwner/SSHAuthKeysRing label\"\n"
        "no-pty,zos-key-ring-label=\"KeyRingOwner/SSHAuthKeysRing other\"\n"
        "zos-key-ring-label=\"KeyRingOwner/SSHAuthKeysRing key\" ssh-rsa "
        "AAAAWITHKEY ring@host\n"}},
      &home);
  ASSERT_EQ(results.size(), 3U);

  // A line with this option and no key is reported with its options only
  EXPECT_EQ(results[0].at("options"),
            "zos-key-ring-label=\"KeyRingOwner/SSHAuthKeysRing label\"");
  EXPECT_EQ(results[0].at("uid"), kTestUid);
  EXPECT_EQ(results[0].at("key_file"),
            (home / ".ssh" / "authorized_keys").string());
  EXPECT_EQ(results[0].at("pid_with_namespace"), "0");
  EXPECT_EQ(results[0].count("algorithm"), 0U);
  EXPECT_EQ(results[0].count("key"), 0U);
  EXPECT_EQ(results[0].count("comment"), 0U);

  // The option doesn't have to be the first one
  EXPECT_EQ(results[1].at("options"),
            "no-pty,zos-key-ring-label=\"KeyRingOwner/SSHAuthKeysRing other\"");
  EXPECT_EQ(results[1].count("key"), 0U);

  // A line that also has a key is a normal key row
  EXPECT_EQ(results[2].at("options"),
            "zos-key-ring-label=\"KeyRingOwner/SSHAuthKeysRing key\"");
  EXPECT_EQ(results[2].at("algorithm"), "ssh-rsa");
  EXPECT_EQ(results[2].at("key"), "AAAAWITHKEY");
  EXPECT_EQ(results[2].at("comment"), "ring@host");
}

} // namespace tables
} // namespace osquery
