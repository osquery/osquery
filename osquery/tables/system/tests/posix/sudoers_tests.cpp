/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <set>

#include <boost/filesystem.hpp>

#include <gtest/gtest.h>

#include <osquery/sql/sql.h>
#include <osquery/tables/system/posix/sudoers.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/utils/scope_guard.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

static fs::path real_temp_path() {
  auto temp_dir = fs::temp_directory_path();

  // NOTE(ww): The sudoers table expands paths to their canonical
  // form when listing directories, so we need to make sure that
  // the temp directory is canonicalized as well.
  return fs::canonical(temp_dir);
}

class SudoersTests : public testing::Test {};

TEST_F(SudoersTests, basic_sudoers) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_file = directory / fs::path("sudoers");

  {
    auto fout = std::ofstream(sudoers_file.native());
    fout << "Defaults env_reset\n"
         << "# This is a comment\n"
         << " # with a leading space\n"
         << "#includedir\n" // bad include syntax
         << "#includedir \n" // bad include syntax
         << "#include\n"; // bad include syntax
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_file.string(), 1, results);

  ASSERT_EQ(results.size(), 1);

  EXPECT_EQ(results[0].at("source"), sudoers_file.string());
  EXPECT_EQ(results[0].at("header"), "Defaults");
  EXPECT_EQ(results[0].at("rule_details"), "env_reset");
}

TEST_F(SudoersTests, include_file) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_top = directory / fs::path("sudoers");
  auto sudoers_inc_at = directory / fs::path("sudoers_inc_at");
  auto sudoers_inc_hash = directory / fs::path("sudoers_inc_hash");

  {
    auto fout_top = std::ofstream(sudoers_top.native());
    // Test both relative and absolute path
    fout_top << "#include sudoers_inc_hash\n";
    fout_top << "@include " << sudoers_inc_at.string() << '\n';

    auto fout_inc_at = std::ofstream(sudoers_inc_at.native());
    fout_inc_at << "Defaults env_keep += \"AT\"" << '\n';

    auto fout_inc_hash = std::ofstream(sudoers_inc_hash.native());
    fout_inc_hash << "Defaults env_keep += \"HASH\"" << '\n';
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_top.string(), 1, results);

  ASSERT_EQ(results.size(), 4);

  EXPECT_EQ(results[0].at("source"), sudoers_top.string());
  EXPECT_EQ(results[0].at("header"), "#include");
  EXPECT_EQ(results[0].at("rule_details"), "sudoers_inc_hash");

  EXPECT_EQ(results[1].at("source"), sudoers_inc_hash.string());
  EXPECT_EQ(results[1].at("header"), "Defaults");
  EXPECT_EQ(results[1].at("rule_details"), "env_keep += \"HASH\"");

  EXPECT_EQ(results[2].at("source"), sudoers_top.string());
  EXPECT_EQ(results[2].at("header"), "@include");
  EXPECT_EQ(results[2].at("rule_details"), sudoers_inc_at.string());

  EXPECT_EQ(results[3].at("source"), sudoers_inc_at.string());
  EXPECT_EQ(results[3].at("header"), "Defaults");
  EXPECT_EQ(results[3].at("rule_details"), "env_keep += \"AT\"");
}

TEST_F(SudoersTests, include_dir) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_top = directory / fs::path("sudoers");
  auto sudoers_dir_at = directory / fs::path("sudoers.d.at");
  auto sudoers_dir_hash = directory / fs::path("sudoers.d.hash");

  auto sudoers_inc_at = sudoers_dir_at / fs::path("sudoers_inc");
  auto sudoers_inc_hash = sudoers_dir_hash / fs::path("sudoers_inc");

  ASSERT_TRUE(fs::create_directories(sudoers_dir_at));
  ASSERT_TRUE(fs::create_directories(sudoers_dir_hash));

  {
    auto fout_top = std::ofstream(sudoers_top.native());
    // test both relative and absolute
    fout_top << "#includedir sudoers.d.hash\n";
    fout_top << "@includedir " << sudoers_dir_at.string() << '\n';

    auto fout_inc_at = std::ofstream(sudoers_inc_at.native());
    fout_inc_at << "Defaults env_keep += \"AT\"" << '\n';

    auto fout_inc_hash = std::ofstream(sudoers_inc_hash.native());
    fout_inc_hash << "Defaults env_keep += \"HASH\"" << '\n';
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_top.string(), 1, results);

  ASSERT_EQ(results.size(), 4);

  EXPECT_EQ(results[0].at("source"), sudoers_top.string());
  EXPECT_EQ(results[0].at("header"), "#includedir");
  EXPECT_EQ(results[0].at("rule_details"), "sudoers.d.hash");

  EXPECT_EQ(results[1].at("source"), sudoers_inc_hash.string());
  EXPECT_EQ(results[1].at("header"), "Defaults");
  EXPECT_EQ(results[1].at("rule_details"), "env_keep += \"HASH\"");

  EXPECT_EQ(results[2].at("source"), sudoers_top.string());
  EXPECT_EQ(results[2].at("header"), "@includedir");
  EXPECT_EQ(results[2].at("rule_details"), sudoers_dir_at.string());

  EXPECT_EQ(results[3].at("source"), sudoers_inc_at.string());
  EXPECT_EQ(results[3].at("header"), "Defaults");
  EXPECT_EQ(results[3].at("rule_details"), "env_keep += \"AT\"");
}

TEST_F(SudoersTests, long_line) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_file = directory / fs::path("sudoers");

  {
    auto fout = std::ofstream(sudoers_file.native());
    fout << "# This is a comment\\\n" // comment ends with backslash
         << " # with a leading space\\\n" // comment ends with backslash
         << "User_Alias OTHER_USERS=foo,\\\n" // long line
         << "bar,\\\n" // long line
         << "baz\n"
         << "User_Alias NUM_USERS=#501,#502\n"
         << "User_Alias ALL_USERS = NUM_USERS,\\\n" // long line
         << "OTHER_USERS\n"
         << "Cmnd_Alias CMDS_1=/usr/bin/cmd1 \"a\\,b\",\\\n" // long line
         << "/usr/bin/cmd2\n"
         << "ALL_USERS ALL=(ALL)CMDS_1\n";
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_file.string(), 1, results);

  ASSERT_EQ(results.size(), 5);

  EXPECT_EQ(results[0].at("source"), sudoers_file.string());
  EXPECT_EQ(results[0].at("header"), "User_Alias");
  EXPECT_EQ(results[0].at("rule_details"), "OTHER_USERS=foo,bar,baz");

  EXPECT_EQ(results[1].at("source"), sudoers_file.string());
  EXPECT_EQ(results[1].at("header"), "User_Alias");
  EXPECT_EQ(results[1].at("rule_details"), "NUM_USERS=#501,#502");

  EXPECT_EQ(results[2].at("source"), sudoers_file.string());
  EXPECT_EQ(results[2].at("header"), "User_Alias");
  EXPECT_EQ(results[2].at("rule_details"), "ALL_USERS = NUM_USERS,OTHER_USERS");

  EXPECT_EQ(results[3].at("source"), sudoers_file.string());
  EXPECT_EQ(results[3].at("header"), "Cmnd_Alias");
  EXPECT_EQ(results[3].at("rule_details"),
            "CMDS_1=/usr/bin/cmd1 \"a\\,b\",/usr/bin/cmd2");

  EXPECT_EQ(results[4].at("source"), sudoers_file.string());
  EXPECT_EQ(results[4].at("header"), "ALL_USERS");
  EXPECT_EQ(results[4].at("rule_details"), "ALL=(ALL)CMDS_1");
}

TEST_F(SudoersTests, escaped_space_in_header) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_file = directory / fs::path("sudoers");

  {
    auto fout = std::ofstream(sudoers_file.native());
    // sudoers(5): unquoted user and group names escape spaces with a backslash
    fout << "%Domain\\ Users ALL=(ALL:ALL) ALL\n"
         << "user\\ one ALL=(ALL) NOPASSWD: /usr/bin/id\n"
         << "%two\\ escaped\\ spaces ALL=(ALL) ALL\n"
         << "%ends\\ with\\ a\\ backslash\\\\ ALL=(ALL) ALL\n";
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_file.string(), 1, results);

  ASSERT_EQ(results.size(), 4);

  EXPECT_EQ(results[0].at("source"), sudoers_file.string());
  EXPECT_EQ(results[0].at("header"), "%Domain\\ Users");
  EXPECT_EQ(results[0].at("rule_details"), "ALL=(ALL:ALL) ALL");

  EXPECT_EQ(results[1].at("source"), sudoers_file.string());
  EXPECT_EQ(results[1].at("header"), "user\\ one");
  EXPECT_EQ(results[1].at("rule_details"), "ALL=(ALL) NOPASSWD: /usr/bin/id");

  EXPECT_EQ(results[2].at("source"), sudoers_file.string());
  EXPECT_EQ(results[2].at("header"), "%two\\ escaped\\ spaces");
  EXPECT_EQ(results[2].at("rule_details"), "ALL=(ALL) ALL");

  EXPECT_EQ(results[3].at("source"), sudoers_file.string());
  EXPECT_EQ(results[3].at("header"), "%ends\\ with\\ a\\ backslash\\\\");
  EXPECT_EQ(results[3].at("rule_details"), "ALL=(ALL) ALL");
}

TEST_F(SudoersTests, header_split_edge_cases) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_file = directory / fs::path("sudoers");

  {
    auto fout = std::ofstream(sudoers_file.native());
    // a tab separates the header just like a space
    fout << "dave\tALL=(ALL) ALL\n"
         // an escaped backslash ends the escape, so the space still splits
         << "a\\\\b c\n"
         // a leading escaped space is part of the name
         << "\\ leading ALL=(ALL) ALL\n"
         // no whitespace at all: the whole line is the header
         << "onlyaheader\n"
         // every space escaped: also header only
         << "one\\ single\\ token\n";
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_file.string(), 1, results);

  ASSERT_EQ(results.size(), 5);

  EXPECT_EQ(results[0].at("source"), sudoers_file.string());
  EXPECT_EQ(results[0].at("header"), "dave");
  EXPECT_EQ(results[0].at("rule_details"), "ALL=(ALL) ALL");

  EXPECT_EQ(results[1].at("header"), "a\\\\b");
  EXPECT_EQ(results[1].at("rule_details"), "c");

  EXPECT_EQ(results[2].at("header"), "\\ leading");
  EXPECT_EQ(results[2].at("rule_details"), "ALL=(ALL) ALL");

  EXPECT_EQ(results[3].at("header"), "onlyaheader");
  EXPECT_EQ(results[3].at("rule_details"), "");

  EXPECT_EQ(results[4].at("header"), "one\\ single\\ token");
  EXPECT_EQ(results[4].at("rule_details"), "");
}

TEST_F(SudoersTests, escaped_header_with_continuation) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_file = directory / fs::path("sudoers");

  {
    auto fout = std::ofstream(sudoers_file.native());
    // an escaped name and a line continuation on the same rule
    fout << "%Domain\\ Admins ALL=(ALL) \\\n"
         << "NOPASSWD: ALL\n";
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_file.string(), 1, results);

  ASSERT_EQ(results.size(), 1);

  EXPECT_EQ(results[0].at("source"), sudoers_file.string());
  EXPECT_EQ(results[0].at("header"), "%Domain\\ Admins");
  EXPECT_EQ(results[0].at("rule_details"), "ALL=(ALL) NOPASSWD: ALL");
}

TEST_F(SudoersTests, many_files_in_include_dir) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_top = directory / fs::path("sudoers");
  auto sudoers_dir = directory / fs::path("sudoers.d");
  ASSERT_TRUE(fs::create_directories(sudoers_dir));

  {
    auto fout_top = std::ofstream(sudoers_top.native());
    fout_top << "@includedir " << sudoers_dir.string() << '\n';
  }

  // Every file sits one level below the top file, so the 128-file nesting
  // limit must not stop any of them from being read.
  const size_t file_count = 200;
  for (size_t i = 0; i < file_count; ++i) {
    auto fout = std::ofstream(
        (sudoers_dir / fs::path("user" + std::to_string(i))).native());
    fout << "user" << i << " ALL=(ALL) ALL\n";
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_top.string(), 1, results);

  ASSERT_EQ(results.size(), file_count + 1);

  std::set<std::string> headers;
  for (size_t i = 1; i < results.size(); ++i) {
    headers.insert(results[i].at("header"));
  }

  for (size_t i = 0; i < file_count; ++i) {
    EXPECT_EQ(headers.count("user" + std::to_string(i)), 1U);
  }
}

TEST_F(SudoersTests, many_includes_in_one_file) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_top = directory / fs::path("sudoers");

  const size_t file_count = 200;
  {
    auto fout_top = std::ofstream(sudoers_top.native());
    for (size_t i = 0; i < file_count; ++i) {
      auto inc_name = "inc" + std::to_string(i);
      fout_top << "@include " << inc_name << '\n';

      auto fout_inc = std::ofstream((directory / fs::path(inc_name)).native());
      fout_inc << "user" << i << " ALL=(ALL) ALL\n";
    }
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_top.string(), 1, results);

  // One row for each @include line and one for the rule in each file.
  ASSERT_EQ(results.size(), file_count * 2);

  EXPECT_EQ(results.back().at("header"),
            "user" + std::to_string(file_count - 1));
}

TEST_F(SudoersTests, file_included_twice_is_read_once) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_file = directory / fs::path("sudoers");

  {
    auto fout = std::ofstream(sudoers_file.native());
    fout << "@include sudoers\n"
         << "@include sudoers\n";
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_file.string(), 1, results);

  // Without the visited set, two edges back to the same file fan out to
  // about 2^128 calls. Here the file is read once and gives its two rows.
  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[0].at("header"), "@include");
  EXPECT_EQ(results[1].at("header"), "@include");
}

TEST_F(SudoersTests, include_dir_loop_is_read_once) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  auto sudoers_top = directory / fs::path("sudoers");
  auto sudoers_dir = directory / fs::path("sudoers.d");
  ASSERT_TRUE(fs::create_directories(sudoers_dir));

  {
    auto fout_top = std::ofstream(sudoers_top.native());
    fout_top << "@includedir " << sudoers_dir.string() << '\n';

    // Two files that each include the directory they live in.
    for (const auto& name : {"a", "b"}) {
      auto fout = std::ofstream((sudoers_dir / fs::path(name)).native());
      fout << "@includedir " << sudoers_dir.string() << '\n';
    }
  }

  auto results = QueryData{};
  genSudoersFile(sudoers_top.string(), 1, results);

  // One includedir row from the top file and one from each of a and b.
  ASSERT_EQ(results.size(), 3U);
}

TEST_F(SudoersTests, include_chain_stops_at_max_nesting) {
  auto directory =
      real_temp_path() / fs::unique_path("osquery.sudoers_tests.%%%%-%%%%");

  ASSERT_TRUE(fs::create_directories(directory));

  auto const path_guard =
      scope_guard::create([directory]() { fs::remove_all(directory); });

  // A chain of distinct files, each including the next, so the visited set
  // never fires and only kMaxNest stops the walk. This passes on master too:
  // it checks that the depth limit still works, not the sibling-count bug.
  const size_t chain_length = 200;
  for (size_t i = 0; i < chain_length; ++i) {
    auto fout = std::ofstream(
        (directory / fs::path("inc" + std::to_string(i))).native());
    fout << "@include inc" << i + 1 << '\n';
  }

  auto results = QueryData{};
  genSudoersFile((directory / fs::path("inc0")).string(), 1, results);

  // sudoers(5) allows 128 nested files, and each one adds its include row.
  ASSERT_EQ(results.size(), 128U);
}

} // namespace tables
} // namespace osquery
