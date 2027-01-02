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
#include <rapidjson/document.h>

#include <osquery/core/sql/row.h>
#include <osquery/sql/sql.h>
#include <osquery/tables/system/posix/shell_history.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

class ShellHistoryTests : public testing::Test {};

TEST_F(ShellHistoryTests, timestamp_formats) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.shell_history_tests.timestamps.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));

  struct Entry {
    std::string line;
    std::string time;
    std::string command;
  };
  const std::vector<Entry> entries = {
      {"ls", "0", "ls"},
      {"#1234567890\nbash", "1234567890", "bash"},
      {"#1234567890\n#1234567891", "1234567890", "#1234567891"},
      {": 1234567890:0;zsh", "1234567890", "zsh"},
      {":1234567890:12;no space", "1234567890", "no space"},
      {":          12345678901:0;ten spaces", "12345678901", "ten spaces"},
      {": 1:0;", "1", ""},
      {": 1:0;a;b:2:3;c", "1", "a;b:2:3;c"},
      {": 1:0;a\rb", "1", "a\rb"},
      {": 1:0;Windows line ending\r", "1", "Windows line ending\r"},
      // These are not timestamps
      {"#", "0", "#"},
      {"# 1234567890", "0", "# 1234567890"},
      {"#1234567890 ", "0", "#1234567890 "},
      {":           1:0;eleven spaces", "0", ":           1:0;eleven spaces"},
      {": 123456789012:0;too long", "0", ": 123456789012:0;too long"},
      {": :0;no timestamp", "0", ": :0;no timestamp"},
      {": 1:;no duration", "0", ": 1:;no duration"},
      {": 1:0", "0", ": 1:0"},
      {": 1", "0", ": 1"},
      {":", "0", ":"},
      {": ", "0", ": "},
      {" : 1:0;space", "0", " : 1:0;space"},
  };

  {
    auto filepath = directory / ".bash_history";
    auto fout =
        std::ofstream(filepath.native(), std::ios::out | std::ios::binary);
    for (const auto& entry : entries) {
      fout << entry.line << '\n';
    }
  }

  genShellHistoryForUser(std::to_string(geteuid()),
                         std::to_string(getegid()),
                         directory.native(),
                         predicate);
  fs::remove_all(directory);

  ASSERT_EQ(results.size(), entries.size());
  for (size_t i = 0; i < entries.size(); ++i) {
    EXPECT_EQ(results[i]["time"], entries[i].time) << entries[i].line;
    EXPECT_EQ(results[i]["command"], entries[i].command);
  }
}

TEST_F(ShellHistoryTests, long_lines_are_cut) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.shell_history_tests.long_lines.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));

  const std::size_t limit = 1024 * 1024;
  const std::string text(4 * limit, 'a');
  const std::string digits(4 * limit, '1');

  struct Entry {
    std::string name;
    std::string line;
    std::string time;
    std::string command;
  };
  const std::vector<Entry> entries = {
      {"longest", text.substr(0, limit), "0", text.substr(0, limit)},
      {"one more", text.substr(0, limit + 1), "0", text.substr(0, limit)},
      {"after a cut line", "ls", "0", "ls"},
      {"bash command", "#1\n" + text, "1", text.substr(0, limit)},
      {"zsh command", ": 1:0;" + text, "1", text.substr(0, limit - 6)},
      // The digits that are left are not a timestamp for the next line
      {"digits",
       "#" + digits.substr(0, limit - 1) + "x",
       "0",
       "#" + digits.substr(0, limit - 1)},
      {"after the digits", "ls", "0", "ls"},
      {"zsh digits",
       ": 1:" + digits + ";a",
       "0",
       ": 1:" + digits.substr(0, limit - 4)},
      {"no newline at the end",
       "#" + digits,
       "0",
       "#" + digits.substr(1, limit - 1)},
  };

  {
    auto filepath = directory / ".bash_history";
    auto fout =
        std::ofstream(filepath.native(), std::ios::out | std::ios::binary);
    for (size_t i = 0; i < entries.size(); ++i) {
      fout << (i == 0 ? "" : "\n") << entries[i].line;
    }
  }

  genShellHistoryForUser(std::to_string(geteuid()),
                         std::to_string(getegid()),
                         directory.native(),
                         predicate);
  fs::remove_all(directory);

  ASSERT_EQ(results.size(), entries.size());
  for (size_t i = 0; i < entries.size(); ++i) {
    EXPECT_EQ(results[i]["time"], entries[i].time) << entries[i].name;
    // Compared like this because the long ones shouldn't be printed
    EXPECT_TRUE(results[i]["command"] == entries[i].command)
        << entries[i].name << ": " << results[i]["command"].size() << " bytes";
  }
}

TEST_F(ShellHistoryTests, zsh_metafied_command_is_valid_json) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.shell_history_tests.zsh_metafied.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));
  auto filepath = directory / ".zsh_history";

  // These are the bytes zsh writes for "echo 😀" and "echo тут".
  const std::string metafied_command = "echo \xF0\x83\xBF\x83\xB8\x80";
  const std::string expected_command = "echo \xF0\x9F\x98\x80";
  const std::string metafied_cyrillic = "echo \xD1\x82\xD1\x83\xA3\xD1\x82";
  const std::string expected_cyrillic = "echo \xD1\x82\xD1\x83\xD1\x82";
  {
    auto fout =
        std::ofstream(filepath.native(), std::ios::out | std::ios::binary);
    fout << metafied_command << '\n';
    fout << ": 1234567890:0;" << metafied_command << '\n';
    fout << metafied_cyrillic << '\n';
    fout << "echo ASCII\n";
  }

  const auto uid = std::to_string(geteuid());
  genShellHistoryForUser(
      uid, std::to_string(getegid()), directory.native(), predicate);
  ASSERT_EQ(results.size(), 4u);
  EXPECT_EQ(results[0]["command"], expected_command);
  EXPECT_EQ(results[0]["time"], "0");
  EXPECT_EQ(results[1]["command"], expected_command);
  EXPECT_EQ(results[1]["time"], "1234567890");
  EXPECT_EQ(results[2]["command"], expected_cyrillic);
  EXPECT_EQ(results[3]["command"], "echo ASCII");

  for (const auto& result : results) {
    std::string row_json;
    ASSERT_TRUE(
        serializeRowJSON(Row{{"command", result["command"]}}, row_json).ok());
    const auto output = "[" + row_json + "]";
    rapidjson::Document document;
    document.Parse<rapidjson::kParseValidateEncodingFlag>(output.c_str());
    ASSERT_FALSE(document.HasParseError());
    ASSERT_TRUE(document.IsArray());
    EXPECT_STREQ(document[rapidjson::SizeType{0}]["command"].GetString(),
                 result["command"].c_str());
  }

  fs::remove_all(directory);
}

TEST_F(ShellHistoryTests, only_zsh_history_is_unmetafied) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.shell_history_tests.zhistory.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));

  const std::string metafied_command = "echo \xD1\x82\xD1\x83\xA3\xD1\x82";
  const std::string expected_command = "echo \xD1\x82\xD1\x83\xD1\x82";
  const std::string truncated_command = "echo \x83";
  {
    auto bash_file = std::ofstream((directory / ".bash_history").native(),
                                   std::ios::out | std::ios::binary);
    bash_file << expected_command << '\n';
    auto zsh_file = std::ofstream((directory / ".zhistory").native(),
                                  std::ios::out | std::ios::binary);
    zsh_file << metafied_command << '\n' << truncated_command;
  }

  genShellHistoryForUser(std::to_string(geteuid()),
                         std::to_string(getegid()),
                         directory.native(),
                         predicate);
  ASSERT_EQ(results.size(), 3u);
  EXPECT_EQ(results[0]["history_file"], (directory / ".bash_history").native());
  EXPECT_EQ(results[0]["command"], expected_command);
  EXPECT_EQ(results[1]["history_file"], (directory / ".zhistory").native());
  EXPECT_EQ(results[1]["command"], expected_command);
  EXPECT_EQ(results[2]["history_file"], (directory / ".zhistory").native());
  EXPECT_EQ(results[2]["command"], truncated_command);

  fs::remove_all(directory);
}

TEST_F(ShellHistoryTests, empty_timestamp) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path("osquery.shell_history_tests.empty_timestamp.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));
  auto filepath = directory / fs::path(".sh_history");
  auto const first_line = R"raw([\]^_`!a"b#c$d %e&f'g(h)i*j+k,l-m.n/o0p1q2)raw";
  auto const second_line = R"raw(r 3 s4t5u6v7w8 x9y:9:z; {<|=}>~?)raw";
  {
    auto fout =
        std::ofstream(filepath.native(), std::ios::out | std::ios::binary);
    fout << first_line << '\n';
    fout << second_line << '\n';
  }

  auto const uid = std::to_string(geteuid());
  genShellHistoryForUser(
      uid, std::to_string(getegid()), directory.native(), predicate);
  ASSERT_EQ(results.size(), 2u);

  const auto& first_row = results[0];
  EXPECT_EQ(first_row["uid"], uid);
  EXPECT_EQ(first_row["time"], "0");
  EXPECT_EQ(first_row["command"], first_line);
  EXPECT_EQ(first_row["history_file"], filepath.native());

  const auto& second_row = results[1];
  EXPECT_EQ(second_row["uid"], uid);
  EXPECT_EQ(second_row["time"], "0");
  EXPECT_EQ(second_row["command"], second_line);
  EXPECT_EQ(second_row["history_file"], filepath.native());
  fs::remove_all(directory);
}

TEST_F(ShellHistoryTests, bash_sessions_no_exist) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path(
          "osquery.shell_history_tests.bash_sessions_no_exist.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));
  auto const uid = std::to_string(geteuid());

  // test non-existent .bash_sessions directory
  genShellHistoryFromBashSessions(uid, directory.native(), predicate);
  ASSERT_EQ(results.size(), 0u);
  fs::remove_all(directory);
}

TEST_F(ShellHistoryTests, bash_sessions_no_history) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path(
          "osquery.shell_history_tests.bash_sessions_no_exist.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));

  auto bash_sessions_directory = directory / ".bash_sessions";
  ASSERT_TRUE(fs::create_directory(bash_sessions_directory));
  // create a junk session file that will not be read
  auto filepath = bash_sessions_directory / fs::path("some_guid_here.session");
  auto const restore_string =
      R"raw(echo Restored session: "$(date -r 1479082319)")raw";
  {
    auto fout =
        std::ofstream(filepath.native(), std::ios::out | std::ios::binary);
    fout << restore_string << '\n';
  }
  auto const uid = std::to_string(geteuid());
  // test non-existent some_guid_here.history file
  genShellHistoryFromBashSessions(uid, directory.native(), predicate);
  ASSERT_EQ(results.size(), 0u);
  fs::remove_all(directory);
}

TEST_F(ShellHistoryTests, bash_sessions_empty_ts) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path(
          "osquery.shell_history_tests.bash_sessions_empty_ts.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));

  auto bash_sessions_directory = directory / ".bash_sessions";
  ASSERT_TRUE(fs::create_directory(bash_sessions_directory));
  // create a junk session file that will not be read
  auto filepath = bash_sessions_directory / fs::path("some_guid_here.history");
  auto const first_line = R"raw([\]^_`!a"b#c$d %e&f'g(h)i*j+k,l-m.n/o0p1q2)raw";
  auto const second_line = R"raw(r 3 s4t5u6v7w8 x9y:9:z; {<|=}>~?)raw";
  {
    auto fout =
        std::ofstream(filepath.native(), std::ios::out | std::ios::binary);
    fout << first_line << '\n';
    fout << second_line << '\n';
  }
  auto const uid = std::to_string(geteuid());
  genShellHistoryFromBashSessions(uid, directory.native(), predicate);
  ASSERT_EQ(results.size(), 2u);

  const auto& first_row = results[0];
  EXPECT_EQ(first_row["uid"], uid);
  EXPECT_EQ(first_row["time"], "0");
  EXPECT_EQ(first_row["command"], first_line);
  EXPECT_EQ(first_row["history_file"], fs::canonical(filepath).native());

  const auto& second_row = results[1];
  EXPECT_EQ(second_row["uid"], uid);
  EXPECT_EQ(second_row["time"], "0");
  EXPECT_EQ(second_row["command"], second_line);
  EXPECT_EQ(second_row["history_file"], fs::canonical(filepath).native());
  fs::remove_all(directory);
}

TEST_F(ShellHistoryTests, line_split_one_byte_into_read_block) {
  std::vector<DynamicTableRowHolder> results;
  auto predicate = [&results](DynamicTableRowHolder& r) {
    results.push_back(std::move(r));
  };

  auto directory =
      fs::temp_directory_path() /
      fs::unique_path(
          "osquery.shell_history_tests.line_split_one_byte.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(directory));
  auto filepath = directory / fs::path(".sh_history");

  // The history file is read in fixed-size blocks. After a 3-byte first line
  // every line is 2 bytes, so each newline sits at an even offset and every
  // block boundary splits a line one byte after its start.
  std::vector<std::string> lines = {"ls"};
  for (std::size_t i = 0; i < 20000; ++i) {
    lines.push_back(std::to_string(i % 10));
  }
  {
    auto fout =
        std::ofstream(filepath.native(), std::ios::out | std::ios::binary);
    for (const auto& line : lines) {
      fout << line << '\n';
    }
  }

  auto const uid = std::to_string(geteuid());
  genShellHistoryForUser(
      uid, std::to_string(getegid()), directory.native(), predicate);
  ASSERT_EQ(results.size(), lines.size());
  for (std::size_t i = 0; i < lines.size(); ++i) {
    EXPECT_EQ(results[i]["command"], lines[i]);
  }
  fs::remove_all(directory);
}

} // namespace tables
} // namespace osquery
