/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <string>
#include <string_view>
#include <vector>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/tables/system/posix/shell_history.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/utils/system/system.h>

namespace osquery {
namespace tables {

const std::vector<std::string> kShellHistoryFiles = {
    ".bash_history",
    ".zsh_history",
    ".zhistory",
    ".history",
    ".sh_history",
    ".ash_history",
};

namespace {

void unmetafyZshCommand(std::string& command) {
  // Mirror unmetafy() in zsh's Src/utils.c: 0x83 escapes the next byte by
  // XORing it with 32. A trailing 0x83 remains unchanged.
  std::size_t write_index = 0;

  for (std::size_t read_index = 0; read_index < command.size(); ++read_index) {
    auto byte = static_cast<unsigned char>(command[read_index]);
    if (byte == 0x83 && read_index + 1 < command.size()) {
      byte = static_cast<unsigned char>(
          static_cast<unsigned char>(command[++read_index]) ^ 0x20);
    }

    command[write_index++] = static_cast<char>(byte);
  }

  command.resize(write_index);
}

// The history files belong to the users, who can write lines of any length.
// Lines are cut at this length, so that they can't use up the memory of the
// worker.
constexpr std::size_t kMaxLineLength = 1024 * 1024;

// Parsing the lines with std::regex takes a few hundred bytes of memory for
// each byte, so the two timestamp formats are parsed by hand.

/// Removes the digits at the start of `text` and returns them.
std::string_view takeDigits(std::string_view& text) {
  auto length = text.find_first_not_of("0123456789");
  auto digits = text.substr(0, length);
  text.remove_prefix(digits.size());
  return digits;
}

/// Parses "#<timestamp>", the line that bash writes before a command.
bool parseBashTimestamp(std::string_view line, std::string& timestamp) {
  if (line.empty() || line.front() != '#') {
    return false;
  }

  line.remove_prefix(1);
  auto digits = takeDigits(line);
  if (digits.empty() || !line.empty()) {
    return false;
  }

  timestamp = digits;
  return true;
}

/// Parses ": <timestamp>:<duration>;<command>", the extended format of zsh.
bool parseZshEntry(std::string_view line,
                   std::string& timestamp,
                   std::string& command) {
  const std::size_t kMaxSpaces = 10;
  const std::size_t kMaxTimestampDigits = 11;

  if (line.empty() || line.front() != ':') {
    return false;
  }

  line.remove_prefix(1);
  auto spaces = line.find_first_not_of(' ');
  if (spaces == std::string_view::npos || spaces > kMaxSpaces) {
    return false;
  }

  line.remove_prefix(spaces);
  auto digits = takeDigits(line);
  if (digits.empty() || digits.size() > kMaxTimestampDigits || line.empty() ||
      line.front() != ':') {
    return false;
  }

  line.remove_prefix(1);
  auto duration = takeDigits(line);
  if (duration.empty() || line.empty() || line.front() != ';') {
    return false;
  }

  line.remove_prefix(1);
  timestamp = digits;
  command = line;
  return true;
}

} // namespace

struct HistoryState {
  /// The line that is being read, at most kMaxLineLength bytes of it
  std::string content;
  bool truncated{false};
  std::string prev_bash_timestamp;
};

void genShellHistoryFromFile(
    const std::string& uid,
    const boost::filesystem::path& history_file,
    std::function<void(DynamicTableRowHolder& row)> predicate) {
  struct HistoryState history_state;
  const auto filename = history_file.filename().string();
  const bool is_zsh_history =
      filename == ".zsh_history" || filename == ".zhistory";

  auto parseLine = [&](std::string& line) {
    std::string zsh_timestamp;
    std::string zsh_command;

    // If the line was cut, there can be something else after the digits
    if (!history_state.truncated && history_state.prev_bash_timestamp.empty() &&
        parseBashTimestamp(line, history_state.prev_bash_timestamp)) {
      return;
    }

    auto r = make_table_row();

    if (!history_state.prev_bash_timestamp.empty()) {
      r["time"] = INTEGER(history_state.prev_bash_timestamp);
      r["command"] = std::move(line);
      history_state.prev_bash_timestamp.clear();
    } else if (parseZshEntry(line, zsh_timestamp, zsh_command)) {
      r["time"] = INTEGER(zsh_timestamp);
      r["command"] = std::move(zsh_command);
    } else {
      r["time"] = INTEGER(0);
      r["command"] = std::move(line);
    }

    if (is_zsh_history) {
      unmetafyZshCommand(r["command"]);
    }

    r["uid"] = uid;
    r["history_file"] = history_file.string();
    predicate(r);
  };

  auto parseChunk = [&history_state, &parseLine](std::string_view buffer) {
    while (!buffer.empty()) {
      auto newline = buffer.find('\n');
      auto part = buffer.substr(0, newline);

      auto room = kMaxLineLength - history_state.content.size();
      history_state.content += part.substr(0, room);
      if (part.size() > room) {
        history_state.truncated = true;
      }

      if (newline == std::string_view::npos) {
        // The line continues in the next chunk
        break;
      }

      parseLine(history_state.content);
      history_state.content.clear();
      history_state.truncated = false;
      buffer.remove_prefix(newline + 1);
    }
  };

  if (!readFile(history_file, parseChunk)) {
    return;
  }

  // Parse the final line.
  if (!history_state.content.empty()) {
    parseLine(history_state.content);
  }
}

void genShellHistoryForUser(
    const std::string& uid,
    const std::string& gid,
    const std::string& directory,
    std::function<void(DynamicTableRowHolder& row)> predicate) {
  for (const auto& hfile : kShellHistoryFiles) {
    boost::filesystem::path history_file = directory;
    history_file /= hfile;
    genShellHistoryFromFile(uid, history_file, predicate);
  }
}

void genShellHistoryFromBashSessions(
    const std::string& uid,
    const std::string& directory,
    std::function<void(DynamicTableRowHolder& row)> predicate) {
  boost::filesystem::path bash_sessions = directory;
  bash_sessions /= ".bash_sessions";

  if (pathExists(bash_sessions)) {
    bash_sessions /= "*.history";
    std::vector<std::string> session_hist_files;
    resolveFilePattern(bash_sessions, session_hist_files);

    for (const auto& hfile : session_hist_files) {
      boost::filesystem::path history_file = hfile;
      genShellHistoryFromFile(uid, history_file, predicate);
    }
  }
}

void genShellHistory(RowYield& yield, QueryContext& context) {
  auto predicate = [&yield](DynamicTableRowHolder& r) { yield(std::move(r)); };

  // Iterate over each user
  QueryData users = usersFromContext(context);
  for (const auto& row : users) {
    auto uid = row.find("uid");
    auto gid = row.find("gid");
    auto dir = row.find("directory");
    if (uid != row.end() && gid != row.end() && dir != row.end()) {
      genShellHistoryForUser(uid->second, gid->second, dir->second, predicate);
      genShellHistoryFromBashSessions(uid->second, dir->second, predicate);
    }
  }
}
} // namespace tables
} // namespace osquery
