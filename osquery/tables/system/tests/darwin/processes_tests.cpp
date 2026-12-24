/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <CoreServices/CoreServices.h>

#include <map>
#include <string>

#include <gtest/gtest.h>
#include <osquery/rows/processes.h>

#include <osquery/core/sql/query_data.h>
#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/utils/status/status.h>

namespace osquery {
namespace tables {

void genProcUniquePid(QueryContext& context, int pid, ProcessesRow& r);
void genProcArch(QueryContext& context, int pid, ProcessesRow& r);
bool parseProcCmdline(std::string& args, size_t len);
std::map<std::string, std::string> parseProcEnv(const char* procargs,
                                                size_t argmax);

class DarwinProcessesTests : public testing::Test {};

TEST_F(DarwinProcessesTests, test_unique_pid) {
  ProcessesRow r;
  QueryContext ctx;
  ctx.colsUsed = UsedColumns({"upid"});
  ctx.colsUsedBitset = ProcessesRow::UPID;
  genProcUniquePid(ctx, 1, r);
  EXPECT_NE(r.upid_col, -1);
  EXPECT_NE(r.uppid_col, -1);
}

TEST_F(DarwinProcessesTests, test_cmdline_parsing) {
  int argc = 2;
  std::string cmdline("0000/bin/sh0/bin/sh0-c0PATH=/");
  std::replace(cmdline.begin(), cmdline.end(), '0', '\0');
  memcpy(&cmdline[0], &argc, sizeof(argc));
  EXPECT_TRUE(parseProcCmdline(cmdline, cmdline.size()));
  EXPECT_EQ("/bin/sh -c", cmdline);

  cmdline = "0000";
  std::replace(cmdline.begin(), cmdline.end(), '0', '\0');
  memcpy(&cmdline[0], &argc, sizeof(argc));
  EXPECT_FALSE(parseProcCmdline(cmdline, cmdline.size()));

  cmdline = "0000/bin/sh";
  std::replace(cmdline.begin(), cmdline.end(), '0', '\0');
  memcpy(&cmdline[0], &argc, sizeof(argc));
  EXPECT_FALSE(parseProcCmdline(cmdline, cmdline.size()));

  // argc claims more arguments than there are NUL separators in the buffer
  // (a process that overwrote its own argv/envp region). The join loop must
  // stop instead of indexing the string at npos.
  cmdline = "0000/bin/sh0argline";
  std::replace(cmdline.begin(), cmdline.end(), '0', '\0');
  memcpy(&cmdline[0], &argc, sizeof(argc));
  EXPECT_FALSE(parseProcCmdline(cmdline, cmdline.size()));
}

TEST_F(DarwinProcessesTests, test_cmdline_parsing_without_arguments) {
  // execve() accepts an empty argv, and the kernel then reports argc as 0.
  // The command line is empty, and none of the environment that follows the
  // executable path may be reported as part of it.
  auto parse = [](std::string cmdline, int argc) {
    std::replace(cmdline.begin(), cmdline.end(), '0', '\0');
    memcpy(&cmdline[0], &argc, sizeof(argc));
    bool parsed = parseProcCmdline(cmdline, cmdline.size());
    return std::make_pair(parsed, cmdline);
  };

  auto result = parse("0000/bin/cat0SECRET=abcdefghij0", 0);
  EXPECT_TRUE(result.first);
  EXPECT_EQ("", result.second);

  // Padding after the executable path, then less text than the path was
  // long: trimming at the path's old offset is past the end of the string.
  ASSERT_NO_THROW(result = parse("0000/bin/cat0000000x", 0));
  EXPECT_TRUE(result.first);
  EXPECT_EQ("", result.second);

  // Nothing at all after the executable path.
  result = parse("0000/bin/cat0", 0);
  EXPECT_TRUE(result.first);
  EXPECT_EQ("", result.second);

  // A negative count is not a command line.
  result = parse("0000/bin/cat0-c0", -1);
  EXPECT_FALSE(result.first);
}

TEST_F(DarwinProcessesTests, test_env_parsing) {
  // Layout: [argc][exec]\0[argv...]\0[env...]\0. argc here is 1, so the first
  // token after the exec name is the argument and the next is an env pair.
  int argc = 1;

  // A well-formed buffer parses the single environment pair.
  std::string procargs("0000/bin/sh0argone0KEY=value0");
  std::replace(procargs.begin(), procargs.end(), '0', '\0');
  memcpy(&procargs[0], &argc, sizeof(argc));
  auto env = parseProcEnv(procargs.data(), procargs.size());
  ASSERT_EQ(1U, env.count("KEY"));
  EXPECT_EQ("value", env["KEY"]);

  // The last token runs to the end of the buffer with no trailing null
  // terminator (a process that overwrote its own argv/envp region). The parse
  // must bound each read to argmax; reading to the next null would consume the
  // bytes that follow, which in a live process is adjacent heap memory.
  procargs.assign(reinterpret_cast<const char*>(&argc), sizeof(argc));
  procargs += "/bin/sh";
  procargs += '\0';
  procargs += "argone";
  procargs += '\0';
  procargs += "LEAK=secret";
  size_t argmax = procargs.size();
  // Bytes past argmax that a bounded parse must not read.
  procargs += "_trailing";
  env = parseProcEnv(procargs.data(), argmax);
  ASSERT_EQ(1U, env.count("LEAK"));
  EXPECT_EQ("secret", env["LEAK"]);

  // A buffer too small to hold the leading argument count yields nothing.
  procargs = "00";
  std::replace(procargs.begin(), procargs.end(), '0', '\0');
  EXPECT_TRUE(parseProcEnv(procargs.data(), procargs.size()).empty());

  // A buffer holding only the argument count, or an exec name with no
  // terminator, yields nothing without stepping past the end.
  procargs.assign(reinterpret_cast<const char*>(&argc), sizeof(argc));
  EXPECT_TRUE(parseProcEnv(procargs.data(), procargs.size()).empty());
  procargs += "/bin/sh";
  EXPECT_TRUE(parseProcEnv(procargs.data(), procargs.size()).empty());
}

TEST_F(DarwinProcessesTests, test_process_arch) {
  if (getuid() != 0 || getgid() != 0) {
    return;
  }
  ProcessesRow r;
  QueryContext ctx;
  ctx.colsUsed = UsedColumns({"cpu_type"});
  ctx.colsUsedBitset = ProcessesRow::CPU_TYPE;
  genProcArch(ctx, 1, r);
  EXPECT_NE(r.cpu_type_col, -1);
  EXPECT_NE(r.cpu_subtype_col, -1);
}

TEST_F(DarwinProcessesTests, test_column_overflow) {
  ProcessesRow r;
  QueryContext ctx;
  ctx.colsUsed = UsedColumns({"cpu_subtype"});
  ctx.colsUsedBitset = ProcessesRow::CPU_SUBTYPE;
  for (unsigned i = 0; i < 64; i++) {
    const unsigned long long current_mask = 1ULL << i;
    if (current_mask !=
        static_cast<decltype(current_mask)>(ProcessesRow::CPU_SUBTYPE)) {
      EXPECT_FALSE(ctx.isAnyColumnUsed(current_mask))
          << "Processes table is not queried for the " + std::to_string(i) +
                 "th column.";
    } else {
      EXPECT_TRUE(ctx.isAnyColumnUsed(current_mask))
          << "Processes table is queried for the " + std::to_string(i) +
                 "th column, but does not say so.";
    }
  }
}
} // namespace tables
} // namespace osquery
