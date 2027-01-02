/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/core/flags.h>
#include <osquery/events/linux/syslog.h>
#include <osquery/tests/test_util.h>
#include <osquery/utils/scope_guard.h>

#include <boost/filesystem.hpp>
#include <boost/tokenizer.hpp>

#include <gtest/gtest.h>

#include <vector>

namespace fs = boost::filesystem;

namespace osquery {

DECLARE_bool(enable_syslog);
DECLARE_string(syslog_pipe_path);

class SyslogTests : public testing::Test {
 public:
  void SetUp() override {
    test_working_dir_ = fs::temp_directory_path() /
                        fs::unique_path("osquery.test_working_dir.%%%%.%%%%");
    fs::create_directories(test_working_dir_);
  }

  void TearDown() override {
    fs::remove_all(test_working_dir_);
  }

  std::vector<std::string> splitCsv(std::string line) {
    boost::tokenizer<RsyslogCsvSeparator> tokenizer(line);
    std::vector<std::string> result(tokenizer.begin(), tokenizer.end());
    return result;
  }

 protected:
  fs::path test_working_dir_;
};

TEST_F(SyslogTests, test_nonblockingfstream) {
  auto pipe_path = test_working_dir_ / "pipe";
  auto ret = mkfifo(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);
  ret = chmod(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);

  NonBlockingFStream nbfs(20);
  auto s = nbfs.openReadOnly(pipe_path.string());
  EXPECT_TRUE(s.ok());

  auto fd = open(pipe_path.string().c_str(), O_WRONLY | O_NONBLOCK);
  ASSERT_GT(fd, 0);

  std::string fill(19, 'A');
  fill.push_back('\n');
  auto bytes_written = write(fd, fill.data(), fill.size());
  ASSERT_EQ(20, bytes_written);

  std::string output;
  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(0, nbfs.offset());

  {
    std::string expected;
    std::copy(fill.begin(), fill.end() - 1, std::back_inserter(expected));
    EXPECT_EQ(expected, output);
  }

  fill = std::string(10, 'A');
  bytes_written = write(fd, fill.data(), fill.size());
  ASSERT_EQ(10, bytes_written);

  // We did not write a newline, the stream should buffer but not write.
  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(10, nbfs.offset());
  EXPECT_TRUE(output.empty());

  // Write another byte and a newline.
  fill = std::string(1, 'A');
  fill.push_back('\n');
  bytes_written = write(fd, fill.data(), fill.size());
  ASSERT_EQ(2, bytes_written);

  // Now the buffer should dequeue.
  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(0, nbfs.offset());

  {
    fill = std::string(11, 'A');
    fill.push_back('\n');
    std::string expected;
    std::copy(fill.begin(), fill.end() - 1, std::back_inserter(expected));
    EXPECT_EQ(expected, output);
  }

  // Nothing to read (failure)
  s = nbfs.getline(output);
  EXPECT_FALSE(s.ok());
  EXPECT_EQ(0, nbfs.offset());

  // Write too much
  fill = std::string(20, 'A');
  fill.push_back('\n');
  bytes_written = write(fd, fill.data(), fill.size());
  ASSERT_EQ(21, bytes_written);

  s = nbfs.getline(output);
  EXPECT_FALSE(s.ok());
  EXPECT_EQ(0, nbfs.offset());

  // The newline terminating the oversized record is consumed by the
  // discard: no (empty) line is surfaced for it.
  s = nbfs.getline(output);
  EXPECT_FALSE(s.ok());
  EXPECT_EQ(0, nbfs.offset());

  // Write multiple strings.
  fill = std::string(9, 'A');
  fill.push_back('\n');
  fill += std::string(9, 'A');
  fill.push_back('\n');

  bytes_written = write(fd, fill.data(), fill.size());
  ASSERT_EQ(20, bytes_written);

  // Read the first
  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(10, nbfs.offset());

  {
    std::string expected(9, 'A');
    EXPECT_EQ(expected, output);
  }

  // Read the second
  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(0, nbfs.offset());

  {
    std::string expected(9, 'A');
    EXPECT_EQ(expected, output);
  }

  // Write a short line followed by a longer one, so the remaining bytes
  // overlap the start of the buffer when they are shifted down.
  fill = "A\n";
  fill += std::string(15, 'B');
  fill.push_back('\n');

  bytes_written = write(fd, fill.data(), fill.size());
  ASSERT_EQ(18, bytes_written);

  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(16, nbfs.offset());
  EXPECT_EQ("A", output);

  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(0, nbfs.offset());
  EXPECT_EQ(std::string(15, 'B'), output);
}

TEST_F(SyslogTests, test_nonblockingfstream_oversized_discard) {
  auto pipe_path = test_working_dir_ / "pipe";
  auto ret = mkfifo(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);
  ret = chmod(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);

  NonBlockingFStream nbfs(20);
  auto s = nbfs.openReadOnly(pipe_path.string());
  EXPECT_TRUE(s.ok());

  auto fd = open(pipe_path.string().c_str(), O_WRONLY | O_NONBLOCK);
  ASSERT_GT(fd, 0);

  // A 30-byte record (plus newline) spanning several buffer fills, with a
  // valid-looking tail, followed by a complete valid record.
  std::string fill(30, 'O');
  fill.push_back('\n');
  fill += "OK\n";
  auto bytes_written = write(fd, fill.data(), fill.size());
  ASSERT_EQ(fill.size(), static_cast<size_t>(bytes_written));

  std::string output;

  // First fill: no newline, record dropped, discard state entered.
  s = nbfs.getline(output);
  EXPECT_FALSE(s.ok());
  EXPECT_TRUE(output.empty());

  // Second fill contains the terminating newline: the remainder of the
  // oversized record is skipped, and the valid-looking tail inside it is
  // not surfaced as a line.
  s = nbfs.getline(output);
  EXPECT_FALSE(s.ok());
  EXPECT_TRUE(output.empty());

  // The following complete record is read normally.
  s = nbfs.getline(output);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ("OK", output);
  EXPECT_EQ(0, nbfs.offset());

  close(fd);
}

TEST_F(SyslogTests, test_nonblockingfstream_reopen_resets_state) {
  auto pipe_path = test_working_dir_ / "pipe";
  auto ret = mkfifo(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);
  ret = chmod(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);

  NonBlockingFStream nbfs(20);
  std::string output;

  // Closing every descriptor of a FIFO discards its unread bytes, so each
  // reopen below starts from an empty pipe.
  auto reopen = [&](int& fd) {
    if (fd != -1) {
      close(fd);
    }
    nbfs.close();
    ASSERT_TRUE(nbfs.openReadOnly(pipe_path.string()).ok());
    fd = open(pipe_path.string().c_str(), O_WRONLY | O_NONBLOCK);
    ASSERT_GT(fd, 0);
  };

  auto write_string = [](int fd, const std::string& data) {
    auto bytes_written = write(fd, data.data(), data.size());
    ASSERT_EQ(data.size(), static_cast<size_t>(bytes_written));
  };

  int fd = -1;
  reopen(fd);

  // Close while discarding an unterminated oversized record.
  write_string(fd, std::string(30, 'O'));
  EXPECT_FALSE(nbfs.getline(output).ok());

  // The first record of the reopened stream is not taken for the remainder
  // of the dropped one.
  reopen(fd);
  write_string(fd, "OK\n");
  EXPECT_TRUE(nbfs.getline(output).ok());
  EXPECT_EQ("OK", output);

  // Close with an incomplete record buffered.
  write_string(fd, "PARTIAL");
  EXPECT_TRUE(nbfs.getline(output).ok());
  EXPECT_TRUE(output.empty());
  EXPECT_EQ(7, nbfs.offset());

  // The buffered bytes are not prepended to the next stream's first record.
  reopen(fd);
  EXPECT_EQ(0, nbfs.offset());
  write_string(fd, "NEXT\n");
  EXPECT_TRUE(nbfs.getline(output).ok());
  EXPECT_EQ("NEXT", output);

  close(fd);
}

TEST_F(SyslogTests, test_publisher_survives_oversized_records) {
  auto pipe_path = test_working_dir_ / "pipe";

  // Create the pipe up front: setUp() would create it with mode 0460,
  // which is meant for a root daemon with a syslog-group writer. The
  // unprivileged test user owns the pipe and would not be able to open
  // it O_RDWR.
  auto ret = mkfifo(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);
  ret = chmod(pipe_path.string().c_str(), 0660);
  ASSERT_EQ(ret, 0);

  const auto saved_enable_syslog = FLAGS_enable_syslog;
  const auto saved_syslog_pipe_path = FLAGS_syslog_pipe_path;
  auto restore_flags =
      scope_guard::create([saved_enable_syslog, saved_syslog_pipe_path]() {
        FLAGS_enable_syslog = saved_enable_syslog;
        FLAGS_syslog_pipe_path = saved_syslog_pipe_path;
      });

  FLAGS_enable_syslog = true;
  FLAGS_syslog_pipe_path = pipe_path.string();

  SyslogEventPublisher pub;
  auto s = pub.setUp();
  ASSERT_TRUE(s.ok());
  auto teardown = scope_guard::create([&pub]() { pub.tearDown(); });

  auto fd = open(pipe_path.string().c_str(), O_WRONLY | O_NONBLOCK);
  ASSERT_GT(fd, 0);

  // Each oversized record needs more than one run() call to be consumed.
  // More than ten consecutive oversized records must not be counted as parse
  // errors: the publisher's run loop must stay alive.
  //
  // The record is larger than the publisher's 2048-byte buffer but no larger
  // than PIPE_BUF (4096), so each nonblocking write is atomic even when the
  // kernel gives the pipe only one page.
  const std::string oversized(3000, 'O');
  for (size_t i = 0; i < 12; ++i) {
    auto bytes_written = write(fd, oversized.data(), oversized.size());
    ASSERT_EQ(oversized.size(), static_cast<size_t>(bytes_written));
    const char newline = '\n';
    ASSERT_EQ(1, write(fd, &newline, 1));

    for (size_t j = 0; j < 4; ++j) {
      s = pub.run();
      ASSERT_TRUE(s.ok()) << "publisher stopped after oversized record " << i;
    }
  }

  // A valid record after the oversized ones is still parsed (a parse error
  // here would also prove the publisher miscounted the oversized records).
  const std::string valid =
      R"("2016-03-22T21:17:01.701882+00:00","host","6","cron","CRON[1]:","message")";
  auto bytes_written = write(fd, valid.data(), valid.size());
  ASSERT_EQ(valid.size(), static_cast<size_t>(bytes_written));
  const char newline = '\n';
  ASSERT_EQ(1, write(fd, &newline, 1));

  s = pub.run();
  EXPECT_TRUE(s.ok());

  close(fd);
}

TEST_F(SyslogTests, test_populate_event_context) {
  std::string line =
      R"|("2016-03-22T21:17:01.701882+00:00","vagrant-ubuntu-trusty-64","6","cron","CRON[16538]:"," (root) CMD (   cd / && run-parts --report /etc/cron.hourly)")|";
  SyslogEventPublisher pub;
  auto ec = pub.createEventContext();
  Status status = pub.populateEventContext(line, ec);

  ASSERT_TRUE(status.ok());
  // Note: the time-parsing was removed to allow events to auto-assign.
  ASSERT_EQ(0U, ec->time);
  ASSERT_EQ("2016-03-22T21:17:01.701882+00:00", ec->fields.at("datetime"));
  ASSERT_EQ("vagrant-ubuntu-trusty-64", ec->fields.at("host"));
  ASSERT_EQ("6", ec->fields.at("severity"));
  ASSERT_EQ("cron", ec->fields.at("facility"));
  ASSERT_EQ("CRON[16538]", ec->fields.at("tag"));
  ASSERT_EQ("(root) CMD (   cd / && run-parts --report /etc/cron.hourly)",
            ec->fields.at("message"));

  // Too few fields

  std::string bad_line =
      R"("2016-03-22T21:17:01.701882+00:00","vagrant-ubuntu-trusty-64","6","cron",)";
  ec = pub.createEventContext();
  status = pub.populateEventContext(bad_line, ec);
  ASSERT_FALSE(status.ok());
  ASSERT_NE(std::string::npos, status.getMessage().find("fewer"));

  // Too many fields
  bad_line = R"("2016-03-22T21:17:01.701882+00:00","","6","","","","")";
  ec = pub.createEventContext();
  status = pub.populateEventContext(bad_line, ec);
  ASSERT_FALSE(status.ok());
  ASSERT_NE(std::string::npos, status.getMessage().find("more"));
}

TEST_F(SyslogTests, test_csv_separator) {
  ASSERT_EQ(std::vector<std::string>({"", "", "", "", ""}), splitCsv(",,,,"));
  ASSERT_EQ(std::vector<std::string>({" ", " ", " ", " ", " "}),
            splitCsv(" , , , , "));
  ASSERT_EQ(std::vector<std::string>({"foo", "bar", "baz"}),
            splitCsv("foo,bar,baz"));
  ASSERT_EQ(std::vector<std::string>({"foo", "bar", "baz"}),
            splitCsv("\"foo\",\"bar\",\"baz\""));
  ASSERT_EQ(std::vector<std::string>({",foo,", ",bar", "baz,"}),
            splitCsv("\",foo,\",\",bar\",\"baz,\""));
  ASSERT_EQ(std::vector<std::string>({",f\\oo,", ",ba\\'r", "baz\\,"}),
            splitCsv("\",f\\oo,\",\",ba\\'r\",\"baz\\,\""));
  ASSERT_EQ(std::vector<std::string>({"\",f\\o\"o,", "\",ba\\'r", "baz\\,\""}),
            splitCsv("\"\"\",f\\o\"\"o,\",\"\"\",ba\\'r\",\"baz\\,\"\"\""));
  ASSERT_EQ(std::vector<std::string>({"\",f\\ø\"o,", "\",bá\\'r", "baz\\,\""}),
            splitCsv("\"\"\",f\\ø\"\"o,\",\"\"\",bá\\'r\",\"baz\\,\"\"\""));
}
}
