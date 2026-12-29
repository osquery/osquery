/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <chrono>
#include <set>
#include <thread>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>

#include <osquery/config/config.h>
#include <osquery/core/flags.h>
#include <osquery/core/system.h>
#include <osquery/database/database.h>
#include <osquery/dispatcher/dispatcher.h>
#include <osquery/logger/logger.h>
#include <osquery/registry/registry_interface.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/utils/json/json.h>
#include <osquery/utils/system/time.h>
#include <plugins/config/parsers/decorators.h>
#include <plugins/logger/buffered.h>

using namespace testing;
namespace pt = boost::property_tree;

namespace osquery {

DECLARE_uint64(buffered_log_max);
DECLARE_uint64(buffered_log_max_batch_bytes);
DECLARE_uint64(buffered_log_max_age);
DECLARE_bool(decorations_top_level);

// Check that the string matches the StatusLogLine
MATCHER_P(MatchesStatus, expected, "") {
  pt::ptree actual;
  std::stringstream json_in(arg);
  try {
    pt::read_json(json_in, actual);
    return expected.severity == actual.get<int>("severity") &&
           expected.filename == actual.get<std::string>("filename") &&
           expected.line == actual.get<size_t>("line") &&
           expected.message == actual.get<std::string>("message");
  } catch (const std::exception& /* e */) {
    return false;
  }
}

class BufferedLogForwarderTests : public Test {
 protected:
  void SetUp() {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();
  }

 public:
  const std::chrono::milliseconds kLogPeriod = std::chrono::milliseconds(100);

  StatusLogLine makeStatusLogLine(StatusLogSeverity severity,
                                  const std::string& filename,
                                  int line,
                                  const std::string& message) {
    StatusLogLine log;
    log.severity = severity;
    log.filename = filename;
    log.line = line;
    log.message = message;
    return log;
  }
};

class MockBufferedLogForwarder : public BufferedLogForwarder {
 public:
  MockBufferedLogForwarder(
      const std::string& name = "mock",
      const std::chrono::duration<long, std::ratio<1, 1000>> log_period =
          kLogPeriod,
      size_t max_log_lines = kMaxLogLines)
      : BufferedLogForwarder(
            "MockBufferedLogForwarder", name, log_period, max_log_lines) {}

  bool interrupted() {
    // A small conditional to force-skip an interruption check, used in testing.
    if (!checked_) {
      checked_ = true;
      return false;
    } else {
      return BufferedLogForwarder::interrupted();
    }
  }

  MOCK_METHOD2(send,
               Status(std::vector<std::string>& log_data,
                      const std::string& log_type));
  FRIEND_TEST(BufferedLogForwarderTests, test_index);
  FRIEND_TEST(BufferedLogForwarderTests, test_basic);
  FRIEND_TEST(BufferedLogForwarderTests, test_retry);
  FRIEND_TEST(BufferedLogForwarderTests, test_multiple);
  FRIEND_TEST(BufferedLogForwarderTests, test_async);
  FRIEND_TEST(BufferedLogForwarderTests, test_split);
  FRIEND_TEST(BufferedLogForwarderTests, test_split_bytes);
  FRIEND_TEST(BufferedLogForwarderTests, test_purge);
  FRIEND_TEST(BufferedLogForwarderTests, test_purge_max);
  FRIEND_TEST(BufferedLogForwarderTests, test_purge_max_age);
  FRIEND_TEST(BufferedLogForwarderTests, test_backoff);
  FRIEND_TEST(BufferedLogForwarderTests, test_backoff_jitter);

 private:
  bool checked_{false};
};

class FakeLogForwarder : public BufferedLogForwarder {
 public:
  FakeLogForwarder(const std::string& name = "fake",
                   const std::chrono::duration<long, std::ratio<1, 1000>>
                       log_period = kLogPeriod,
                   size_t max_log_lines = kMaxLogLines)
      : BufferedLogForwarder(
            "FakeLogForwarder", name, log_period, max_log_lines) {}

  Status send(std::vector<std::string>& log_data, const std::string& log_type) {
    for (const auto& log_line : log_data) {
      logs.emplace_back(LogLine{log_type, log_line});
    }

    return Status::success();
  }

  struct LogLine {
    std::string log_type;
    std::string log_data;
  };

  std::vector<LogLine> logs;

  FRIEND_TEST(BufferedLogForwarderTests, test_status_log_standard_decorations);
  FRIEND_TEST(BufferedLogForwarderTests, test_status_log_custom_decorations);
  FRIEND_TEST(BufferedLogForwarderTests, test_status_log_query_context);
};

TEST_F(BufferedLogForwarderTests, test_index) {
  MockBufferedLogForwarder runner;
  if (!isPlatform(PlatformType::TYPE_WINDOWS)) {
    EXPECT_THAT(runner.genResultIndex(), ContainsRegex("mock_r_[0-9]+_1"));
    EXPECT_THAT(runner.genStatusIndex(), ContainsRegex("mock_s_[0-9]+_2"));
    EXPECT_THAT(runner.genResultIndex(), ContainsRegex("mock_r_[0-9]+_3"));
    EXPECT_THAT(runner.genStatusIndex(), ContainsRegex("mock_s_[0-9]+_4"));
  }

  EXPECT_TRUE(runner.isResultIndex(runner.genResultIndex()));
  EXPECT_FALSE(runner.isResultIndex(runner.genStatusIndex()));
  EXPECT_FALSE(runner.isResultIndex("foo"));

  EXPECT_TRUE(runner.isStatusIndex(runner.genStatusIndex()));
  EXPECT_FALSE(runner.isStatusIndex(runner.genResultIndex()));
  EXPECT_FALSE(runner.isStatusIndex("foo"));
}

TEST_F(BufferedLogForwarderTests, test_basic) {
  StrictMock<MockBufferedLogForwarder> runner;
  runner.logString("foo");

  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();
  // This call should not result in sending again
  runner.check();

  StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
  StatusLogLine log2 = makeStatusLogLine(O_ERROR, "bar", 30, "bar error");
  runner.logStatus({log1, log2});
  runner.logString("bar");
  runner.logString("baz");
  EXPECT_CALL(runner, send(ElementsAre("bar", "baz"), "result"))
      .WillOnce(Return(Status(0)));
  EXPECT_CALL(
      runner,
      send(ElementsAre(MatchesStatus(log1), MatchesStatus(log2)), "status"))
      .WillOnce(Return(Status(0)));
  runner.check();
  // This call should not result in sending again
  runner.check();
}

TEST_F(BufferedLogForwarderTests, test_retry) {
  StrictMock<MockBufferedLogForwarder> runner;
  runner.logString("foo");

  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check();

  // This call should try to send again because the first failed
  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check();

  StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
  StatusLogLine log2 = makeStatusLogLine(O_ERROR, "bar", 30, "bar error");
  runner.logStatus({log1});
  runner.logStatus({log2});
  runner.logString("bar");
  EXPECT_CALL(runner, send(ElementsAre("foo", "bar"), "result"))
      .WillOnce(Return(Status(0)));
  EXPECT_CALL(
      runner,
      send(ElementsAre(MatchesStatus(log1), MatchesStatus(log2)), "status"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check();

  EXPECT_CALL(
      runner,
      send(ElementsAre(MatchesStatus(log1), MatchesStatus(log2)), "status"))
      .WillOnce(Return(Status(0)));
  runner.check();

  // This call should not send again because the previous was successful
  runner.check();
}

TEST_F(BufferedLogForwarderTests, test_multiple) {
  // Test for the scenario in which multiple logger plugins are using the base
  // class and buffering to the backing store
  StrictMock<MockBufferedLogForwarder> runner1("mock1");
  StrictMock<MockBufferedLogForwarder> runner2("mock2");
  runner1.logString("foo");
  runner2.logString("bar");

  EXPECT_CALL(runner1, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner1.check();
  EXPECT_CALL(runner2, send(ElementsAre("bar"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner2.check();

  // This call should try to send again because the first failed
  EXPECT_CALL(runner1, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner1.check();
  EXPECT_CALL(runner2, send(ElementsAre("bar"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner2.check();

  StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
  StatusLogLine log2 = makeStatusLogLine(O_ERROR, "bar", 30, "bar error");
  runner1.logStatus({log1});
  runner2.logStatus({log2});
  runner1.logString("bar");
  EXPECT_CALL(runner1, send(ElementsAre("foo", "bar"), "result"))
      .WillOnce(Return(Status(0)));
  EXPECT_CALL(runner1, send(ElementsAre(MatchesStatus(log1)), "status"))
      .WillOnce(Return(Status(1, "fail")));
  runner1.check();

  EXPECT_CALL(runner2, send(ElementsAre("bar"), "result"))
      .WillOnce(Return(Status(0)));
  EXPECT_CALL(runner2, send(ElementsAre(MatchesStatus(log2)), "status"))
      .WillOnce(Return(Status(1, "fail")));
  runner2.check();

  // Should retry and succeed
  EXPECT_CALL(runner1, send(ElementsAre(MatchesStatus(log1)), "status"))
      .WillOnce(Return(Status(0)));
  runner1.check();
  EXPECT_CALL(runner2, send(ElementsAre(MatchesStatus(log2)), "status"))
      .WillOnce(Return(Status(0)));
  runner2.check();

  // This call should not send again because the previous was successful
  runner1.check();
  runner2.check();
}

TEST_F(BufferedLogForwarderTests, test_async) {
  auto runner = std::make_shared<StrictMock<MockBufferedLogForwarder>>(
      "mock", kLogPeriod);

  EXPECT_CALL(*runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(0)));
  runner->logString("foo");

  Dispatcher::addService(runner);
  // Yield to allow runner to do its work before interrupt.
  std::this_thread::sleep_for(std::chrono::microseconds(10));
  runner->interrupt();
  Dispatcher::joinServices();
}

// Verify that the max number of logs per send is respected
TEST_F(BufferedLogForwarderTests, test_split) {
  StrictMock<MockBufferedLogForwarder> runner("mock", kLogPeriod, 1);
  runner.logString("foo");
  runner.logString("bar");
  runner.logString("baz");

  // Expect that all three calls are sent separately
  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check();

  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  EXPECT_CALL(runner, send(ElementsAre("bar"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  EXPECT_CALL(runner, send(ElementsAre("baz"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  StrictMock<MockBufferedLogForwarder> runner2("mock", kLogPeriod, 2);
  runner2.logString("foo");
  runner2.logString("bar");
  runner2.logString("baz");

  // Expect that the first two are sent together
  EXPECT_CALL(runner2, send(ElementsAre("foo", "bar"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner2.check();

  EXPECT_CALL(runner2, send(ElementsAre("foo", "bar"), "result"))
      .WillOnce(Return(Status(0)));
  runner2.check();

  // Then the last when the first two are successful
  EXPECT_CALL(runner2, send(ElementsAre("baz"), "result"))
      .WillOnce(Return(Status(0)));
  runner2.check();
}

// Verify that the max number of bytes per send is respected
TEST_F(BufferedLogForwarderTests, test_split_bytes) {
  const auto max_batch_bytes = FLAGS_buffered_log_max_batch_bytes;

  // Two 3-byte lines fit within 7 bytes, a third does not.
  FLAGS_buffered_log_max_batch_bytes = 7;
  StrictMock<MockBufferedLogForwarder> runner;
  runner.logString("foo");
  runner.logString("bar");
  runner.logString("baz");

  EXPECT_CALL(runner, send(ElementsAre("foo", "bar"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check();

  // A failed batch is retried, and the remaining line is sent after it.
  EXPECT_CALL(runner, send(ElementsAre("foo", "bar"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  EXPECT_CALL(runner, send(ElementsAre("baz"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();
  runner.check();

  // A line larger than the limit is still sent, on its own. Statuses have
  // their own batch.
  FLAGS_buffered_log_max_batch_bytes = 2;
  runner.logString("foo");
  runner.logString("bar");
  StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
  runner.logStatus({log1});

  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(0)));
  EXPECT_CALL(runner, send(ElementsAre(MatchesStatus(log1)), "status"))
      .WillOnce(Return(Status(0)));
  runner.check();

  EXPECT_CALL(runner, send(ElementsAre("bar"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();
  runner.check();

  FLAGS_buffered_log_max_batch_bytes = max_batch_bytes;
}

// Test the purge() function independently of check()
TEST_F(BufferedLogForwarderTests, test_purge) {
  FLAGS_buffered_log_max = 3;
  StrictMock<MockBufferedLogForwarder> runner("mock", kLogPeriod, 100);
  uint64_t time = getUnixTime();
  for (uint64_t i = 0; i < 10; ++i) {
    runner.logString(std::to_string(i), time);
    StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
    StatusLogLine log2 = makeStatusLogLine(O_ERROR, "bar", 30, "bar error");
    runner.logStatus({log1, log2}, time);
    ++time;
  }
  runner.logString("foo", time);
  runner.purge();
  runner.logString("bar", time);
  runner.purge();
  runner.logString("baz", time);
  runner.purge();
  runner.purge();

  EXPECT_CALL(runner, send(ElementsAre("foo", "bar", "baz"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  runner.check();
}

// Verify that the max number of buffered logs is respected, and oldest logs
// are purged first
TEST_F(BufferedLogForwarderTests, test_purge_max) {
  FLAGS_buffered_log_max = 2;

  StrictMock<MockBufferedLogForwarder> runner("mock", kLogPeriod, 5);
  StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
  StatusLogLine log2 = makeStatusLogLine(O_ERROR, "bar", 30, "bar error");
  uint64_t time = getUnixTime();

  runner.logString("foo", time);
  runner.logStatus({log1}, time);
  ++time;
  runner.logString("bar", time);
  ++time;
  runner.logStatus({log2}, time);
  runner.logString("baz", time);

  EXPECT_CALL(runner, send(ElementsAre("foo", "bar", "baz"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  EXPECT_CALL(
      runner,
      send(ElementsAre(MatchesStatus(log1), MatchesStatus(log2)), "status"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check();

  EXPECT_CALL(runner, send(ElementsAre("baz"), "result"))
      .WillOnce(Return(Status(0)));
  EXPECT_CALL(runner, send(ElementsAre(MatchesStatus(log2)), "status"))
      .WillOnce(Return(Status(0)));
  runner.check();

  ++time;
  runner.logString("1", time);
  runner.logString("2", time);
  runner.logString("3", time);

  EXPECT_CALL(runner, send(ElementsAre("1", "2", "3"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  runner.check();
}

// Verify that logs older than the max age are dropped instead of sent
TEST_F(BufferedLogForwarderTests, test_purge_max_age) {
  const auto max = FLAGS_buffered_log_max;
  const auto max_age = FLAGS_buffered_log_max_age;
  FLAGS_buffered_log_max = 2;
  FLAGS_buffered_log_max_age = 0;

  StrictMock<MockBufferedLogForwarder> runner;
  StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
  uint64_t time = getUnixTime();

  // Off by default.
  runner.logString("old", time - 200);
  EXPECT_CALL(runner, send(ElementsAre("old"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  FLAGS_buffered_log_max_age = 100;
  runner.logString("fresh", time);
  std::vector<std::string> indexes;
  scanDatabaseKeys(kLogs, indexes, runner.index_name_, 0);
  EXPECT_FALSE(runner.purgeExpired(indexes));
  EXPECT_CALL(runner, send(ElementsAre("fresh"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  runner.logString("old", time - 200);
  runner.logStatus({log1}, time - 200);
  runner.logString("new1", time);
  runner.logString("new2", time);
  // Times are not zero padded, so this key sorts after the new ones.
  runner.logString("y2k", 946684800);
  // A key without a time is left alone.
  setDatabaseValue(kLogs, "mock_r_.odd_1", "odd");

  EXPECT_CALL(runner, send(ElementsAre("odd", "new1", "new2"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check();

  // If the count still had the dropped logs, purge() would drop "new1" here.
  EXPECT_CALL(runner, send(ElementsAre("odd", "new1", "new2"), "result"))
      .WillOnce(Return(Status(0)));
  runner.check();

  runner.check();

  // More expired logs than one batch are all dropped in one check, even behind
  // a key without a time.
  StrictMock<MockBufferedLogForwarder> small("mock", kLogPeriod, 2);
  setDatabaseValue(kLogs, "mock_r_.odd_2", "odd");
  for (int i = 0; i < 5; i++) {
    small.logString("old", time - 200);
  }
  small.logString("new", time);
  EXPECT_CALL(small, send(ElementsAre("odd", "new"), "result"))
      .WillOnce(Return(Status(0)));
  small.check();

  FLAGS_buffered_log_max = max;
  FLAGS_buffered_log_max_age = max_age;
}

TEST_F(BufferedLogForwarderTests, test_status_log_standard_decorations) {
  FakeLogForwarder forwarder;

  std::string calendar_time = osquery::getAsciiTime();
  std::uint64_t time = osquery::getUnixTime();
  std::string host_identifier = "test_id";
  std::string filename = "foo";
  std::string message = "foo status";
  StatusLogSeverity severity = O_INFO;

  StatusLogLine log{
      severity, filename, 0, message, calendar_time, time, host_identifier};

  // Log a status line
  auto status = forwarder.logStatus({log});
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Log a second status line
  log.line = 1;
  status = forwarder.logStatus({log});
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Cause the logs to be sent
  forwarder.check();

  ASSERT_TRUE(!forwarder.logs.empty());

  std::uint64_t line = 0;
  for (const auto& log : forwarder.logs) {
    EXPECT_EQ(log.log_type, "status");

    JSON doc;
    status = doc.fromString(log.log_data);

    ASSERT_TRUE(status.ok()) << status.getMessage();

    const auto& json_doc = doc.doc();
    auto member_it = json_doc.FindMember("hostIdentifier");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), host_identifier);

    member_it = json_doc.FindMember("calendarTime");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), calendar_time);

    member_it = json_doc.FindMember("unixTime");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsUint64());
    EXPECT_EQ(member_it->value.GetUint64(), time);

    member_it = json_doc.FindMember("severity");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsInt());
    EXPECT_EQ(member_it->value.GetInt(), severity);

    member_it = json_doc.FindMember("filename");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), filename);

    member_it = json_doc.FindMember("line");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsInt64());
    EXPECT_EQ(member_it->value.GetInt64(), line);

    member_it = json_doc.FindMember("message");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), message);

    member_it = json_doc.FindMember("version");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), kVersion);

    ++line;
  }
}

TEST_F(BufferedLogForwarderTests, test_status_log_query_context) {
  FakeLogForwarder forwarder;

  StatusLogLine log{O_WARNING, "foo", 0, "outside a query", "", 0, "test_id"};
  StatusLogLine query_log = log;
  query_log.message = "inside a query";
  query_log.query_name = "pack_test_query";
  query_log.query_trigger = kQueryTriggerScheduled;

  auto status = forwarder.logStatus({log, query_log});
  ASSERT_TRUE(status.ok()) << status.getMessage();
  forwarder.check();
  ASSERT_EQ(forwarder.logs.size(), 2U);

  // Status lines emitted outside of a query have no query fields.
  JSON doc;
  status = doc.fromString(forwarder.logs[0].log_data);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  EXPECT_FALSE(doc.doc().HasMember("queryName"));
  EXPECT_FALSE(doc.doc().HasMember("queryTrigger"));

  status = doc.fromString(forwarder.logs[1].log_data);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  ASSERT_TRUE(doc.doc().HasMember("queryName"));
  EXPECT_EQ(std::string(doc.doc()["queryName"].GetString()), "pack_test_query");
  ASSERT_TRUE(doc.doc().HasMember("queryTrigger"));
  EXPECT_EQ(std::string(doc.doc()["queryTrigger"].GetString()),
            kQueryTriggerScheduled);
}

TEST_F(BufferedLogForwarderTests, test_status_log_custom_decorations) {
  FakeLogForwarder forwarder;

  std::string calendar_time = osquery::getAsciiTime();
  std::uint64_t time = osquery::getUnixTime();
  std::string host_identifier = "test_id";
  std::string filename = "foo";
  std::string message = "foo status";
  StatusLogSeverity severity = O_INFO;

  StatusLogLine log{
      severity, filename, 0, message, calendar_time, time, host_identifier};

  Config::get().reset();
  auto status =
      Config::get().update({{"decorators",
                             "{\"decorators\":{\"load\": [ \"SELECT "
                             "'custom1' as custom_decorator1\", \"SELECT "
                             "'custom2' as custom_decorator2\" ] } }"}});

  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Log a status line
  status = forwarder.logStatus({log});
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Log a second status line
  status = forwarder.logStatus({log});
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Cause the logs to be sent
  forwarder.check();

  ASSERT_TRUE(!forwarder.logs.empty());

  for (const auto& log : forwarder.logs) {
    JSON json;
    status = json.fromString(log.log_data);
    ASSERT_TRUE(status.ok()) << status.getMessage();

    const auto& json_doc = json.doc();

    auto member_it = json_doc.FindMember("decorations");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsObject());

    const auto& decorations = member_it->value.GetObject();
    ASSERT_TRUE(decorations.MemberCount() > 0);

    member_it = decorations.FindMember("custom_decorator1");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), std::string{"custom1"});

    member_it = decorations.FindMember("custom_decorator2");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), std::string{"custom2"});
  }

  forwarder.logs.clear();

  // Test logging with the decorations moved to the root
  FLAGS_decorations_top_level = true;

  // Log a status line
  status = forwarder.logStatus({log});
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Log a second status line
  log.line = 1;
  status = forwarder.logStatus({log});
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Cause the logs to be sent
  forwarder.check();

  ASSERT_TRUE(!forwarder.logs.empty());

  std::uint64_t line = 0;
  for (const auto& log : forwarder.logs) {
    JSON doc;
    status = doc.fromString(log.log_data);

    ASSERT_TRUE(status.ok()) << status.getMessage();

    const auto& json_doc = doc.doc();

    // Double check that the usual decorations are still there
    auto member_it = json_doc.FindMember("hostIdentifier");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), host_identifier);

    member_it = json_doc.FindMember("calendarTime");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), calendar_time);

    member_it = json_doc.FindMember("unixTime");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsUint64());
    EXPECT_EQ(member_it->value.GetUint64(), time);

    member_it = json_doc.FindMember("severity");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsInt());
    EXPECT_EQ(member_it->value.GetInt(), severity);

    member_it = json_doc.FindMember("filename");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), filename);

    member_it = json_doc.FindMember("line");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsInt64());
    EXPECT_EQ(member_it->value.GetInt64(), line);

    member_it = json_doc.FindMember("message");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), message);

    member_it = json_doc.FindMember("version");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), kVersion);

    // Check that we have the top level decorations
    member_it = json_doc.FindMember("custom_decorator1");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), std::string{"custom1"});

    member_it = json_doc.FindMember("custom_decorator2");
    ASSERT_NE(member_it, json_doc.MemberEnd());
    ASSERT_TRUE(member_it->value.IsString());
    EXPECT_EQ(member_it->value.GetString(), std::string{"custom2"});

    // Also verify that we are not still creating the decorations key
    member_it = json_doc.FindMember("decorations");
    EXPECT_TRUE(member_it == json_doc.MemberEnd());

    ++line;
  }
}

TEST_F(BufferedLogForwarderTests, test_backoff) {
  StrictMock<MockBufferedLogForwarder> runner;
  runner.max_backoff_period_ = runner.log_period_ * 5;
  runner.logString("foo");
  StatusLogLine log1 = makeStatusLogLine(O_INFO, "foo", 1, "foo status");
  runner.logStatus({log1});

  // Backoff waits a random 50-100% of the exponential period.
  auto expectJittered = [](std::chrono::seconds period,
                           std::chrono::seconds full) {
    EXPECT_GE(period, full - full / 2);
    EXPECT_LE(period, full);
  };

  // Fail to send.
  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  EXPECT_CALL(runner, send(ElementsAre(MatchesStatus(log1)), "status"))
      .WillOnce(Return(Status(1)));
  runner.check();
  ASSERT_EQ(runner.results_backoff_, 1);
  ASSERT_EQ(runner.statuses_backoff_, 1);
  expectJittered(runner.results_backoff_period_, runner.log_period_);
  expectJittered(runner.statuses_backoff_period_, runner.log_period_);

  // Don't send anything.
  auto results_period = runner.results_backoff_period_;
  auto statuses_period = runner.statuses_backoff_period_;
  runner.check(false, false);
  ASSERT_EQ(runner.results_backoff_, 1);
  ASSERT_EQ(runner.statuses_backoff_, 1);
  ASSERT_EQ(runner.results_backoff_period_, results_period);
  ASSERT_EQ(runner.statuses_backoff_period_, statuses_period);

  // Allow time to tick one period.
  runner.backoffTick();
  ASSERT_EQ(runner.results_backoff_, 1);
  ASSERT_EQ(runner.statuses_backoff_, 1);
  ASSERT_LE(runner.results_backoff_period_, std::chrono::seconds::zero());
  ASSERT_LE(runner.statuses_backoff_period_, std::chrono::seconds::zero());

  // Only send results.
  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  runner.check(true, false);
  ASSERT_EQ(runner.results_backoff_, 2);
  ASSERT_EQ(runner.statuses_backoff_, 1);
  expectJittered(runner.results_backoff_period_, runner.log_period_ * 4);
  ASSERT_LE(runner.statuses_backoff_period_, std::chrono::seconds::zero());

  // Only send statuses.
  results_period = runner.results_backoff_period_;
  EXPECT_CALL(runner, send(ElementsAre(MatchesStatus(log1)), "status"))
      .WillOnce(Return(Status(1)));
  runner.check(false, true);
  ASSERT_EQ(runner.results_backoff_, 2);
  ASSERT_EQ(runner.statuses_backoff_, 2);
  ASSERT_EQ(runner.results_backoff_period_, results_period);
  expectJittered(runner.statuses_backoff_period_, runner.log_period_ * 4);

  // Fail to send again, hitting the max backoff.
  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(1, "fail")));
  EXPECT_CALL(runner, send(ElementsAre(MatchesStatus(log1)), "status"))
      .WillOnce(Return(Status(1)));
  runner.check();
  ASSERT_EQ(runner.results_backoff_, 2);
  expectJittered(runner.results_backoff_period_, runner.max_backoff_period_);
  ASSERT_EQ(runner.statuses_backoff_, 2);
  expectJittered(runner.statuses_backoff_period_, runner.max_backoff_period_);

  // Allow send() to succeed.
  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillOnce(Return(Status(0, "OK")));
  EXPECT_CALL(runner, send(ElementsAre(MatchesStatus(log1)), "status"))
      .WillOnce(Return(Status(0)));
  runner.check();
  ASSERT_EQ(runner.results_backoff_, 0);
  ASSERT_EQ(runner.results_backoff_period_, std::chrono::seconds::zero());
  ASSERT_EQ(runner.statuses_backoff_, 0);
  ASSERT_EQ(runner.statuses_backoff_period_, std::chrono::seconds::zero());

  // Test clearing backoff via config.
  runner.results_backoff_ = 1;
  runner.statuses_backoff_ = 1;
  runner.results_backoff_period_ = std::chrono::seconds(1);
  runner.statuses_backoff_period_ = std::chrono::seconds(1);
  runner.max_backoff_period_ = std::chrono::seconds::zero();
  runner.backoffTick();
  ASSERT_EQ(runner.results_backoff_, 0);
  ASSERT_EQ(runner.results_backoff_period_, std::chrono::seconds::zero());
  ASSERT_EQ(runner.statuses_backoff_, 0);
  ASSERT_EQ(runner.statuses_backoff_period_, std::chrono::seconds::zero());

  // Test letting backoff duration period attempt to go negative,
  // which should be impossible based on std::chrono library implementation.
  runner.results_backoff_period_ = std::chrono::seconds(1);
  runner.log_period_ = std::chrono::seconds(2);
  runner.backoffTick();
  ASSERT_TRUE(runner.results_backoff_period_ <= std::chrono::seconds::zero());
}

TEST_F(BufferedLogForwarderTests, test_backoff_jitter) {
  StrictMock<MockBufferedLogForwarder> runner;
  runner.max_backoff_period_ = runner.log_period_ * 5;
  runner.logString("foo");
  EXPECT_CALL(runner, send(ElementsAre("foo"), "result"))
      .WillRepeatedly(Return(Status(1, "fail")));

  // The wait after the same number of failures should vary, so nodes that
  // started failing together don't retry together.
  std::set<std::chrono::seconds::rep> periods;
  for (int i = 0; i < 20; i++) {
    runner.results_backoff_ = 1;
    runner.check(true, false);
    ASSERT_EQ(runner.results_backoff_, 2);
    ASSERT_GE(runner.results_backoff_period_, runner.log_period_ * 2);
    ASSERT_LE(runner.results_backoff_period_, runner.log_period_ * 4);
    periods.insert(runner.results_backoff_period_.count());
  }
  EXPECT_GT(periods.size(), 1U);
}
} // namespace osquery
