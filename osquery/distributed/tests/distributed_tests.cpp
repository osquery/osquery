/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <iostream>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <osquery/core/core.h>
#include <osquery/database/database.h>
#include <osquery/distributed/distributed.h>
#include <osquery/registry/registry_factory.h>
#include <osquery/remote/enroll/enroll.h>
#include <osquery/sql/sql.h>

#include "osquery/remote/tests/test_utils.h"
#include "osquery/sql/sqlite_util.h"
#include <osquery/utils/conversions/tryto.h>
#include <osquery/utils/json/json.h>
#include <osquery/utils/status/status.h>
#include <osquery/utils/system/time.h>

namespace osquery {

DECLARE_string(distributed_tls_read_endpoint);
DECLARE_string(distributed_tls_write_endpoint);
DECLARE_uint64(distributed_results_max_bytes);

class DistributedTests : public testing::Test {
 protected:
  void SetUp() override {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();
  }

 protected:
  void TearDown() override {
    if (server_started_) {
      TLSServerRunner::stop();
      TLSServerRunner::unsetClientConfig();
      clearNodeKey();

      Flag::updateValue("distributed_tls_read_endpoint",
                        distributed_tls_read_endpoint_);
      Flag::updateValue("distributed_tls_write_endpoint",
                        distributed_tls_write_endpoint_);
    }
  }

  bool startServer() {
    if (!TLSServerRunner::start()) {
      return false;
    }

    TLSServerRunner::setClientConfig();
    clearNodeKey();

    distributed_tls_read_endpoint_ =
        Flag::getValue("distributed_tls_read_endpoint");
    Flag::updateValue("distributed_tls_read_endpoint", "/distributed_read");

    distributed_tls_write_endpoint_ =
        Flag::getValue("distributed_tls_write_endpoint");
    Flag::updateValue("distributed_tls_write_endpoint", "/distributed_write");

    Registry::get().setActive("distributed", "tls");
    server_started_ = true;
    return true;
  }

 protected:
  std::string distributed_tls_read_endpoint_;
  std::string distributed_tls_write_endpoint_;

 private:
  bool server_started_{false};
};

TEST_F(DistributedTests, test_serialize_distributed_query_request) {
  DistributedQueryRequest r;
  r.query = "foo";
  r.id = "bar";

  auto doc = JSON::newObject();
  auto s = serializeDistributedQueryRequest(r, doc, doc.doc());
  EXPECT_TRUE(s.ok());
  EXPECT_TRUE(doc.doc().HasMember("query") && doc.doc()["query"].IsString());
  EXPECT_TRUE(doc.doc().HasMember("id") && doc.doc()["id"].IsString());
  if (doc.doc().HasMember("query")) {
    EXPECT_EQ(std::string(doc.doc()["query"].GetString()), "foo");
  }
  if (doc.doc().HasMember("id")) {
    EXPECT_EQ(std::string(doc.doc()["id"].GetString()), "bar");
  }
}

TEST_F(DistributedTests, test_deserialize_distributed_query_request) {
  auto doc = JSON::newObject();
  doc.addRef("query", "foo");
  doc.addRef("id", "bar");

  DistributedQueryRequest r;
  auto s = deserializeDistributedQueryRequest(doc.doc(), r);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(r.query, "foo");
  EXPECT_EQ(r.id, "bar");
}

TEST_F(DistributedTests, test_deserialize_distributed_query_request_json) {
  std::string json = "{\"query\": \"foo\", \"id\": \"bar\"}";

  DistributedQueryRequest r;
  auto s = deserializeDistributedQueryRequestJSON(json, r);
  EXPECT_TRUE(s.ok());
  EXPECT_EQ(r.query, "foo");
  EXPECT_EQ(r.id, "bar");
}

TEST_F(DistributedTests, test_serialize_distributed_query_result) {
  DistributedQueryResult r;
  r.request.query = "foo";
  r.request.id = "bar";

  Row r1;
  r1["foo"] = "bar";
  r.results = {r1};
  r.columns = {"foo"};

  //  rapidjson::Document d(rapidjson::kObjectType);
  auto doc = JSON::newObject();
  auto s = serializeDistributedQueryResult(r, doc, doc.doc());
  EXPECT_TRUE(s.ok());
  //  EXPECT_TRUE(doc.doc().IsObject());
  EXPECT_EQ(doc.doc()["request"]["query"], "foo");
  EXPECT_EQ(doc.doc()["request"]["id"], "bar");
  EXPECT_TRUE(doc.doc()["results"].IsArray());
  for (const auto& q : doc.doc()["results"].GetArray()) {
    for (const auto& row : q.GetObject()) {
      EXPECT_EQ(row.name, "foo");
      EXPECT_EQ(q[row.name], "bar");
    }
  }
}

TEST_F(DistributedTests, test_deserialize_distributed_query_result) {
  auto doc = JSON::newObject();
  auto request_obj = doc.getObject();
  doc.addRef("query", "bar", request_obj);
  doc.addRef("id", "foo", request_obj);

  auto row_obj = doc.getObject();
  doc.addRef("foo", "bar", row_obj);

  auto results_arr = doc.getArray();
  doc.pushCopy(row_obj, results_arr);
  doc.addCopy("request", request_obj);
  doc.addCopy("results", results_arr);

  DistributedQueryResult r;
  auto s = deserializeDistributedQueryResult(doc.doc(), r);
  EXPECT_EQ(r.request.id, "foo");
  EXPECT_EQ(r.request.query, "bar");
  EXPECT_EQ(r.results[0]["foo"], "bar");
}

TEST_F(DistributedTests, test_deserialize_distributed_query_result_json) {
  auto json =
      "{"
      "  \"request\": {"
      "    \"id\": \"foo\","
      "    \"query\": \"bar\""
      "  },"
      "  \"results\": ["
      "    {"
      "      \"foo\": \"bar\""
      "    }"
      "  ]"
      "}";

  DistributedQueryResult r;
  auto s = deserializeDistributedQueryResultJSON(json, r);
  ASSERT_TRUE(s.ok());
  EXPECT_EQ(r.request.id, "foo");
  EXPECT_EQ(r.request.query, "bar");
  ASSERT_EQ(r.results.size(), 1_sz);
  EXPECT_EQ(r.results[0]["foo"], "bar");
}

TEST_F(DistributedTests, test_workflow) {
  ASSERT_TRUE(startServer());

  auto dist = Distributed();
  auto s = dist.pullUpdates();
  ASSERT_TRUE(s.ok()) << s.getMessage();
  EXPECT_EQ(s.getMessage(), "OK");

  auto queries = dist.getPendingQueries();

  EXPECT_EQ(queries.size(), 2U);
  EXPECT_EQ(dist.results_.size(), 0U);
  s = dist.runQueries();
  ASSERT_TRUE(s.ok()) << s.getMessage();
  EXPECT_EQ(s.getMessage(), "OK");

  queries = dist.getPendingQueries();
  EXPECT_EQ(queries.size(), 0U);
  EXPECT_EQ(dist.results_.size(), 0U);
}

TEST_F(DistributedTests, test_check_and_set_as_running) {
  auto dist = Distributed();

  const auto denylistedQuery = "SELECT * FROM system_info;";
  const auto denylisted = dist.checkAndSetAsRunning(denylistedQuery);
  ASSERT_FALSE(denylisted);

  const auto denylistedQueryKey = hashQuery(denylistedQuery);

  std::string ts1;
  auto status =
      getDatabaseValue(kDistributedRunningQueries, denylistedQueryKey, ts1);
  ASSERT_TRUE(status.ok());
  ASSERT_FALSE(ts1.empty());

  const auto denylisted2 = dist.checkAndSetAsRunning(denylistedQuery);
  ASSERT_TRUE(denylisted2);

  std::string ts2;
  status =
      getDatabaseValue(kDistributedRunningQueries, denylistedQueryKey, ts2);
  ASSERT_TRUE(status.ok());
  ASSERT_EQ(ts1, ts2);

  // Change timestamp of the denylisted query so that it's now expired.
  status =
      setDatabaseValue(kDistributedRunningQueries,
                       denylistedQueryKey,
                       std::to_string(getUnixTime() - denylistDuration() - 60));
  ASSERT_TRUE(status.ok()) << status.getMessage();

  const auto denylisted3 = dist.checkAndSetAsRunning(denylistedQuery);
  ASSERT_FALSE(denylisted3);

  // Cleanup should cleanup the expired query.
  status = dist.cleanupExpiredRunningQueries();
  ASSERT_TRUE(status.ok()) << status.getMessage();

  std::string ts3;
  status =
      getDatabaseValue(kDistributedRunningQueries, denylistedQueryKey, ts3);
  ASSERT_FALSE(status.ok()); // NotFound
  ASSERT_TRUE(ts3.empty());
}

namespace {

/// A distributed plugin whose writes always fail.
class FailingWriteDistributedPlugin : public DistributedPlugin {
 public:
  Status getQueries(std::string& json) override {
    json = "{}";
    return Status::success();
  }

  Status writeResults(const std::string& json) override {
    return Status::failure("write failed");
  }
};

/// Make the distributed plugin whose writes always fail the active one.
Status activateFailingWritePlugin() {
  auto& rf = RegistryFactory::get();
  if (!rf.exists("distributed", "failing_write")) {
    rf.registry("distributed")
        ->add("failing_write",
              std::make_shared<FailingWriteDistributedPlugin>());
  }
  return rf.setActive("distributed", "failing_write");
}

DistributedQueryResult makeResult(const std::string& id,
                                  const std::string& value = "") {
  DistributedQueryRequest request;
  request.id = id;
  request.query = "SELECT 1";
  return DistributedQueryResult(
      request,
      {{{"value", value.empty() ? std::string(100, 'x') : value}}},
      {"value"},
      Status(),
      "");
}

} // namespace

// Results that fail to write are kept for the next flush, unless they have
// grown beyond distributed_results_max_bytes.
TEST_F(DistributedTests, test_failed_results_kept_up_to_max_bytes) {
  ASSERT_TRUE(activateFailingWritePlugin().ok());
  const auto max_bytes = FLAGS_distributed_results_max_bytes;

  auto dist = Distributed();
  dist.addResult(makeResult("q1"));
  dist.addResult(makeResult("q2"));

  // Under the limit, the results are kept to retry.
  FLAGS_distributed_results_max_bytes = 1024 * 1024;
  EXPECT_FALSE(dist.flushCompleted().ok());
  EXPECT_EQ(dist.results_.size(), 2U);

  // A new result is retried along with the kept ones.
  dist.addResult(makeResult("q3"));
  EXPECT_FALSE(dist.flushCompleted().ok());
  EXPECT_EQ(dist.results_.size(), 3U);

  // Over the limit, they are dropped.
  FLAGS_distributed_results_max_bytes = 100;
  EXPECT_FALSE(dist.flushCompleted().ok());
  EXPECT_EQ(dist.results_.size(), 0U);

  // With no limit, they are always kept.
  dist.addResult(makeResult("q4"));
  FLAGS_distributed_results_max_bytes = 0;
  EXPECT_FALSE(dist.flushCompleted().ok());
  EXPECT_EQ(dist.results_.size(), 1U);

  // The plugin is left active: re-activating the tls plugin would try to
  // enroll. Tests that use a distributed plugin activate it themselves.
  FLAGS_distributed_results_max_bytes = max_bytes;
}

// A server may reissue a query ID while writes keep failing. Only the latest
// result for an ID is written, so it replaces the kept one; otherwise kept
// results would grow without the serialized size ever reaching the limit.
TEST_F(DistributedTests, test_failed_results_replaced_by_same_id) {
  ASSERT_TRUE(activateFailingWritePlugin().ok());

  auto dist = Distributed();
  dist.addResult(makeResult("q1"));
  for (size_t i = 0; i < 10; ++i) {
    dist.addResult(makeResult("q2", "run " + std::to_string(i)));
    EXPECT_FALSE(dist.flushCompleted().ok());
  }

  ASSERT_EQ(dist.results_.size(), 2U);
  EXPECT_EQ(dist.results_[0].request.id, "q1");
  EXPECT_EQ(dist.results_[1].request.id, "q2");
  EXPECT_EQ(dist.results_[1].results[0].at("value"), "run 9");
}

class DistributedMock : public Distributed {
 public:
  DistributedMock() : Distributed() {}
  MOCK_METHOD0(flushCompleted, Status());
};

TEST_F(DistributedTests, test_run_queries_with_denylisted_query) {
  auto dist = DistributedMock();
  // flushCompleted is mocked to avoid sending results in
  // Distributed.runQueries.
  EXPECT_CALL(dist, flushCompleted).Times(2);

  // Simulate a denylisted query by manually marking it as running.
  const auto denylistedQuery = "SELECT * FROM osquery_info;";
  const auto denylisted = dist.checkAndSetAsRunning(denylistedQuery);
  ASSERT_FALSE(denylisted);

  const auto denylistedQueryKey = hashQuery(denylistedQuery);

  const std::string work = R"json(
{
  "queries": {
    "q1": "SELECT * FROM osquery_info;",
    "q2": "SELECT * FROM osquery_info WHERE CAST(split(version, '.', 0) as integer) >= 5"
  }
}
)json";
  auto status = dist.acceptWork(work);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  status = dist.runQueries();
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Query q1 is denylisted, only query q2 ran.
  ASSERT_EQ(dist.results_.size(), 2);
  auto q1Idx = 0, q2Idx = 1;
  if (dist.results_[0].request.id.compare("q2") == 0) {
    q1Idx = 1;
    q2Idx = 0;
  }
  EXPECT_FALSE(dist.results_[q1Idx].status.ok());
  EXPECT_TRUE(dist.results_[q1Idx].results.empty());
  EXPECT_EQ(dist.results_[q1Idx].status.getMessage(), "Denylisted");
  EXPECT_EQ(dist.results_[q1Idx].message, "distributed query is denylisted");
  EXPECT_TRUE(dist.results_[q2Idx].status.ok());
  EXPECT_FALSE(dist.results_[q2Idx].results.empty());

  // Manually clear results.
  dist.results_.clear();

  // Cleanup should not yet cleanup the denylisted query.
  status = dist.cleanupExpiredRunningQueries();
  ASSERT_TRUE(status.ok()) << status.getMessage();
  std::string ts;
  status = getDatabaseValue(kDistributedRunningQueries, denylistedQueryKey, ts);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  ASSERT_FALSE(ts.empty());

  // Change timestamp of the denylisted query so that it's now expired.
  status =
      setDatabaseValue(kDistributedRunningQueries,
                       denylistedQueryKey,
                       std::to_string(getUnixTime() - denylistDuration() - 60));
  ASSERT_TRUE(status.ok()) << status.getMessage();

  // Query q1 should not by denylisted anymore.
  auto s = dist.acceptWork(work);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  status = dist.runQueries();
  ASSERT_TRUE(status.ok()) << status.getMessage();
  ASSERT_EQ(dist.results_.size(), 2);
  EXPECT_TRUE(dist.results_[0].status.ok());
  EXPECT_TRUE(dist.results_[0].request.id == "q1" ||
              dist.results_[0].request.id == "q2");
  EXPECT_TRUE(dist.results_[1].status.ok());
  EXPECT_TRUE(dist.results_[1].request.id == "q1" ||
              dist.results_[1].request.id == "q2");

  // Query q1 should not be marked as denylisted anymore.
  std::string ts2;
  status =
      getDatabaseValue(kDistributedRunningQueries, denylistedQueryKey, ts2);
  ASSERT_FALSE(status.ok()); // NotFound
  ASSERT_TRUE(ts2.empty());
}

// Each query's stats include the number of rows sent for it, so a server can
// compare it with what it received. A failed query reports 0 rows.
TEST_F(DistributedTests, test_serialize_results_reports_row_counts) {
  auto dist = DistributedMock();
  // flushCompleted is mocked so the results stay to be serialized.
  EXPECT_CALL(dist, flushCompleted).Times(1);

  const std::string work = R"json(
{
  "queries": {
    "two_rows": "SELECT 1 AS n UNION ALL SELECT 2",
    "no_rows": "SELECT 1 AS n WHERE 0",
    "failed": "SELECT * FROM does_not_exist"
  }
}
)json";
  auto status = dist.acceptWork(work);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  status = dist.runQueries();
  ASSERT_TRUE(status.ok()) << status.getMessage();

  std::string json;
  status = dist.serializeResults(json);
  ASSERT_TRUE(status.ok()) << status.getMessage();

  auto doc = JSON::newObject();
  ASSERT_TRUE(doc.fromString(json).ok()) << json;
  const auto& queries = doc.doc()["queries"];
  const auto& stats = doc.doc()["stats"];

  ASSERT_TRUE(stats.HasMember("two_rows")) << json;
  ASSERT_TRUE(stats["two_rows"].HasMember("rows")) << json;
  EXPECT_EQ(stats["two_rows"]["rows"].GetUint64(), 2U);
  EXPECT_EQ(queries["two_rows"].Size(), 2U);

  ASSERT_TRUE(stats.HasMember("no_rows")) << json;
  ASSERT_TRUE(stats["no_rows"].HasMember("rows")) << json;
  EXPECT_EQ(stats["no_rows"]["rows"].GetUint64(), 0U);

  ASSERT_TRUE(stats.HasMember("failed")) << json;
  ASSERT_TRUE(stats["failed"].HasMember("rows")) << json;
  EXPECT_EQ(stats["failed"]["rows"].GetUint64(), 0U);
  EXPECT_NE(doc.doc()["statuses"]["failed"].GetInt(), 0);
}

TEST_F(DistributedTests, test_accept_work_basic) {
  auto dist = Distributed();

  const std::string work = R"json(
{
  "queries": {
    "q1": "SELECT * FROM system_info;",
    "q2": "SELECT * FROM osquery_info;"
  }
}
)json";
  auto s = dist.acceptWork(work);
  ASSERT_TRUE(s.ok()) << s.getMessage();
  const auto queries = dist.getPendingQueries();
  ASSERT_EQ(queries.size(), 2);
  for (const auto& queryName : queries) {
    ASSERT_FALSE(queryName.compare("q1") && queryName.compare("q2"))
        << queryName;
    std::string actualQuery;
    s = getDatabaseValue(kDistributedQueries, queryName, actualQuery);
    ASSERT_TRUE(s.ok()) << s.getMessage();
    std::string expectedQuery;
    if (queryName.compare("q1") == 0) {
      expectedQuery = "SELECT * FROM system_info;";
    } else { // q2
      expectedQuery = "SELECT * FROM osquery_info;";
    }
    EXPECT_EQ(actualQuery, expectedQuery);
  }
}

TEST_F(DistributedTests, test_accept_work_with_discovery) {
  auto dist = Distributed();

  const std::string work = R"json(
{
  "queries": {
    "q1": "SELECT * FROM system_info;",
    "q2": "SELECT * FROM time;",
    "q3": "SELECT * FROM osquery_info;"
  },
  "discovery": {
    "q1": "SELECT 1;",
    "q2": "SELECT 1 WHERE false;"
  }
}
)json";
  auto s = dist.acceptWork(work);
  ASSERT_TRUE(s.ok()) << s.getMessage();

  // Query q1 has a discovery query with > 0 results.
  // Query q2 has a discovery query with 0 results, thus it won't be executed.
  // Query q3 does not have a discovery query, thus it will be executed.
  const auto queryNames = dist.getPendingQueries();
  ASSERT_EQ(queryNames.size(), 2);
  for (const auto& queryName : queryNames) {
    ASSERT_TRUE(queryName == "q1" || queryName == "q3");
    std::string actualQuery;
    s = getDatabaseValue(kDistributedQueries, queryName, actualQuery);
    ASSERT_TRUE(s.ok()) << s.getMessage();
    std::string expectedQuery = "SELECT * FROM system_info;";
    if (queryName == "q3") {
      expectedQuery = "SELECT * FROM osquery_info;";
    }
    EXPECT_EQ(actualQuery, expectedQuery);
  }
}

// Tests https://github.com/osquery/osquery/issues/5260.
TEST_F(DistributedTests, test_accept_work_with_discovery_all_fail) {
  auto dist = Distributed();

  const std::string work = R"json(
{
  "queries": {
    "q1": "SELECT * FROM system_info;",
    "q2": "SELECT * FROM osquery_info;"
  },
  "discovery": {
    "q1": "SELECT 1 WHERE false;",
    "q2": "SELECT 1 WHERE false;"
  }
}
)json";
  auto s = dist.acceptWork(work);
  ASSERT_TRUE(s.ok()) << s.getMessage();

  // Both queries q1 and q2 have a discovery query with 0 results,
  // thus they won't be executed.
  const auto queries = dist.getPendingQueries();
  ASSERT_EQ(queries.size(), 0);
}

// Tests https://github.com/osquery/osquery/issues/9432.
TEST_F(DistributedTests, test_accept_work_with_discovery_error) {
  auto dist = Distributed();

  const std::string work = R"json(
{
  "queries": {
    "plain": "SELECT * FROM osquery_info;",
    "guarded": "SELECT 1;",
    "passing": "SELECT * FROM time;"
  },
  "discovery": {
    "guarded": "SELECT 1 FROM does_not_exist;",
    "orphan": "SELECT 1 FROM does_not_exist;",
    "passing": "SELECT 1;"
  },
  "accelerate": 60
}
)json";
  deleteDatabaseValue(kPersistentSettings,
                      "distributed_accelerate_checkins_expire");

  // A failing discovery query does not fail the whole batch.
  auto s = dist.acceptWork(work);
  ASSERT_TRUE(s.ok()) << s.getMessage();

  // Queries without a discovery query, or whose discovery query returned
  // results, are still stored.
  auto queries = dist.getPendingQueries();
  std::sort(queries.begin(), queries.end());
  ASSERT_EQ(queries, (std::vector<std::string>{"passing", "plain"}));

  // The query guarded by the failing discovery query is reported as failed,
  // with its error. A failing discovery query with no matching query
  // reports nothing.
  ASSERT_EQ(dist.results_.size(), 1U);
  const auto& result = dist.results_[0];
  EXPECT_EQ(result.request.id, "guarded");
  EXPECT_EQ(result.request.query, "SELECT 1;");
  EXPECT_FALSE(result.status.ok());
  EXPECT_TRUE(result.results.empty());
  EXPECT_NE(
      result.message.find("distributed discovery query failed to execute: "),
      std::string::npos)
      << result.message;
  EXPECT_NE(result.message.find("does_not_exist"), std::string::npos)
      << result.message;

  // The rest of the batch, accelerate included, is still processed.
  std::string expire;
  s = getDatabaseValue(
      kPersistentSettings, "distributed_accelerate_checkins_expire", expire);
  ASSERT_TRUE(s.ok()) << s.getMessage();
  EXPECT_FALSE(expire.empty());
}
} // namespace osquery
