/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <ctime>
#include <deque>
#include <map>

#include <boost/filesystem/operations.hpp>

#include <gtest/gtest.h>

#include <osquery/core/query.h>
#include <osquery/core/sql/scheduled_query.h>
#include <osquery/core/system.h>
#include <osquery/database/database.h>
#include <osquery/registry/registry_factory.h>
#include <osquery/sql/tests/sql_test_utils.h>
#include <osquery/tests/test_util.h>

namespace osquery {

DECLARE_bool(disable_database);
DECLARE_bool(logger_numerics);

class QueryTests : public testing::Test {
 public:
  QueryTests() {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();
  }
};

TEST_F(QueryTests, test_private_members) {
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("foobar", query);
  EXPECT_EQ(cf.query_, query.query);
}

TEST_F(QueryTests, test_increment_counter) {
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("foobar", query);

  uint64_t counter = 1;
  // start with with a reset that includes all records
  auto status = cf.incrementCounter(true, true, counter);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(0, counter);

  // increment counter normally where reset_has_all_records should be ignored
  status = cf.incrementCounter(false, true, counter);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(1, counter);
  // increment counter normally again (with non reset_has_all_records case)
  status = cf.incrementCounter(false, false, counter);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(2, counter);

  // check a reset that doesn't return all records resets to 1 instead
  status = cf.incrementCounter(true, false, counter);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(1, counter);
}

TEST_F(QueryTests, test_get_query_status) {
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("query_status", query);

  // We have never seen this query before (it has no results yet either).
  bool new_query_epoch = false;
  bool new_query_sql = false;
  cf.getQueryStatus(100, new_query_epoch, new_query_sql);
  EXPECT_TRUE(new_query_epoch);
  EXPECT_TRUE(new_query_sql);

  // Add results for this query (this action is not under test).
  uint64_t counter = 0;
  DiffResults dr;
  auto status = cf.addNewResults(getTestDBExpectedResults(), 100, counter, dr);
  ASSERT_TRUE(status.ok());

  // The query has results and the query text has not changed.
  new_query_epoch = false;
  new_query_sql = false;
  cf.getQueryStatus(100, new_query_epoch, new_query_sql);
  EXPECT_FALSE(new_query_epoch);
  EXPECT_FALSE(new_query_sql);

  // The epoch changed so the previous results are invalid.
  new_query_epoch = false;
  new_query_sql = false;
  cf.getQueryStatus(101, new_query_epoch, new_query_sql);
  EXPECT_TRUE(new_query_epoch);
  EXPECT_FALSE(new_query_sql);

  // Add results for the new epoch (this action is not under test).
  status = cf.addNewResults(getTestDBExpectedResults(), 101, counter, dr);
  ASSERT_TRUE(status.ok());

  // The epoch is the same but the query text has changed.
  new_query_epoch = false;
  new_query_sql = false;
  query.query += " LIMIT 1";
  auto cf2 = Query("query_status", query);
  cf2.getQueryStatus(101, new_query_epoch, new_query_sql);
  EXPECT_FALSE(new_query_epoch);
  EXPECT_TRUE(new_query_sql);
}

TEST_F(QueryTests, test_add_and_get_current_results) {
  FLAGS_logger_numerics = true;
  // Test adding a "current" set of results to a scheduled query instance.
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("foobar", query);
  uint64_t counter = 128;
  DiffResults dr;
  auto status = cf.addNewResults(getTestDBExpectedResults(), 0, counter, dr);
  EXPECT_TRUE(status.ok());
  EXPECT_EQ(status.toString(), "OK");
  EXPECT_EQ(counter, 0UL);

  // Simulate results from several schedule runs, calculate differentials.
  uint64_t expected_counter = counter + 1;
  for (auto result : getTestDBResultStream()) {
    // Get the results from the previous query execution (from the DB).
    QueryDataSet previous_qd;
    status = cf.getPreviousQueryResults(previous_qd);
    EXPECT_TRUE(status.ok());
    EXPECT_EQ(status.toString(), "OK");

    // Add the "current" results and output the differentials.
    DiffResults dr;
    counter = 128;
    auto s = cf.addNewResults(result.second, 0, counter, dr);
    EXPECT_TRUE(s.ok());
    EXPECT_EQ(counter, expected_counter++);

    // Call the diffing utility directly.
    DiffResults expected = diff(previous_qd, result.second);
    EXPECT_EQ(dr, expected);

    // After Query::addNewResults the previous results are now current.
    QueryDataSet qds_previous;
    cf.getPreviousQueryResults(qds_previous);

    QueryDataSet qds;
    for (auto& i : result.second) {
      qds.insert(i);
    }

    EXPECT_EQ(qds_previous, qds);
  }
}

TEST_F(QueryTests, test_get_query_results) {
  // Grab an expected set of query data and add it as the previous result.
  auto encoded_qd = getSerializedQueryDataJSON();
  auto query = getOsqueryScheduledQuery();
  auto status = setDatabaseValue(kQueries, "foobar", encoded_qd.first);
  EXPECT_TRUE(status.ok());

  // Use the Query retrieval API to check the now "previous" result.
  QueryDataSet previous_qd;
  auto cf = Query("foobar", query);
  status = cf.getPreviousQueryResults(previous_qd);
  EXPECT_TRUE(status.ok());
}

TEST_F(QueryTests, test_query_name_not_found_in_db) {
  // Try to retrieve results from a query that has not executed.
  QueryDataSet previous_qd;
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("not_a_real_query", query);
  auto status = cf.getPreviousQueryResults(previous_qd);
  EXPECT_FALSE(status.ok());
  EXPECT_TRUE(previous_qd.empty());
}

TEST_F(QueryTests, test_is_query_name_in_database) {
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("foobar", query);
  auto encoded_qd = getSerializedQueryDataJSON();
  auto status = setDatabaseValue(kQueries, "foobar", encoded_qd.first);
  EXPECT_TRUE(status.ok());
  // Now test that the query name exists.
  EXPECT_TRUE(cf.isQueryNameInDatabase());
}

TEST_F(QueryTests, test_query_name_with_expired_results) {
  // Config::purge() removes the results and epoch of an expired query but
  // keeps its "query." entry and counter. It must count as a first run again.
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("expired_query", query);
  auto status = setDatabaseValue(kQueries, "query.expired_query", query.query);
  EXPECT_TRUE(status.ok());
  status = setDatabaseValue(kQueries, "expired_querycounter", "7");
  EXPECT_TRUE(status.ok());
  EXPECT_FALSE(cf.isQueryNameInDatabase());

  DiffResults dr;
  uint64_t counter = 128;
  status = cf.addNewResults(getTestDBExpectedResults(), 0, counter, dr);
  EXPECT_TRUE(status.ok());
  EXPECT_EQ(counter, 0UL);
  EXPECT_TRUE(cf.isQueryNameInDatabase());
}

TEST_F(QueryTests, test_epoch_without_results_is_a_first_run) {
  // Config::purge() deletes the results before the epoch, so a purge that
  // stops in between leaves an epoch, with the hash of the results, and no
  // results. That is a first run, even when the rows are unchanged.
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("orphan_epoch_query", query);
  DiffResults dr;
  uint64_t counter = 128;
  auto results = getTestDBExpectedResults();
  ASSERT_TRUE(cf.addNewResults(results, 0, counter, dr).ok());
  // Unchanged rows: the stored hash matches and nothing is reported.
  ASSERT_TRUE(cf.addNewResults(results, 0, counter, dr).ok());
  EXPECT_TRUE(dr.hasNoResults());
  ASSERT_TRUE(deleteDatabaseValue(kQueries, "orphan_epoch_query").ok());
  EXPECT_FALSE(cf.isQueryNameInDatabase());

  DiffResults orphan_dr;
  EXPECT_TRUE(cf.addNewResults(results, 0, counter, orphan_dr).ok());
  EXPECT_EQ(counter, 0UL);
  EXPECT_EQ(orphan_dr.added.size(), results.size());
  EXPECT_TRUE(cf.isQueryNameInDatabase());

  // The same with an epoch written before the hash was stored with it.
  ASSERT_TRUE(deleteDatabaseValue(kQueries, "orphan_epoch_query").ok());
  ASSERT_TRUE(setDatabaseValue(kQueries, "orphan_epoch_queryepoch", "0").ok());
  DiffResults legacy_dr;
  EXPECT_TRUE(cf.addNewResults(results, 0, counter, legacy_dr).ok());
  EXPECT_EQ(counter, 0UL);
  EXPECT_EQ(legacy_dr.added.size(), results.size());
}

/// A database where one key is listed but cannot be read, as after an I/O or
/// checksum error on its stored value.
class UnreadableKeyDatabasePlugin : public DatabasePlugin {
 public:
  Status get(const std::string&,
             const std::string& key,
             std::string& value) const override {
    if (key == unreadable_key) {
      return Status(2, "Corruption");
    }
    auto it = data.find(key);
    if (it == data.end()) {
      return Status(1, "NotFound");
    }
    value = it->second;
    return Status::success();
  }

  Status get(const std::string&, const std::string&, int&) const override {
    return Status(1);
  }

  Status put(const std::string&,
             const std::string& key,
             const std::string& value) override {
    data[key] = value;
    return Status::success();
  }

  Status put(const std::string& domain,
             const std::string& key,
             int value) override {
    return put(domain, key, std::to_string(value));
  }

  Status putBatch(const std::string&,
                  const DatabaseStringValueList& values) override {
    for (const auto& value : values) {
      data[value.first] = value.second;
    }
    return Status::success();
  }

  Status remove(const std::string&, const std::string& key) override {
    data.erase(key);
    return Status::success();
  }

  Status removeRange(const std::string&,
                     const std::string&,
                     const std::string&) override {
    return Status(1);
  }

  Status scan(const std::string&,
              std::vector<std::string>& results,
              const std::string& prefix,
              uint64_t) const override {
    if (fail_scan) {
      return Status(1, "Scan failed");
    }
    for (const auto& item : data) {
      if (item.first.compare(0, prefix.size(), prefix) == 0) {
        results.push_back(item.first);
      }
    }
    return Status::success();
  }

  std::string unreadable_key;
  bool fail_scan{false};
  std::map<std::string, std::string> data;
};

TEST_F(QueryTests, test_unreadable_results_are_not_a_first_run) {
  auto& rf = RegistryFactory::get();
  auto plugin = std::make_shared<UnreadableKeyDatabasePlugin>();
  ASSERT_TRUE(rf.registry("database")->add("unreadable_key", plugin).ok());
  auto previous_plugin = rf.getActive("database");
  ASSERT_TRUE(rf.setActive("database", "unreadable_key").ok());

  // Only non-fatal checks from here on, so that the plugin is always restored.
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("unreadable_query", query);
  uint64_t counter = 128;
  DiffResults dr;
  auto results = getTestDBExpectedResults();
  EXPECT_TRUE(cf.addNewResults(results, 0, counter, dr).ok());
  EXPECT_EQ(counter, 0UL);
  auto stored = plugin->data;

  // The results key still exists but reading it fails. That is an error, not
  // a first run: the stored results and counter must be left alone.
  plugin->unreadable_key = "unreadable_query";
  EXPECT_TRUE(cf.isQueryNameInDatabase());
  results.resize(1);
  DiffResults unreadable_dr;
  auto status = cf.addNewResults(results, 0, counter, unreadable_dr);
  EXPECT_FALSE(status.ok());
  EXPECT_EQ(status.getCode(), 2);
  EXPECT_TRUE(unreadable_dr.hasNoResults());
  EXPECT_EQ(plugin->data, stored);

  // An unreadable epoch is not a first run either: the results are still
  // listed, so this run diffs against them and the counter keeps counting.
  plugin->unreadable_key = "unreadable_queryepoch";
  EXPECT_TRUE(cf.isQueryNameInDatabase());
  DiffResults epoch_dr;
  EXPECT_TRUE(cf.addNewResults(results, 0, counter, epoch_dr).ok());
  EXPECT_EQ(counter, 1UL);
  EXPECT_TRUE(epoch_dr.added.empty());
  EXPECT_EQ(epoch_dr.removed.size(), getTestDBExpectedResults().size() - 1);

  // Nor is a failed scan of the keys: the results are diffed as usual.
  plugin->unreadable_key.clear();
  plugin->fail_scan = true;
  EXPECT_TRUE(cf.isQueryNameInDatabase());
  DiffResults scan_dr;
  auto all_results = getTestDBExpectedResults();
  EXPECT_TRUE(cf.addNewResults(all_results, 0, counter, scan_dr).ok());
  EXPECT_EQ(counter, 2UL);
  EXPECT_EQ(scan_dr.added.size(), all_results.size() - 1);
  plugin->fail_scan = false;

  rf.setActive("database", previous_plugin);
  rf.registry("database")->remove("unreadable_key");
}

TEST_F(QueryTests, test_query_name_updated) {
  // Try to retrieve results from a query that has not executed.
  QueryDataSet previous_qd;
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("will_update_query", query);
  EXPECT_TRUE(cf.isNewQuerySql());

  DiffResults dr;
  uint64_t counter = 128;
  auto results = getTestDBExpectedResults();
  cf.addNewResults(results, 0, counter, dr);
  EXPECT_FALSE(cf.isNewQuerySql());
  EXPECT_EQ(counter, 0UL);
  EXPECT_FALSE(dr.hasNoResults());

  // Add more results to increment counter normally and set up
  // state for differential check below
  results.resize(1);
  cf.addNewResults(results, 0, counter, dr);

  // Changing query SQL does a normal differential without resetting counter
  results = getTestDBExpectedResults();
  query.query += " LIMIT 1";
  counter = 128;
  auto cf2 = Query("will_update_query", query);
  EXPECT_TRUE(cf2.isQueryNameInDatabase());
  EXPECT_TRUE(cf2.isNewQuerySql());
  cf2.addNewResults(results, 0, counter, dr);
  EXPECT_FALSE(cf2.isNewQuerySql());
  EXPECT_EQ(counter, 2UL);
  EXPECT_EQ(dr.added.size(), results.size() - 1);
}

TEST_F(QueryTests, test_add_new_results_typed_value_change) {
  // A long long and a double with the same payload bytes are different rows,
  // and must produce a differential.
  QueryDataTyped results;
  RowTyped row;
  row["value"] = 4607182418800017408LL;
  results.push_back(row);

  auto query = getOsqueryScheduledQuery();
  auto cf = Query("typed_value_query", query);
  uint64_t counter = 0;
  DiffResults dr;
  auto status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());

  QueryDataTyped changed;
  RowTyped changed_row;
  changed_row["value"] = 1.0;
  changed.push_back(changed_row);

  status = cf.addNewResults(changed, 0, counter, dr);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(dr.added.size(), 1UL);
  EXPECT_EQ(dr.removed.size(), 1UL);
}

TEST_F(QueryTests, test_add_new_results_column_boundaries) {
  // The column name and value encodings must not be regroupable: these two
  // rows differ, although their bytes run together the same way.
  QueryDataTyped results;
  RowTyped row;
  row["a"] = std::string("s");
  row["b"] = std::string(
      "\x1f"
      "b"
      "\x1f"
      "\x02"
      "t");
  results.push_back(row);

  auto query = getOsqueryScheduledQuery();
  auto cf = Query("column_boundaries_query", query);
  uint64_t counter = 0;
  DiffResults dr;
  auto status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());

  QueryDataTyped changed;
  RowTyped changed_row;
  changed_row["a"] = std::string(
      "s"
      "\x1f"
      "b"
      "\x1f"
      "\x02");
  changed_row["b"] = std::string("t");
  changed.push_back(changed_row);

  status = cf.addNewResults(changed, 0, counter, dr);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(dr.added.size(), 1UL);
  EXPECT_EQ(dr.removed.size(), 1UL);
}

TEST_F(QueryTests, test_add_new_results_unchanged) {
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("unchanged_query", query);

  // Store an initial set of results.
  uint64_t counter = 128;
  DiffResults dr;
  auto results = getTestDBExpectedResults();
  auto status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(counter, 0UL);

  // Running the same results again produces no differential and does not
  // increment the counter.
  counter = 128;
  status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());
  EXPECT_TRUE(dr.hasNoResults());
  EXPECT_EQ(counter, 128UL);

  // The row order does not affect the differential.
  std::reverse(results.begin(), results.end());
  status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());
  EXPECT_TRUE(dr.hasNoResults());
  EXPECT_EQ(counter, 128UL);

  // A changed result set still produces a differential.
  results.resize(1);
  counter = 128;
  status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(dr.added.size(), 0UL);
  EXPECT_EQ(dr.removed.size(), getTestDBExpectedResults().size() - 1);
  EXPECT_EQ(counter, 1UL);
}

TEST_F(QueryTests, test_add_new_results_unchanged_no_write) {
  // A hash match must not write anything.
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("idle_write_query", query);

  uint64_t counter = 0;
  DiffResults dr;
  auto results = getTestDBExpectedResults();
  auto status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());

  std::string stored_epoch;
  status = getDatabaseValue(kQueries, "idle_write_queryepoch", stored_epoch);
  ASSERT_TRUE(status.ok());
  ASSERT_NE(stored_epoch.find(' '), std::string::npos);

  // Rewrite the stored value with a spelling the saver would normalize away
  // ("00" instead of "0"), keeping the hash: if the next run writes, the
  // value changes; if it does not, it stays as put here.
  stored_epoch = "00" + stored_epoch.substr(stored_epoch.find(' '));
  status = setDatabaseValue(kQueries, "idle_write_queryepoch", stored_epoch);
  ASSERT_TRUE(status.ok());

  // The same results match the stored hash.
  status = cf.addNewResults(results, 0, counter, dr);
  ASSERT_TRUE(status.ok());
  EXPECT_TRUE(dr.hasNoResults());

  std::string current_epoch;
  status = getDatabaseValue(kQueries, "idle_write_queryepoch", current_epoch);
  ASSERT_TRUE(status.ok());
  EXPECT_EQ(current_epoch, stored_epoch);
}

TEST_F(QueryTests, test_get_previous_epoch_with_hash) {
  // saveQueryResults() stores "<epoch> <hash>"; the epoch is still readable.
  auto status = setDatabaseValue(kQueries, "epoch_hash_queryepoch", "7 12345");
  ASSERT_TRUE(status.ok());

  auto query = getOsqueryScheduledQuery();
  auto cf = Query("epoch_hash_query", query);
  EXPECT_EQ(cf.getPreviousEpoch(), 7UL);
}

TEST_F(QueryTests, test_get_stored_query_names) {
  auto query = getOsqueryScheduledQuery();
  auto cf = Query("foobar", query);
  auto encoded_qd = getSerializedQueryDataJSON();
  auto status = setDatabaseValue(kQueries, "foobar", encoded_qd.first);
  EXPECT_TRUE(status.ok());

  // Stored query names is a factory method included alongside every query.
  // It will include the set of query names with existing "previous" results.
  auto names = cf.getStoredQueryNames();
  auto in_vector = std::find(names.begin(), names.end(), "foobar");
  EXPECT_NE(in_vector, names.end());
}

TEST_F(QueryTests, test_is_snapshot_query) {
  auto sq = ScheduledQuery();

  // If the snapshot option is not set, this is not a snapshot query.
  EXPECT_FALSE(sq.isSnapshotQuery());

  sq.options["snapshot"] = true;
  EXPECT_TRUE(sq.isSnapshotQuery());

  sq.options["snapshot"] = false;
  EXPECT_FALSE(sq.isSnapshotQuery());
}

TEST_F(QueryTests, test_report_removed_rows) {
  auto sq = ScheduledQuery();

  // If the removed option is not set, removed rows should be reported.
  EXPECT_TRUE(sq.reportRemovedRows());

  sq.options["removed"] = true;
  EXPECT_TRUE(sq.reportRemovedRows());

  sq.options["removed"] = false;
  EXPECT_FALSE(sq.reportRemovedRows());
}
} // namespace osquery
