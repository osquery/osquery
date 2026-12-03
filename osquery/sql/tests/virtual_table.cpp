/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/core/core.h>
#include <osquery/core/system.h>
#include <osquery/database/database.h>
#include <osquery/logger/logger.h>
#include <osquery/registry/registry.h>
#include <osquery/sql/dynamic_table_row.h>
#include <osquery/sql/sql.h>

#include <osquery/sql/virtual_table.h>

namespace osquery {

DECLARE_bool(ignore_table_exceptions);

class VirtualTableTests : public testing::Test {
 public:
  void SetUp() override {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();
  }
};

// sample plugin used on tests
class sampleTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("foo", INTEGER_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("bar", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }
};

TEST_F(VirtualTableTests, test_tableplugin_columndefinition) {
  auto table = std::make_shared<sampleTablePlugin>();
  EXPECT_EQ("(`foo` INTEGER, `bar` TEXT)", table->columnDefinition(false));
}

TEST_F(VirtualTableTests, test_extension_tableplugin_columndefinition) {
  auto table = std::make_shared<sampleTablePlugin>();
  EXPECT_EQ("(`foo` INTEGER, `bar` TEXT)", table->columnDefinition(true));
}

class optionsTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple(
            "id", INTEGER_TYPE, ColumnOptions::INDEX | ColumnOptions::REQUIRED),
        std::make_tuple("username", TEXT_TYPE, ColumnOptions::OPTIMIZED),
        std::make_tuple("name", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_tableplugin_options);
};

TEST_F(VirtualTableTests, test_tableplugin_options) {
  auto table = std::make_shared<optionsTablePlugin>();
  EXPECT_EQ(ColumnOptions::INDEX | ColumnOptions::REQUIRED,
            std::get<2>(table->columns()[0]));

  PluginResponse response;
  PluginRequest request = {{"action", "columns"}};
  EXPECT_TRUE(table->call(request, response).ok());
  auto index_required =
      static_cast<size_t>(ColumnOptions::INDEX | ColumnOptions::REQUIRED);
  EXPECT_EQ(INTEGER(index_required), response[0]["op"]);

  response = table->routeInfo();
  EXPECT_EQ(INTEGER(index_required), response[0]["op"]);

  std::string expected_statement =
      "(`id` INTEGER, `username` TEXT, `name` TEXT, PRIMARY KEY (`id`)) "
      "WITHOUT ROWID";
  EXPECT_EQ(expected_statement, columnDefinition(response, true, false));
}

class moreOptionsTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("id", INTEGER_TYPE, ColumnOptions::INDEX),
        std::make_tuple("username", TEXT_TYPE, ColumnOptions::ADDITIONAL),
        std::make_tuple("name", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_tableplugin_moreoptions);
};

TEST_F(VirtualTableTests, test_tableplugin_moreoptions) {
  auto table = std::make_shared<moreOptionsTablePlugin>();

  PluginResponse response;
  PluginRequest request = {{"action", "columns"}};
  EXPECT_TRUE(table->call(request, response).ok());

  std::string expected_statement =
      "(`id` INTEGER, `username` TEXT, `name` TEXT, PRIMARY KEY (`id`, "
      "`username`)) WITHOUT ROWID";
  EXPECT_EQ(expected_statement, columnDefinition(response, true, false));
}

class additionalOnlyTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("id", INTEGER_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("username", TEXT_TYPE, ColumnOptions::ADDITIONAL),
        std::make_tuple("name", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_tableplugin_additionalonly);
};

TEST_F(VirtualTableTests, test_tableplugin_additionalonly) {
  auto table = std::make_shared<additionalOnlyTablePlugin>();

  PluginResponse response;
  PluginRequest request = {{"action", "columns"}};
  EXPECT_TRUE(table->call(request, response).ok());

  std::string expected_statement =
      "(`id` INTEGER, `username` TEXT, `name` TEXT, PRIMARY KEY (`id`, "
      "`username`, `name`)) WITHOUT ROWID";
  EXPECT_EQ(expected_statement, columnDefinition(response, true, false));
}

class aliasesTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("username", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("name", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

  std::vector<std::string> aliases() const override {
    return {"aliases1", "aliases2"};
  }

  ColumnAliasSet columnAliases() const override {
    return {
        {"username", {"user_name"}},
        {"name", {"name1", "name2"}},
    };
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_tableplugin_aliases);
};

TEST_F(VirtualTableTests, test_tableplugin_aliases) {
  auto table = std::make_shared<aliasesTablePlugin>();
  std::vector<std::string> expected_aliases = {"aliases1", "aliases2"};
  EXPECT_EQ(expected_aliases, table->aliases());

  PluginResponse response;
  PluginRequest request = {{"action", "columns"}};
  EXPECT_TRUE(table->call(request, response).ok());

  auto default_option = static_cast<size_t>(ColumnOptions::DEFAULT);
  PluginResponse expected_response = {
      {{"id", "column"},
       {"name", "username"},
       {"type", "TEXT"},
       {"op", INTEGER(default_option)}},
      {{"id", "column"},
       {"name", "name"},
       {"type", "TEXT"},
       {"op", INTEGER(default_option)}},
      {{"alias", "aliases1"}, {"id", "alias"}},
      {{"alias", "aliases2"}, {"id", "alias"}},
      {{"id", "columnAlias"}, {"name", "name1"}, {"target", "name"}},
      {{"id", "columnAlias"}, {"name", "name2"}, {"target", "name"}},
      {{"id", "columnAlias"}, {"name", "user_name"}, {"target", "username"}},
      {{"attributes", "0"}, {"id", "attributes"}},
  };
  EXPECT_EQ(response, expected_response);

  // Compare the expected table definitions.
  std::string expected_statement =
      "(`username` TEXT, `name` TEXT, `name1` TEXT HIDDEN, `name2` TEXT HIDDEN,"
      " `user_name` TEXT HIDDEN)";
  EXPECT_EQ(expected_statement, columnDefinition(response, true, false));
  expected_statement = "(`username` TEXT, `name` TEXT)";
  EXPECT_EQ(expected_statement, columnDefinition(response, false, false));
}

class hiddenAliasTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("path", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("rule",
                        TEXT_TYPE,
                        ColumnOptions::ADDITIONAL | ColumnOptions::HIDDEN),
    };
  }

  std::vector<std::string> aliases() const override {
    return {"hidden_alias"};
  }

 public:
  TableRows generate(QueryContext& context) override {
    // Only return rows for the rule constraints, like yara.
    TableRows results;
    for (const auto& rule : context.constraints["rule"].getAll(EQUALS)) {
      auto r = make_table_row();
      r["path"] = "p";
      r["rule"] = rule;
      results.push_back(std::move(r));
    }
    return results;
  }
};

TEST_F(VirtualTableTests, test_table_alias_hidden_columns) {
  auto tables = RegistryFactory::get().registry("table");
  tables->add("hidden_table", std::make_shared<hiddenAliasTablePlugin>());
  auto dbc = SQLiteDBManager::getUnique();

  for (const std::string name : {"hidden_table", "hidden_alias"}) {
    // SELECT * leaves out the hidden column, but it can still be constrained.
    QueryData all;
    auto status =
        queryInternal("SELECT * FROM " + name + " WHERE rule = 'r'", all, dbc);
    ASSERT_TRUE(status.ok()) << name << ": " << status.getMessage();
    EXPECT_EQ(all, QueryData({{{"path", "p"}}})) << name;

    QueryData rule;
    status = queryInternal(
        "SELECT rule FROM " + name + " WHERE rule = 'r'", rule, dbc);
    ASSERT_TRUE(status.ok()) << name << ": " << status.getMessage();
    EXPECT_EQ(rule, QueryData({{{"rule", "r"}}})) << name;
  }

  // Detaching the table removes its alias too, attaching adds it back.
  ASSERT_TRUE(detachTableInternal("hidden_table", dbc).ok());
  QueryData results;
  EXPECT_FALSE(
      queryInternal("SELECT * FROM hidden_alias WHERE rule = 'r'", results, dbc)
          .ok());
  ASSERT_TRUE(attachTableInternal("hidden_table", dbc, false).ok());
  EXPECT_TRUE(
      queryInternal("SELECT * FROM hidden_alias WHERE rule = 'r'", results, dbc)
          .ok());
}

TEST_F(VirtualTableTests, test_table_alias_planner_tables) {
  auto tables = RegistryFactory::get().registry("table");
  tables->add("hidden_table", std::make_shared<hiddenAliasTablePlugin>());
  auto dbc = SQLiteDBManager::getUnique();

  // Event subscribers are looked up by the canonical table name.
  QueryPlanner planner("SELECT path FROM hidden_alias", dbc);
  EXPECT_EQ(planner.tables(), std::vector<std::string>{"hidden_table"});
}

TEST_F(VirtualTableTests, test_table_alias_affected_tables) {
  auto tables = RegistryFactory::get().registry("table");
  tables->add("hidden_table", std::make_shared<hiddenAliasTablePlugin>());
  auto dbc = SQLiteDBManager::getUnique();

  QueryData results;
  ASSERT_TRUE(queryInternal("SELECT * FROM hidden_table WHERE rule = 'r' UNION "
                            "ALL SELECT * FROM hidden_alias WHERE rule = 'r'",
                            results,
                            dbc)
                  .ok());

  // Both tables' planning state is cleared, not just one of them.
  std::vector<std::shared_ptr<VirtualTableContent>> contents;
  for (const auto& table : dbc->affected_tables_) {
    contents.push_back(table.second);
  }
  ASSERT_EQ(contents.size(), 2U);
  dbc->clearAffectedTables();
  for (const auto& content : contents) {
    EXPECT_TRUE(content->constraints.empty());
  }
}

TEST_F(VirtualTableTests, test_sqlite3_attach_vtable) {
  auto table = std::make_shared<sampleTablePlugin>();
  table->setName("sample");

  // Request a managed "connection".
  // This will be a single (potentially locked) instance or a transient
  // SQLite database if there is contention and a lock was not requested.
  auto dbc = SQLiteDBManager::get();

  // Virtual tables require the registry/plugin API to query tables.
  auto status = attachTableInternal("failed_sample", dbc, false);
  EXPECT_EQ(status.getCode(), SQLITE_ERROR);

  // The table attach will complete only when the table name is registered.
  auto tables = RegistryFactory::get().registry("table");
  tables->add("sample", std::make_shared<sampleTablePlugin>());

  PluginResponse response;
  status = Registry::call("table", "sample", {{"action", "columns"}}, response);
  ASSERT_TRUE(status.ok());

  // Use the table name, plugin-generated schema to attach.
  status = attachTableInternal("sample", dbc, false);
  EXPECT_EQ(status.getCode(), SQLITE_OK);

  std::string const q =
      "SELECT sql FROM sqlite_temp_master WHERE tbl_name='sample';";
  QueryData results;
  status = queryInternal(q, results, dbc);
  EXPECT_EQ("CREATE VIRTUAL TABLE sample USING sample", results[0]["sql"]);
}

TEST_F(VirtualTableTests, test_sqlite3_table_joins) {
  // Get a database connection.
  auto dbc = SQLiteDBManager::getUnique();

  QueryData results;
  // Run a query with a join within.
  std::string statement =
      "SELECT p.pid FROM osquery_info oi, processes p WHERE oi.pid = p.pid";
  auto status = queryInternal(statement, results, dbc);
  ASSERT_TRUE(status.ok());
  ASSERT_EQ(results.size(), 1U);
}

class pTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("x", INTEGER_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("y", INTEGER_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext&) override {
    TableRows tr;
    tr.push_back(make_table_row({{"x", "1"}, {"y", "2"}}));
    tr.push_back(make_table_row({{"x", "2"}, {"y", "1"}}));
    return tr;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_constraints_stacking);
};

class kTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("x", INTEGER_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("z", INTEGER_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext&) override {
    TableRows tr;
    tr.push_back(make_table_row({{"x", "1"}, {"z", "2"}}));
    tr.push_back(make_table_row({{"x", "2"}, {"z", "1"}}));
    return tr;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_constraints_stacking);
};

static QueryData makeResult(const std::string& col,
                            const std::vector<std::string>& values) {
  QueryData results;
  for (const auto& value : values) {
    Row r;
    r[col] = value;
    results.push_back(r);
  }
  return results;
}

#define MP std::make_pair

TEST_F(VirtualTableTests, test_constraints_stacking) {
  // Add two testing tables to the registry.
  auto tables = RegistryFactory::get().registry("table");
  tables->add("p", std::make_shared<pTablePlugin>());
  tables->add("k", std::make_shared<kTablePlugin>());
  auto dbc = SQLiteDBManager::getUnique();

  {
    // To simplify the attach, just access the column definition directly.
    auto p = std::make_shared<pTablePlugin>();
    attachTableInternal("p", dbc, false);
    auto k = std::make_shared<kTablePlugin>();
    attachTableInternal("k", dbc, false);
  }

  std::vector<std::pair<std::string, QueryData>> constraint_tests = {
      MP("select k.x from p, k", makeResult("x", {"1", "2", "1", "2"})),
      MP("select k.x from (select * from k) k2, p, k where k.x = p.x",
         makeResult("x", {"1", "2", "1", "2"})),
      MP("select k.x from (select * from k where z = 1) k2, p, k where k.x = "
         "p.x",
         makeResult("x", {"1", "2"})),
      MP("select k.x from k k1, (select * from p) p1, k where k.x = p1.x",
         makeResult("x", {"1", "2", "1", "2"})),
      MP("select k.x from (select * from p) p1, k, (select * from k) k2 where "
         "k.x = p1.x",
         makeResult("x", {"1", "1", "2", "2"})),
      MP("select k.x from (select * from p) p1, k, (select * from k where z = "
         "2) k2 where k.x = p1.x",
         makeResult("x", {"1", "2"})),
      MP("select k.x from k, (select * from p) p1, k k2, (select * from k "
         "where z = 1) k3 where k.x = p1.x",
         makeResult("x", {"1", "1", "2", "2"})),
      MP("select p.x from (select * from k where z = 1) k1, (select * from k "
         "where z != 1) k2, p where p.x = k2.x",
         makeResult("x", {"1"})),
      MP("select p.x from (select * from k, (select x as xx from k where x = "
         "1) k2 where z = 1) k1, (select * from k where z != 1) k2, p, k as k3 "
         "where p.x = k2.x",
         makeResult("x", {"1", "1"})),
  };

  for (const auto& test : constraint_tests) {
    QueryData results;
    queryInternal(test.first, results, dbc);
    EXPECT_EQ(results, test.second)
        << "Unexpected result for the query: " << test.first;
  }

  std::vector<QueryData> union_results = {
      makeResult("x", {"1", "2"}),
      makeResult("x", {"1", "2"}),
      makeResult("x", {"1", "2"}),
      makeResult("x", {"1", "2"}),
      makeResult("x", {"1", "2"}),
      makeResult("x", {"1", "2"}),
      makeResult("x", {"1", "2"}),
      makeResult("x", {"1"}),
      makeResult("x", {"1"}),
  };

  size_t index = 0;
  for (const auto& test : constraint_tests) {
    QueryData results;
    queryInternal(test.first + " union " + test.first, results, dbc);
    EXPECT_EQ(results, union_results[index++]);
  }
}

class jsonTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("data", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext&) override {
    TableRows results;
    results.push_back(make_table_row({{"data", "{\"test\": 1}"}}));
    return results;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_json_extract);
};

TEST_F(VirtualTableTests, test_json_extract) {
  // Get a database connection.
  auto tables = RegistryFactory::get().registry("table");
  auto json = std::make_shared<jsonTablePlugin>();
  tables->add("json", json);

  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("json", dbc, false);

  QueryData results;
  // Run a query with a join within.
  std::string statement =
      "SELECT JSON_EXTRACT(data, '$.test') AS test FROM json;";
  auto status = queryInternal(statement, results, dbc);
  ASSERT_TRUE(status.ok());
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["test"], "1");
}

TEST_F(VirtualTableTests, test_null_values) {
  auto dbc = SQLiteDBManager::getUnique();

  std::string statement = "SELECT NULL as null_value;";
  {
    QueryData results;
    auto status = queryInternal(statement, results, dbc);
    ASSERT_TRUE(status.ok());
    EXPECT_EQ(results[0]["null_value"], "");
  }

  // Try INTEGER.
  {
    QueryData results;
    statement = "SELECT CAST(NULL as INTEGER) as null_value;";
    queryInternal(statement, results, dbc);
    EXPECT_EQ(results[0]["null_value"], "");
  }

  // BIGINT.
  {
    QueryData results;
    statement = "SELECT CAST(NULL as BIGINT) as null_value;";
    queryInternal(statement, results, dbc);
    EXPECT_EQ(results[0]["null_value"], "");
  }

  // Try DOUBLE.
  {
    QueryData results;
    statement = "SELECT CAST(NULL as DOUBLE) as null_value;";
    queryInternal(statement, results, dbc);
    EXPECT_EQ(results[0]["null_value"], "");
  }
}

class cacheTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("data", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    TableRows results;
    if (context.isCached("awesome_data")) {
      // There is cache entry for awesome data.
      results.push_back(make_table_row({{"data", "more_awesome_data"}}));
    } else {
      auto tr = make_table_row({{"data", "awesome_data"}});
      context.setCache("awesome_data", static_cast<TableRowHolder&&>(tr));
      results.push_back(std::move(tr));
    }
    return results;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_table_cache);
};

TEST_F(VirtualTableTests, test_table_cache) {
  // Get a database connection.
  auto tables = RegistryFactory::get().registry("table");
  auto cache = std::make_shared<cacheTablePlugin>();
  tables->add("cache", cache);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("cache", dbc, false);

  QueryData results;
  // Run a query with a join within.
  std::string statement = "SELECT c2.data as data FROM cache c1, cache c2;";
  auto status = queryInternal(statement, results, dbc);
  dbc->clearAffectedTables();
  ASSERT_TRUE(status.ok());
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["data"], "more_awesome_data");

  // Run the query again, the virtual table cache should have been expired.
  results.clear();
  statement = "SELECT data from cache c1";
  queryInternal(statement, results, dbc);
  ASSERT_EQ(results.size(), 1U);
  ASSERT_EQ(results[0]["data"], "awesome_data");
}

class tableCacheTablePlugin : public TablePlugin {
 public:
  TableColumns columns() const override {
    return {
        std::make_tuple("i", TEXT_TYPE, ColumnOptions::INDEX),
        std::make_tuple("d", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

  TableAttributes attributes() const override {
    return TableAttributes::CACHEABLE;
  }

  TableRows generate(QueryContext& ctx) override {
    if (isCached(60, ctx)) {
      return getCache();
    }

    generates_++;
    auto r = make_table_row();
    r["i"] = "1";
    TableRows result;
    result.push_back(std::move(r));
    setCache(60, 1, ctx, result);
    return result;
  }

  size_t generates_{0};
};

TEST_F(VirtualTableTests, test_table_results_cache) {
  // Get a database connection.
  auto tables = RegistryFactory::get().registry("table");
  auto cache = std::make_shared<tableCacheTablePlugin>();
  tables->add("table_cache", cache);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("table_cache", dbc, false);

  QueryData results;
  std::string statement = "SELECT * from table_cache;";
  auto status = queryInternal(statement, results, dbc);
  dbc->clearAffectedTables();

  ASSERT_TRUE(status.ok());
  EXPECT_EQ(results.size(), 1U);
  EXPECT_EQ(cache->generates_, 1U);

  // Run the query again, the virtual table cache was not requested.
  results.clear();
  statement = "SELECT * from table_cache;";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);

  // The table should not have used the cache.
  EXPECT_EQ(cache->generates_, 2U);

  // Now request that caching be used.
  dbc->useCache(true);

  // Run the query again, the virtual table cache will be populated.
  results.clear();
  statement = "SELECT * from table_cache;";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);
  EXPECT_EQ(cache->generates_, 3U);

  // Run the query again, the virtual table cache will be returned.
  results.clear();
  statement = "SELECT * from table_cache;";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);
  EXPECT_EQ(cache->generates_, 3U);

  // Run the query again, but select all columns explicitly.
  results.clear();
  statement = "SELECT i, d from table_cache;";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);
  EXPECT_EQ(cache->generates_, 3U);

  // Run the query again, but do not star-select.
  results.clear();
  statement = "SELECT i from table_cache;";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);
  EXPECT_EQ(cache->generates_, 4U);

  // Now with constraints that invalidate the cache results.
  results.clear();
  statement = "SELECT * from table_cache where i = '1';";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);
  // The table should NOT have used the cache.
  EXPECT_EQ(cache->generates_, 5U);
}

TEST_F(VirtualTableTests, test_table_results_cache_colcheck) {
  // Get a database connection.
  auto tables = RegistryFactory::get().registry("table");
  auto cache = std::make_shared<tableCacheTablePlugin>();
  tables->add("table_cache_cols", cache);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("table_cache_cols", dbc, false);

  // Request that caching be used.
  dbc->useCache(true);

  QueryData results;
  std::string statement = "SELECT i from table_cache_cols;";
  auto status = queryInternal(statement, results, dbc);

  ASSERT_TRUE(status.ok());
  EXPECT_EQ(results.size(), 1U);
  EXPECT_EQ(cache->generates_, 1U);

  // Run the query again, the virtual table cache will be populated.
  results.clear();
  statement = "SELECT * from table_cache_cols;";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);
  // The table should not have used the cache.
  EXPECT_EQ(cache->generates_, 2U);

  // Run the query again, the virtual table cache will be used.
  results.clear();
  statement = "SELECT * from table_cache_cols;";
  queryInternal(statement, results, dbc);
  EXPECT_EQ(results.size(), 1U);
  // Results from cache.
  EXPECT_EQ(cache->generates_, 2U);
}

class yieldTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("index", INTEGER_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  bool usesGenerator() const override {
    return true;
  }

  void generator(RowYield& yield, QueryContext& qc) override {
    for (size_t i = 0; i < 10; i++) {
      auto r = make_table_row();
      r["index"] = std::to_string(index_++);
      yield(std::move(r));
    }
  }

 private:
  size_t index_{0};
};

TEST_F(VirtualTableTests, test_yield_generator) {
  auto table = std::make_shared<yieldTablePlugin>();
  auto table_registry = RegistryFactory::get().registry("table");
  table_registry->add("yield", table);

  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("yield", dbc, false);

  QueryData results;
  queryInternal("SELECT * from yield", results, dbc);
  dbc->clearAffectedTables();
  EXPECT_EQ(results.size(), 10U);
  EXPECT_EQ(results[0]["index"], "0");

  results.clear();
  queryInternal("SELECT * from yield", results, dbc);
  dbc->clearAffectedTables();
  EXPECT_EQ(results[0]["index"], "10");
}

class likeTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("i", TEXT_TYPE, ColumnOptions::INDEX),
        std::make_tuple("op", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    TableRows results;

    // To test, we'll move all predicate constraints into the result set.
    // First we'll move constrains for the column `i` using operands =, LIKE.
    auto i = context.constraints["i"].getAll(EQUALS);
    for (const auto& constraint : i) {
      auto r = make_table_row();
      r["i"] = constraint;
      r["op"] = "EQUALS";
      results.push_back(std::move(r));
    }

    i = context.constraints["i"].getAll(LIKE);
    for (const auto& constraint : i) {
      auto r = make_table_row();
      r["i"] = constraint;
      r["op"] = "LIKE";
      results.push_back(std::move(r));
    }

    return results;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_like_constraints);
};

TEST_F(VirtualTableTests, test_like_constraints) {
  auto table = std::make_shared<likeTablePlugin>();
  auto table_registry = RegistryFactory::get().registry("table");
  table_registry->add("like_table", table);

  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("like_table", dbc, false);

  // Base case, without constrains this table has no results.
  QueryData results;
  queryInternal("SELECT * FROM like_table", results, dbc);
  dbc->clearAffectedTables();
  ASSERT_EQ(results.size(), 0U);

  // A single EQUAL constraint's value is emitted.
  queryInternal("SELECT * FROM like_table WHERE i = '1'", results, dbc);
  dbc->clearAffectedTables();
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["i"], "1");
  EXPECT_EQ(results[0]["op"], "EQUALS");

  // When using OR, both values should be added.
  results.clear();
  queryInternal(
      "SELECT * FROM like_table WHERE i = '1' OR i = '2'", results, dbc);
  dbc->clearAffectedTables();
  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[0]["i"], "1");
  EXPECT_EQ(results[0]["op"], "EQUALS");
  EXPECT_EQ(results[1]["i"], "2");
  EXPECT_EQ(results[1]["op"], "EQUALS");

  // When using a LIKE, the value (with substitution character) is emitted.
  results.clear();
  queryInternal(
      "SELECT * FROM like_table WHERE i LIKE '/test/1/%'", results, dbc);
  dbc->clearAffectedTables();
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["i"], "/test/1/%");
  EXPECT_EQ(results[0]["op"], "LIKE");

  // As with EQUAL, multiple LIKEs mean multiple values.
  results.clear();
  queryInternal(
      "SELECT * FROM like_table WHERE i LIKE '/test/1/%' OR i LIKE '/test/2/%'",
      results,
      dbc);
  dbc->clearAffectedTables();
  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[0]["i"], "/test/1/%");
  EXPECT_EQ(results[0]["op"], "LIKE");
  EXPECT_EQ(results[1]["i"], "/test/2/%");
  EXPECT_EQ(results[1]["op"], "LIKE");

  // As with EQUAL, multiple LIKEs mean multiple values.
  results.clear();
  queryInternal(
      "SELECT * FROM like_table WHERE i LIKE '/home/%/downloads' OR i LIKE "
      "'/home/%/documents'",
      results,
      dbc);
  dbc->clearAffectedTables();
  ASSERT_EQ(results.size(), 2U);
  EXPECT_EQ(results[0]["i"], "/home/%/downloads");
  EXPECT_EQ(results[0]["op"], "LIKE");
  EXPECT_EQ(results[1]["i"], "/home/%/documents");
  EXPECT_EQ(results[1]["op"], "LIKE");
}

class indexIOptimizedTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("i", INTEGER_TYPE, ColumnOptions::INDEX),
        std::make_tuple("j", INTEGER_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("text", INTEGER_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    scans++;

    TableRows results;
    auto indexes = context.constraints["i"].getAll<int>(EQUALS);
    for (const auto& i : indexes) {
      results.push_back(make_table_row(
          {{"i", INTEGER(i)}, {"j", INTEGER(i * 10)}, {"text", "none"}}));
    }
    if (indexes.empty()) {
      for (size_t i = 0; i < 100; i++) {
        results.push_back(make_table_row(
            {{"i", INTEGER(i)}, {"j", INTEGER(i * 10)}, {"text", "some"}}));
      }
    }
    return results;
  }

  // Here the goal is to expect/assume the number of scans.
  size_t scans{0};
};

class indexJOptimizedTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("j", INTEGER_TYPE, ColumnOptions::INDEX),
        std::make_tuple("text", INTEGER_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    scans++;

    TableRows results;
    auto indexes = context.constraints["j"].getAll<int>(EQUALS);
    for (const auto& j : indexes) {
      results.push_back(make_table_row({{"j", INTEGER(j)}, {"text", "none"}}));
    }
    if (indexes.empty()) {
      for (size_t j = 0; j < 100; j++) {
        results.push_back(
            make_table_row({{"j", INTEGER(j)}, {"text", "some"}}));
      }
    }
    return results;
  }

  // Here the goal is to expect/assume the number of scans.
  size_t scans{0};
};

class defaultScanTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("i", INTEGER_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("text", INTEGER_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    scans++;

    TableRows results;
    for (size_t i = 0; i < 10; i++) {
      results.push_back(make_table_row({{"i", INTEGER(i)}, {"text", "some"}}));
    }
    return results;
  }

  // Here the goal is to expect/assume the number of scans.
  size_t scans{0};
};

TEST_F(VirtualTableTests, test_indexing_costs) {
  // Get a database connection.
  auto dbc = SQLiteDBManager::getUnique();
  auto table_registry = RegistryFactory::get().registry("table");

  auto i = std::make_shared<indexIOptimizedTablePlugin>();
  table_registry->add("index_i", i);
  attachTableInternal("index_i", dbc, false);

  auto j = std::make_shared<indexJOptimizedTablePlugin>();
  table_registry->add("index_j", j);
  attachTableInternal("index_j", dbc, false);

  auto default_scan = std::make_shared<defaultScanTablePlugin>();
  table_registry->add("default_scan", default_scan);
  attachTableInternal("default_scan", dbc, false);

  QueryData results;
  queryInternal(
      "SELECT * from default_scan JOIN index_i using (i);", results, dbc);
  dbc->clearAffectedTables();

  // We expect index_i to optimize, meaning the constraint evaluation
  // understood the marked columns and returned a low cost.
  ASSERT_EQ(1U, default_scan->scans);
  EXPECT_EQ(10U, i->scans);

  // Reset.
  default_scan->scans = 0;
  i->scans = 0;

  // The inverse should also hold, all cost evaluations will be high.
  queryInternal(
      "SELECT * from index_i JOIN default_scan using (i);", results, dbc);
  dbc->clearAffectedTables();
  EXPECT_EQ(10U, i->scans);
  EXPECT_EQ(1U, default_scan->scans);

  // Reset.
  default_scan->scans = 0;
  i->scans = 0;

  queryInternal(
      "SELECT * from default_scan join index_i using (i) join index_j using "
      "(j);",
      results,
      dbc);
  dbc->clearAffectedTables();
  ASSERT_EQ(1U, default_scan->scans);
  EXPECT_EQ(10U, i->scans);
  EXPECT_EQ(10U, j->scans);
}

// A table that generates only the rows named by getAll<int>(EQUALS), and
// scans everything when there are none, must still answer range-only queries.
// getAll<T> used to ignore the operator, so "i > 50" was read as "i = 50":
// the table generated only row 50, which SQLite's recheck then filtered out
// (#9351).
TEST_F(VirtualTableTests, test_indexed_table_with_range_only_constraint) {
  auto dbc = SQLiteDBManager::getUnique();
  auto table_registry = RegistryFactory::get().registry("table");

  auto i = std::make_shared<indexIOptimizedTablePlugin>();
  table_registry->add("index_i_range", i);
  attachTableInternal("index_i_range", dbc, false);

  // Range only: a full scan, filtered by SQLite to i = 51..99.
  QueryData results;
  ASSERT_TRUE(
      queryInternal("SELECT i FROM index_i_range WHERE i > 50", results, dbc)
          .ok());
  dbc->clearAffectedTables();
  EXPECT_EQ(results.size(), 49U);

  // Equality plus a range: only the equality value is looked up.
  results.clear();
  const std::string equality_and_range =
      "SELECT i FROM index_i_range WHERE i = 7 AND i < 100";
  ASSERT_TRUE(queryInternal(equality_and_range, results, dbc).ok());
  dbc->clearAffectedTables();
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["i"], "7");
}

// Follows the common table pattern: if exists(EQUALS), generate only the rows
// with those values, otherwise generate every row (#9353).
class existsEqualsTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("id", INTEGER_TYPE, ColumnOptions::INDEX),
        std::make_tuple("name", TEXT_TYPE, ColumnOptions::INDEX),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    auto by_id = context.constraints["id"].exists(EQUALS);
    auto ids = context.constraints["id"].getAll(EQUALS);
    auto by_name = context.constraints["name"].exists(EQUALS);
    auto names = context.constraints["name"].getAll(EQUALS);

    TableRows results;
    for (size_t i = 0; i < 100; i++) {
      auto id = std::to_string(i);
      auto name = "name_" + id;
      if ((by_id && ids.count(id) == 0) ||
          (by_name && names.count(name) == 0)) {
        continue;
      }
      results.push_back(make_table_row({{"id", id}, {"name", name}}));
    }
    return results;
  }
};

TEST_F(VirtualTableTests, test_exists_equals_ignores_non_equality_operators) {
  auto dbc = SQLiteDBManager::getUnique();
  auto table_registry = RegistryFactory::get().registry("table");

  auto table = std::make_shared<existsEqualsTablePlugin>();
  table_registry->add("exists_equals", table);
  attachTableInternal("exists_equals", dbc, false);

  auto run = [&dbc](const std::string& sql) {
    QueryData results;
    EXPECT_TRUE(queryInternal(sql, results, dbc).ok()) << sql;
    dbc->clearAffectedTables();
    return results;
  };

  // SQLite passes OFFSET (74) to the table as a constraint on its first
  // column. It shares the EQUALS bit, so exists(EQUALS) used to be true and
  // the table generated no rows.
  auto results = run("SELECT id FROM exists_equals LIMIT 5 OFFSET 10");
  ASSERT_EQ(results.size(), 5U);
  EXPECT_EQ(results[0]["id"], "10");
  EXPECT_EQ(results[4]["id"], "14");

  // GLOB (66) also shares the EQUALS bit.
  results = run("SELECT id FROM exists_equals WHERE name GLOB 'name_1*'");
  EXPECT_EQ(results.size(), 11U);

  // Equality constraints still select only their rows.
  results = run("SELECT id FROM exists_equals WHERE id = 7");
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["id"], "7");
}

class colsUsedTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("col1", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("col2", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("col3", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

  ColumnAliasSet columnAliases() const override {
    return {
        {"col2", {"aliasToCol2"}},
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    auto r = make_table_row();
    if (context.isColumnUsed("col1")) {
      r["col1"] = "value1";
    }
    if (context.isColumnUsed("col2")) {
      r["col2"] = "value2";
    }
    if (context.isColumnUsed("col3")) {
      r["col3"] = "value3";
    }
    TableRows result;
    result.push_back(std::move(r));
    return result;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_used_columns);
  FRIEND_TEST(VirtualTableTests, test_used_columns_with_alias);
};

TEST_F(VirtualTableTests, test_used_columns) {
  // Add testing table to the registry.
  auto tables = RegistryFactory::get().registry("table");
  auto colsUsed = std::make_shared<colsUsedTablePlugin>();
  tables->add("colsUsed1", colsUsed);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("colsUsed1", dbc, false);

  QueryData results;
  auto status = queryInternal("SELECT col1, col3 FROM colsUsed1", results, dbc);
  EXPECT_TRUE(status.ok());
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["col1"], "value1");
  EXPECT_EQ(results[0].find("col2"), results[0].end());
  EXPECT_EQ(results[0]["col3"], "value3");
  EXPECT_EQ(results[0].find("aliasToCol2"), results[0].end());
}

TEST_F(VirtualTableTests, test_used_columns_with_alias) {
  // Add testing table to the registry.
  auto tables = RegistryFactory::get().registry("table");
  auto colsUsed = std::make_shared<colsUsedTablePlugin>();
  tables->add("colsUsed2", colsUsed);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("colsUsed2", dbc, false);

  QueryData results;
  auto status =
      queryInternal("SELECT aliasToCol2 FROM colsUsed2", results, dbc);
  EXPECT_TRUE(status.ok());
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].find("col1"), results[0].end());
  EXPECT_EQ(results[0].find("col2"), results[0].end());
  EXPECT_EQ(results[0].find("col3"), results[0].end());
  EXPECT_EQ(results[0]["aliasToCol2"], "value2");
}

class colsUsedBitsetTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("col1", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("col2", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("col3", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

  ColumnAliasSet columnAliases() const override {
    return {
        {"col2", {"aliasToCol2"}},
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    TableRows results;
    auto r = make_table_row();
    if (context.isAnyColumnUsed(UsedColumnsBitset(0x1))) {
      r["col1"] = "value1";
    }
    if (context.isAnyColumnUsed(UsedColumnsBitset(0x2))) {
      r["col2"] = "value2";
    }
    if (context.isAnyColumnUsed(UsedColumnsBitset(0x4))) {
      r["col3"] = "value3";
    }
    results.push_back(std::move(r));
    return results;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_used_columns_bitset);
  FRIEND_TEST(VirtualTableTests, test_used_columns_bitset_with_alias);
};

TEST_F(VirtualTableTests, test_used_columns_bitset) {
  // Add testing table to the registry.
  auto tables = RegistryFactory::get().registry("table");
  auto colsUsed = std::make_shared<colsUsedBitsetTablePlugin>();
  tables->add("colsUsedBitset1", colsUsed);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("colsUsedBitset1", dbc, false);

  QueryData results;
  auto status =
      queryInternal("SELECT col1, col3 FROM colsUsedBitset1", results, dbc);
  EXPECT_TRUE(status.ok());
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0]["col1"], "value1");
  EXPECT_EQ(results[0].find("col2"), results[0].end());
  EXPECT_EQ(results[0]["col3"], "value3");
  EXPECT_EQ(results[0].find("aliasToCol2"), results[0].end());
}

TEST_F(VirtualTableTests, test_used_columns_bitset_with_alias) {
  // Add testing table to the registry.
  auto tables = RegistryFactory::get().registry("table");
  auto colsUsed = std::make_shared<colsUsedBitsetTablePlugin>();
  tables->add("colsUsedBitset2", colsUsed);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("colsUsedBitset2", dbc, false);

  QueryData results;
  auto status =
      queryInternal("SELECT aliasToCol2 FROM colsUsedBitset2", results, dbc);
  EXPECT_TRUE(status.ok());
  ASSERT_EQ(results.size(), 1U);
  EXPECT_EQ(results[0].find("col1"), results[0].end());
  EXPECT_EQ(results[0].find("col2"), results[0].end());
  EXPECT_EQ(results[0].find("col3"), results[0].end());
  EXPECT_EQ(results[0]["aliasToCol2"], "value2");
}

class colsUsedDefaultTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("col1", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("col2", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    auto r = make_table_row();
    if (context.defaultColumnsUsed()) {
      r["col1"] = "value1";
      r["col2"] = "value2";
    }

    TableRows result;
    result.push_back(std::move(r));
    return result;
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_used_columns_default);
};

TEST_F(VirtualTableTests, test_used_columns_default) {
  // Add testing table to the registry.
  auto tables = RegistryFactory::get().registry("table");
  auto colsUsedDefault = std::make_shared<colsUsedDefaultTablePlugin>();
  tables->add("colsUsedDefault", colsUsedDefault);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("colsUsedDefault", dbc, false);

  {
    QueryData results;
    auto status = queryInternal("SELECT * FROM colsUsedDefault", results, dbc);
    EXPECT_TRUE(status.ok());
    ASSERT_EQ(results.size(), 1U);
    EXPECT_EQ(results[0]["col1"], "value1");
    EXPECT_EQ(results[0]["col2"], "value2");
  }

  {
    QueryData results;
    auto status =
        queryInternal("SELECT col1 FROM colsUsedDefault", results, dbc);
    EXPECT_TRUE(status.ok());
    ASSERT_EQ(results.size(), 1U);
    EXPECT_TRUE(results[0]["col1"].empty());
    EXPECT_TRUE(results[0]["col2"].empty());
  }
}

/*
 * Query this with
 *  "SELECT * FROM table WHERE name IN ('alpha','beta','charlie','delta')"
 * No index columns are defined.  So if constraints are right, there
 * should be a single table scan (generate call) with no constraints passed.
 */
struct NoConstraintTestTablePlugin : public TablePlugin {
  TableColumns columns() const override {
    return {
        std::make_tuple("name", TEXT_TYPE, ColumnOptions::DEFAULT),
        std::make_tuple("straints", INTEGER_TYPE, ColumnOptions::DEFAULT),
    };
  }

  TableRows generate(QueryContext& context) override {
    scans++;

    TableRows tr;
    auto indexes = context.constraints["name"].getAll<int>(EQUALS);

    tr.push_back(make_table_row({{"name", "alpha"}, {"straints", "-1"}}));
    tr.push_back(make_table_row(
        {{"name", "beta"}, {"straints", INTEGER(indexes.size())}}));
    return tr;
  }

  // Here the goal is to expect/assume the number of scans.
  size_t scans{0};
  // add friend so test can call protected columnDefinition()
  FRIEND_TEST(VirtualTableTests, test_noindex_constraints);
};

TEST_F(VirtualTableTests, test_noindex_constraints) {
  auto dbc = SQLiteDBManager::getUnique();
  auto table_registry = RegistryFactory::get().registry("table");

  auto tablePlugin = std::make_shared<NoConstraintTestTablePlugin>();
  table_registry->add("noco", tablePlugin);
  attachTableInternal("noco", dbc, false);

  QueryData results;
  queryInternal(
      "SELECT * from noco WHERE name IN ('alpha','beta','charlie','delta')",
      results,
      dbc);
  dbc->clearAffectedTables();

  ASSERT_EQ(1U, tablePlugin->scans);
  ASSERT_EQ(2U, results.size());
  ASSERT_EQ("0", results[1]["straints"]);
}

/*
 * An OPTIMIZED column gets its whole IN list in one xFilter call. SQLite
 * calls xFilter again for every outer row of a join, and for every value of
 * an IN on another index column, and each call must still see the list.
 * Like a required column, the table returns nothing without a name.
 */
struct OptimizedInTestTablePlugin : public TablePlugin {
  TableColumns columns() const override {
    return {
        std::make_tuple(
            "name", TEXT_TYPE, ColumnOptions::INDEX | ColumnOptions::OPTIMIZED),
        std::make_tuple("id", INTEGER_TYPE, ColumnOptions::INDEX),
    };
  }

  TableRows generate(QueryContext& context) override {
    scans++;

    TableRows tr;
    auto ids = context.constraints["id"].getAll(EQUALS);
    auto id = ids.empty() ? std::string("0") : *ids.begin();
    for (const auto& name : context.constraints["name"].getAll(EQUALS)) {
      tr.push_back(make_table_row({{"name", name}, {"id", id}}));
    }
    return tr;
  }

  size_t scans{0};
};

TEST_F(VirtualTableTests, test_optimized_in_constraint_reused) {
  auto dbc = SQLiteDBManager::getUnique();
  auto table_registry = RegistryFactory::get().registry("table");

  auto tablePlugin = std::make_shared<OptimizedInTestTablePlugin>();
  table_registry->add("optin", tablePlugin);
  attachTableInternal("optin", dbc, false);

  QueryData results;
  queryInternal(
      "SELECT t.n, o.name FROM (SELECT 1 AS n UNION ALL SELECT 2) t "
      "CROSS JOIN optin o WHERE o.name IN ('alpha', 'beta')",
      results,
      dbc);
  EXPECT_EQ(2U, tablePlugin->scans);
  EXPECT_EQ(4U, results.size());

  results.clear();
  tablePlugin->scans = 0;
  queryInternal(
      "SELECT id, name FROM optin WHERE id IN (1, 2) AND name IN ('alpha', "
      "'beta')",
      results,
      dbc);
  dbc->clearAffectedTables();

  EXPECT_EQ(2U, tablePlugin->scans);
  EXPECT_EQ(4U, results.size());
}

class exceptionalTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("col1", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    throw std::runtime_error("error");
    return TableRows();
  }

 private:
  FRIEND_TEST(VirtualTableTests, test_table_exceptions);
};

TEST_F(VirtualTableTests, test_table_exceptions) {
  // Add testing table to the registry.
  auto tables = RegistryFactory::get().registry("table");
  auto exceptional = std::make_shared<exceptionalTablePlugin>();
  tables->add("exceptional", exceptional);
  auto dbc = SQLiteDBManager::getUnique();
  attachTableInternal("exceptional", dbc, false);

  auto backup_flag = FLAGS_ignore_table_exceptions;
  FLAGS_ignore_table_exceptions = true;
  {
    QueryData results;
    auto status = queryInternal("SELECT * FROM exceptional", results, dbc);
    EXPECT_FALSE(status.ok());
  }

  FLAGS_ignore_table_exceptions = false;
  {
    EXPECT_THROW(
        {
          QueryData results;
          queryInternal("SELECT * FROM exceptional", results, dbc);
        },
        std::runtime_error);
  }
  FLAGS_ignore_table_exceptions = backup_flag;
}

namespace tables {
namespace sqlite {
std::string getTableDocHint(const std::string& name);
} // namespace sqlite
} // namespace tables

class docHintTablePlugin : public TablePlugin {
 private:
  TableColumns columns() const override {
    return {
        std::make_tuple("col1", TEXT_TYPE, ColumnOptions::DEFAULT),
    };
  }

 public:
  TableRows generate(QueryContext& context) override {
    return TableRows();
  }
};

TEST_F(VirtualTableTests, test_table_doc_hint) {
  // A built-in table links to the osquery schema.
  EXPECT_EQ(tables::sqlite::getTableDocHint("processes"),
            "Please see the table documentation: "
            "https://osquery.io/schema/#processes");

  // A table provided by an extension is not in the osquery schema. Create the
  // connection before registering the table, since getUnique() attaches every
  // registered table as a non-extension table.
  auto dbc = SQLiteDBManager::getUnique();
  auto registry = RegistryFactory::get().registry("table");
  registry->add("doc_hint_extension_table",
                std::make_shared<docHintTablePlugin>());
  attachTableInternal("doc_hint_extension_table", dbc, true);

  auto hint = tables::sqlite::getTableDocHint("doc_hint_extension_table");
  EXPECT_EQ(hint.find("osquery.io"), std::string::npos) << hint;
  EXPECT_NE(hint.find("provided by an extension"), std::string::npos) << hint;
}

} // namespace osquery
