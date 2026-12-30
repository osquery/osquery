/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/utils/system/system.h>

#include <algorithm>

#include <boost/algorithm/string/case_conv.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <gtest/gtest.h>

#include <osquery/core/flags.h>
#include <osquery/core/system.h>
#include <osquery/registry/registry_interface.h>
#include <osquery/sql/sql.h>
#include <osquery/tables/system/windows/registry.h>
#include <osquery/tests/test_util.h>
#include <osquery/utils/conversions/windows/strings.h>
#include <osquery/utils/scope_guard.h>

namespace osquery {
namespace tables {

class RegistryTablesTest : public testing::Test {
 protected:
  void SetUp() override {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();
  }
};

const std::string kTestKey = "HKEY_LOCAL_MACHINE\\SOFTWARE";
const std::string kTestSpecificKey =
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control "
    "Panel";
const std::string kInvalidTestKey = "HKEY_LOCAL_MACHINE\\PATH\\to\\madeup\\key";

TEST_F(RegistryTablesTest, test_registry_existing_key) {
  QueryData results;
  auto ret = queryKey(kTestKey, results);
  EXPECT_TRUE(ret.ok());
  EXPECT_TRUE(results.size() > 0);
}

TEST_F(RegistryTablesTest, test_expand_registry_globs) {
  std::set<std::string> results;
  auto s = expandRegistryGlobs(kTestSpecificKey + kRegSep + '%', results);
  ASSERT_TRUE(s.ok());
  EXPECT_FALSE(results.empty());

  // Calls should reset the output variable.
  s = expandRegistryGlobs("", results);
  EXPECT_TRUE(results.empty());
}

TEST_F(RegistryTablesTest, test_query_multiple_registry_keys) {
  QueryData test_results;
  auto s = queryMultipleRegistryKeys({kTestKey}, test_results);
  ASSERT_TRUE(s.ok());
  EXPECT_FALSE(test_results.empty());

  QueryData test_specific_results;
  s = queryMultipleRegistryKeys({kTestSpecificKey}, test_specific_results);
  ASSERT_TRUE(s.ok());
  EXPECT_FALSE(test_specific_results.empty());

  QueryData results;
  s = queryMultipleRegistryKeys({kTestKey, kTestSpecificKey}, results);
  ASSERT_TRUE(s.ok());
  EXPECT_EQ(results.size(), test_results.size() + test_specific_results.size());
}

TEST_F(RegistryTablesTest, test_query_multiple_registry_paths) {
  QueryData test_results;
  auto s = queryMultipleRegistryPaths({kTestKey}, test_results);
  ASSERT_TRUE(s.ok());
  EXPECT_FALSE(test_results.empty());

  QueryData test_specific_results;
  s = queryMultipleRegistryPaths({kTestSpecificKey}, test_specific_results);
  ASSERT_TRUE(s.ok());
  EXPECT_FALSE(test_specific_results.empty());

  QueryData results;
  s = queryMultipleRegistryPaths({kTestKey, kTestSpecificKey}, results);
  ASSERT_TRUE(s.ok());
  EXPECT_EQ(results.size(), test_results.size() + test_specific_results.size());
}

TEST_F(RegistryTablesTest, test_registry_non_existing_key) {
  QueryData results;
  auto ret = queryKey(kInvalidTestKey, results);
  EXPECT_FALSE(ret.ok());
  EXPECT_TRUE(results.size() == 0);
}

TEST_F(RegistryTablesTest, test_explode_registry_path_normal) {
  auto path = "HKEY_LOCAL_MACHINE\\PATH\\to\\madeup\\key";
  std::string rKey;
  std::string rHive;

  explodeRegistryPath(kInvalidTestKey, rHive, rKey);
  EXPECT_TRUE(rKey == "PATH\\to\\madeup\\key");
  EXPECT_TRUE(rHive == "HKEY_LOCAL_MACHINE");
}

TEST_F(RegistryTablesTest, test_registry_or_clause) {
  SQL result1("SELECT * FROM registry WHERE key = \"" + kTestKey + "\"");
  SQL result2("SELECT * FROM registry WHERE key = \"" + kTestSpecificKey +
              "\"");
  SQL combinedResults("SELECT * FROM registry WHERE key = \"" + kTestKey +
                      "\" OR key = \"" + kTestSpecificKey + "\"");

  EXPECT_TRUE(result1.rows().size() > 0);
  EXPECT_TRUE(result2.rows().size() > 0);
  EXPECT_TRUE(combinedResults.rows().size() ==
              result1.rows().size() + result2.rows().size());
  std::sort(result1.rows().begin(), result1.rows().end());
  std::sort(result2.rows().begin(), result2.rows().end());
  std::sort(combinedResults.rows().begin(), combinedResults.rows().end());
  EXPECT_TRUE(std::includes(combinedResults.rows().begin(),
                            combinedResults.rows().end(),
                            result1.rows().begin(),
                            result1.rows().end()));
  EXPECT_TRUE(std::includes(combinedResults.rows().begin(),
                            combinedResults.rows().end(),
                            result2.rows().begin(),
                            result2.rows().end()));
}

TEST_F(RegistryTablesTest, test_explode_registry_path_just_hive) {
  auto path = "HKEY_LOCAL_MACHINE";
  std::string rKey;
  std::string rHive;

  explodeRegistryPath(path, rHive, rKey);
  EXPECT_TRUE(rKey == "");
  EXPECT_TRUE(rHive == "HKEY_LOCAL_MACHINE");

  path = "HKEY_LOCAL_MACHINE\\";
  explodeRegistryPath(path, rHive, rKey);
  EXPECT_TRUE(rKey == "");
  EXPECT_TRUE(rHive == "HKEY_LOCAL_MACHINE");
}

TEST_F(RegistryTablesTest, test_basic_registry_globbing) {
  auto testKey = kTestKey + "\\Micro%\\%";
  SQL results("select * from registry where key like \"" + testKey + "\"");
  EXPECT_TRUE(results.rows().size() > 1);
  std::for_each(
      results.rows().begin(), results.rows().end(), [&](const auto& row) {
        auto key = row.at("key");
        EXPECT_TRUE(boost::starts_with(key, kTestKey + "\\Micro"));
        EXPECT_TRUE(std::count(key.begin(), key.end(), '\\') == 3);
      });
}

TEST_F(RegistryTablesTest, test_recursive_registry_globbing) {
  auto testKey = kTestSpecificKey + "\\%%";
  SQL results("select * from registry where key like \"" + testKey + "\"");
  EXPECT_TRUE(results.rows().size() > 1);
  std::for_each(
      results.rows().begin(), results.rows().end(), [&](const auto& row) {
        auto key = row.at("key");
        EXPECT_TRUE(boost::starts_with(key, kTestSpecificKey));
        EXPECT_TRUE(std::count(key.begin(), key.end(), '\\') >= 6);
      });
}

TEST_F(RegistryTablesTest, test_registry_path_query_no_separators) {
  std::string testPath = "HKEY_LOCAL_MACHINE";
  SQL results("select * from registry where path like \"" + testPath + "%\"");
  EXPECT_TRUE(results.rows().size() > 1);
  std::for_each(
      results.rows().begin(), results.rows().end(), [&](const auto& row) {
        auto path = row.at("path");
        EXPECT_TRUE(boost::starts_with(path, testPath));
        EXPECT_TRUE(std::count(path.begin(), path.end(), '\\') == 1);
      });
}

TEST_F(RegistryTablesTest, test_registry_path_query_matches_key_data) {
  SQL keyResults("select * from registry where key = \"" + kTestKey + "\"");
  SQL pathResults("select * from registry where path like \"" + kTestKey +
                  kRegSep + "%\"");
  EXPECT_TRUE(keyResults.rows().size() > 1);
  EXPECT_TRUE(pathResults.rows().size() == keyResults.rows().size());
  std::for_each(
      keyResults.rows().begin(), keyResults.rows().end(), [&](const auto& row) {
        SQL results("select * from registry where path = \"" + row.at("path") +
                    "\"");
        EXPECT_TRUE(results.rows().size() == 1);
        EXPECT_TRUE(row == results.rows()[0]);
      });
}

TEST_F(RegistryTablesTest, test_get_username_from_key) {
  Status status;
  std::string username;
  std::set<std::string> badKeys = {
      "HKEY_USERS\\Some\\Key",
      "HKEY_USERS\\",
      "HKEY_USERS",
      "HKEY_LOCAL_MACHINE\\Some\\Key",
  };

  status = getUsernameFromKey("HKEY_USERS\\S-1-5-19\\Some\\Key", username);
  EXPECT_TRUE(status.ok());
  status = getUsernameFromKey("hkey_users\\S-1-5-19\\Some\\Key", username);
  EXPECT_TRUE(status.ok());
  for (const auto& key : badKeys) {
    status = getUsernameFromKey(key, username);
    EXPECT_FALSE(status.ok());
  }
}

TEST_F(RegistryTablesTest, test_populate_subkeys_valid_key) {
  Status status;
  std::set<std::string> validKey = {"HKEY_CURRENT_USER\\AppEvents"};

  status = populateSubkeys(validKey, false);
  EXPECT_TRUE(status.ok());
  EXPECT_TRUE(validKey.size() > 1);
}

TEST_F(RegistryTablesTest, test_populate_subkeys_invalid_key) {
  Status status;
  std::string invalidKey = "HKEY_LOCAL_MACHINE\\Some\\Key";
  std::set<std::string> badKey = {invalidKey};

  status = populateSubkeys(badKey, false);
  EXPECT_TRUE(status.ok());
  EXPECT_TRUE(badKey.size() == 1);
  EXPECT_TRUE(badKey.count(invalidKey));
}

TEST_F(RegistryTablesTest, test_populate_subkeys_invalid_middle_key) {
  Status status;
  std::string validKey1 = "HKEY_LOCAL_MACHINE\\SYSTEM\\ResourceManager";
  std::string validKey2 = "HKEY_USERS\\.DEFAULT\\System";
  std::string invalidKey = "HKEY_LOCAL_MACHINE\\Some\\Key";
  const std::set<std::string> origKeys = {
      validKey1,
      invalidKey,
      validKey2,
  };

  std::set<std::string> keys{origKeys.cbegin(), origKeys.cend()};

  status = populateSubkeys(keys, false);
  EXPECT_TRUE(status.ok());
  EXPECT_TRUE(origKeys.size() < keys.size());
  keys.erase(validKey1);
  keys.erase(invalidKey);
  keys.erase(validKey2);
  EXPECT_TRUE(
      std::any_of(keys.begin(), keys.end(), [&](const std::string& key) {
        return boost::starts_with(key, validKey1);
      }));
  EXPECT_TRUE(
      std::none_of(keys.begin(), keys.end(), [&](const std::string& key) {
        return boost::starts_with(key, invalidKey);
      }));
  EXPECT_TRUE(
      std::any_of(keys.begin(), keys.end(), [&](const std::string& key) {
        return boost::starts_with(key, validKey2);
      }));
}

TEST_F(RegistryTablesTest, test_registry_name_and_path_are_case_insensitive) {
  // Only the value name is lowercased; the hive is resolved separately.
  const std::string kCurrentVersionKey =
      "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion";

  SQL baseline("select * from registry where key = \"" + kCurrentVersionKey +
               "\"");
  ASSERT_FALSE(baseline.rows().empty());

  const auto entry = std::find_if(
      baseline.rows().begin(), baseline.rows().end(), [](const auto& row) {
        const auto& name = row.at("name");
        return !name.empty() && boost::to_lower_copy(name) != name;
      });
  ASSERT_NE(entry, baseline.rows().end());
  const auto loweredName = boost::to_lower_copy(entry->at("name"));
  // A subkey and a value may share a name, and then also a path, so pin the
  // row by type as well.
  const auto typeClause = " and type = \"" + entry->at("type") + "\"";

  SQL nameResults("select * from registry where key = \"" + kCurrentVersionKey +
                  "\" and name = \"" + loweredName + "\"" + typeClause);
  ASSERT_EQ(nameResults.rows().size(), std::size_t{1});
  EXPECT_EQ(nameResults.rows()[0].at("name"), entry->at("name"));

  SQL pathResults("select * from registry where path = \"" +
                  kCurrentVersionKey + kRegSep + loweredName + "\"" +
                  typeClause);
  ASSERT_EQ(pathResults.rows().size(), std::size_t{1});
  EXPECT_EQ(pathResults.rows()[0].at("path"), entry->at("path"));
}

TEST_F(RegistryTablesTest, test_registry_maximum_length_names) {
  // The registry accepts a subkey name of 255 characters and a value name of
  // 16383, so the enumeration has to report both rather than stop on them.
  const std::wstring test_subkey = L"Software\\osquery_registry_name_length";
  const std::string test_key =
      "HKEY_CURRENT_USER\\Software\\osquery_registry_name_length";
  const std::string max_subkey_name(255, 'a');
  const std::string max_value_name(16383, 'b');

  RegDeleteTreeW(HKEY_CURRENT_USER, test_subkey.c_str());

  HKEY key_handle = nullptr;
  ASSERT_EQ(RegCreateKeyExW(HKEY_CURRENT_USER,
                            test_subkey.c_str(),
                            0,
                            nullptr,
                            0,
                            KEY_READ | KEY_WRITE,
                            nullptr,
                            &key_handle,
                            nullptr),
            ERROR_SUCCESS);
  auto const key_manager = scope_guard::create([&key_handle, &test_subkey]() {
    RegCloseKey(key_handle);
    RegDeleteTreeW(HKEY_CURRENT_USER, test_subkey.c_str());
  });

  const std::wstring value_data = L"data";
  const auto value_data_size =
      static_cast<DWORD>((value_data.size() + 1) * sizeof(wchar_t));
  const auto set_value = [&](const std::wstring& name) {
    return RegSetValueExW(key_handle,
                          name.c_str(),
                          0,
                          REG_SZ,
                          reinterpret_cast<const BYTE*>(value_data.c_str()),
                          value_data_size);
  };

  ASSERT_EQ(set_value(L"short_value"), ERROR_SUCCESS);
  ASSERT_EQ(set_value(std::wstring(max_value_name.size(), L'b')),
            ERROR_SUCCESS);

  HKEY subkey_handle = nullptr;
  ASSERT_EQ(RegCreateKeyExW(key_handle,
                            std::wstring(max_subkey_name.size(), L'a').c_str(),
                            0,
                            nullptr,
                            0,
                            KEY_READ,
                            nullptr,
                            &subkey_handle,
                            nullptr),
            ERROR_SUCCESS);
  RegCloseKey(subkey_handle);

  QueryData results;
  const auto status = queryKey(test_key, results);
  ASSERT_TRUE(status.ok()) << status.getMessage();

  const auto count_rows = [&results](const std::string& name,
                                     const std::string& type) {
    return std::count_if(results.begin(), results.end(), [&](const Row& row) {
      return row.at("name") == name && row.at("type") == type;
    });
  };

  EXPECT_EQ(count_rows(max_subkey_name, "subkey"), 1);
  EXPECT_EQ(count_rows(max_value_name, "REG_SZ"), 1);
  // The subkey enumeration runs first, so a name it stops on takes the values
  // with it.
  EXPECT_EQ(count_rows("short_value", "REG_SZ"), 1);

  // The data is read with a second call that takes the value name, so check
  // that it also copes with a name of the maximum length.
  const auto max_value_row =
      std::find_if(results.begin(), results.end(), [&](const Row& row) {
        return row.at("name") == max_value_name;
      });
  ASSERT_NE(max_value_row, results.end());
  EXPECT_EQ(max_value_row->at("data"), "data");
}

TEST_F(RegistryTablesTest, test_registry_zero_length_values) {
  const auto subkey = L"Software\\osquery_registry_empty_values_" +
                      std::to_wstring(GetCurrentProcessId());
  HKEY key = nullptr;
  DWORD disposition = 0;
  ASSERT_EQ(RegCreateKeyExW(HKEY_CURRENT_USER,
                            subkey.c_str(),
                            0,
                            nullptr,
                            REG_OPTION_VOLATILE,
                            KEY_READ | KEY_WRITE,
                            nullptr,
                            &key,
                            &disposition),
            ERROR_SUCCESS);
  const auto cleanup = scope_guard::create([&]() {
    RegCloseKey(key);
    if (disposition == REG_CREATED_NEW_KEY) {
      RegDeleteKeyW(HKEY_CURRENT_USER, subkey.c_str());
    }
  });
  ASSERT_EQ(disposition, REG_CREATED_NEW_KEY);

  // Two empty values exercise continuation regardless of enumeration order.
  ASSERT_EQ(RegSetValueExW(key, L"first", 0, REG_BINARY, nullptr, 0),
            ERROR_SUCCESS);
  ASSERT_EQ(RegSetValueExW(key, L"second", 0, REG_BINARY, nullptr, 0),
            ERROR_SUCCESS);
  const BYTE data = 1;
  ASSERT_EQ(RegSetValueExW(key, L"normal", 0, REG_BINARY, &data, sizeof(data)),
            ERROR_SUCCESS);

  QueryData results;
  const auto status =
      queryKey("HKEY_CURRENT_USER\\" + wstringToString(subkey), results);
  ASSERT_TRUE(status.ok()) << status.getMessage();
  ASSERT_EQ(results.size(), 3U);
  for (const auto& name : {"first", "second", "normal"}) {
    const auto it =
        std::find_if(results.begin(), results.end(), [&](const Row& row) {
          return row.at("name") == name;
        });
    ASSERT_NE(it, results.end()) << name;
    EXPECT_EQ(it->at("type"), "REG_BINARY");
    EXPECT_EQ(it->at("data"), it->at("name") == "normal" ? "01" : "");
  }
}

TEST_F(RegistryTablesTest, test_registry_hive_is_case_insensitive) {
  // The hive has its own lookup, so it needs its own coverage.
  QueryData canonical;
  auto ret = queryKey(kTestKey, canonical);
  ASSERT_TRUE(ret.ok());
  ASSERT_FALSE(canonical.empty());

  QueryData lowercasedHive;
  ret = queryKey("hkey_local_machine" + kRegSep + "SOFTWARE", lowercasedHive);
  ASSERT_TRUE(ret.ok());
  EXPECT_EQ(lowercasedHive.size(), canonical.size());

  SQL results("select * from registry where key = \"hkey_local_machine" +
              kRegSep + "SOFTWARE\"");
  EXPECT_FALSE(results.rows().empty());
}
} // namespace tables
} // namespace osquery
