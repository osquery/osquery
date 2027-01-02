/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for interface_details
// Spec file: specs/interface_details.table

#include <charconv>
#include <cstdint>
#include <system_error>

#include <osquery/tests/integration/tables/helper.h>
#include <osquery/utils/conversions/tryto.h>

#include <osquery/utils/info/platform_type.h>

#include <osquery/logger/logger.h>

#ifdef OSQUERY_WINDOWS
#include <osquery/core/windows/wmi.h>
#endif

namespace osquery {
namespace table_tests {

class InterfaceDetailsTest : public testing::Test {
  protected:
    void SetUp() override {
      setUpEnvironment();
    }
};

TEST_F(InterfaceDetailsTest, test_sanity) {
#ifdef OSQUERY_WINDOWS
  LOG(INFO) << "Test failing on Windows, temporarily disabled";
  return;
#endif

  QueryData const rows = execute_query("select * from interface_details");
  auto verify_non_negative_or_empty = [](std::string const& value) {
    if (value.empty()) {
      return isPlatform(PlatformType::TYPE_WINDOWS);
    }
    auto cast_result = tryTo<int64_t>(value);
    if (!cast_result) {
      return false;
    }
    return cast_result.get() >= 0;
  };
  auto verify_non_empty_string_or_empty_on_win = [](std::string const& value) {
    if (value.empty()) {
      return isPlatform(PlatformType::TYPE_WINDOWS);
    }
    return true;
  };
#ifdef OSQUERY_WINDOWS
  auto verify_int_or_empty_on_win = [](std::string const& value) {
    if (value.empty()) {
      return isPlatform(PlatformType::TYPE_WINDOWS);
    }
    auto cast_result = tryTo<int64_t>(value);
    if (!cast_result) {
      return false;
    }
    return true;
  };
  auto verify_bool_or_empty_on_win = [](std::string const& value) {
    if (value.empty()) {
      return isPlatform(PlatformType::TYPE_WINDOWS);
    }
    if (value != "1" && value != "0") {
      return false;
    }
    return true;
  };
#endif
  auto const row_map = ValidationMap{
      {"interface", NonEmptyString},
      {"mac", verify_non_empty_string_or_empty_on_win},
      {"type", NonNegativeInt},
      {"mtu", verify_non_empty_string_or_empty_on_win},
      {"metric", NonNegativeInt},
      {"flags", NonNegativeInt},
      {"ipackets", verify_non_negative_or_empty},
      {"opackets", verify_non_negative_or_empty},
      {"ibytes", verify_non_negative_or_empty},
      {"obytes", verify_non_negative_or_empty},
      {"ierrors", verify_non_negative_or_empty},
      {"oerrors", verify_non_negative_or_empty},
      {"idrops", verify_non_negative_or_empty},
      {"odrops", verify_non_negative_or_empty},
      {"collisions", NonNegativeOrErrorInt},
      {"last_change", IntType},
#ifdef OSQUERY_POSIX
      {"link_speed", NonNegativeInt},
#endif
#ifdef OSQUERY_LINUX
      {"pci_slot", NormalType},
#endif
#ifdef OSQUERY_WINDOWS
      {"friendly_name", NormalType},
      {"description", NormalType},
      {"manufacturer", NormalType},
      {"connection_id", NormalType},
      {"connection_status", verify_int_or_empty_on_win},
      {"enabled", verify_bool_or_empty_on_win},
      {"physical_adapter", verify_bool_or_empty_on_win},
      {"speed", verify_non_negative_or_empty},
      {"service", NormalType},
      {"dhcp_enabled", verify_bool_or_empty_on_win},
      {"dhcp_lease_expires", NormalType},
      {"dhcp_lease_obtained", NormalType},
      {"dhcp_server", NormalType},
      {"dns_domain", NormalType},
      {"dns_domain_suffix_search_order", NormalType},
      {"dns_host_name", NormalType},
      {"dns_server_search_order", NormalType},
#endif
  };
  validate_rows(rows, row_map);
}

#ifdef OSQUERY_WINDOWS
TEST_F(InterfaceDetailsTest, test_speed) {
  const auto columns = execute_query("PRAGMA table_info(interface_details)");
  bool found_speed = false;
  for (const auto& column : columns) {
    if (column.at("name") == "speed") {
      EXPECT_EQ(column.at("type"), "BIGINT");
      found_speed = true;
    }
  }
  EXPECT_TRUE(found_speed);

  const auto rows = execute_query(
      "SELECT speed FROM interface_details WHERE speed IS NOT NULL");
  for (const auto& row : rows) {
    const auto speed = tryTo<int64_t>(row.at("speed"));
    ASSERT_TRUE(speed);
    EXPECT_GE(speed.get(), 0);
    EXPECT_LT(speed.get(), INT64_MAX);
  }
}

TEST_F(InterfaceDetailsTest, test_speed_matches_wmi) {
  const auto rows =
      execute_query("SELECT interface, speed FROM interface_details");
  for (const auto& row : rows) {
    const auto& interface_index = row.at("interface");
    const auto req = WmiRequest::CreateWmiRequest(
        "SELECT Speed FROM Win32_NetworkAdapter WHERE InterfaceIndex = " +
        interface_index);
    ASSERT_TRUE(req);

    // Read the raw WMI string independently of the integer getters.
    std::string wmi_speed;
    bool available = false;
    if (!req->results().empty() &&
        req->results().front().GetString("Speed", wmi_speed).ok()) {
      uint64_t value = 0;
      const auto end = wmi_speed.data() + wmi_speed.size();
      const auto result = std::from_chars(wmi_speed.data(), end, value);
      available = result.ec == std::errc{} && result.ptr == end &&
                  value < static_cast<uint64_t>(INT64_MAX);
    }

    // Link speed can change between queries, so only compare availability.
    EXPECT_EQ(!row.at("speed").empty(), available)
        << "interface " << interface_index << ", WMI speed \"" << wmi_speed
        << "\"";
  }
}
#endif

} // namespace table_tests
} // namespace osquery
