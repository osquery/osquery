/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <boost/algorithm/hex.hpp>
#include <boost/endian/conversion.hpp>
#include <gtest/gtest.h>

#include <osquery/tables/system/linux/tpm_info.h>

namespace osquery {
namespace tables {

namespace {

void putUint32(std::string& out, std::uint32_t value) {
  unsigned char bytes[4];
  boost::endian::store_big_u32(bytes, value);
  out.append(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

/// A TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES) response holding `properties`.
std::string propertiesResponse(
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& properties,
    bool more_data = false,
    std::uint32_t rc = 0) {
  std::string body;
  body.push_back(more_data ? 1 : 0);
  putUint32(body, 6); // TPM_CAP_TPM_PROPERTIES
  putUint32(body, static_cast<std::uint32_t>(properties.size()));
  for (const auto& property : properties) {
    putUint32(body, property.first);
    putUint32(body, property.second);
  }

  std::string response{"\x80\x01", 2}; // TPM_ST_NO_SESSIONS
  putUint32(response, static_cast<std::uint32_t>(10 + body.size()));
  putUint32(response, rc);
  return response + body;
}

/// The fixed properties swtpm 0.10.2 reports, as tpm2_getcap shows them.
const std::vector<std::pair<std::uint32_t, std::uint32_t>> kSwtpmFixed{
    {0x100, 0x322E3000}, // TPM2_PT_FAMILY_INDICATOR "2.0"
    {0x101, 0}, // TPM2_PT_LEVEL
    {0x102, 0xB7}, // TPM2_PT_REVISION 1.83
    {0x103, 0x19}, // TPM2_PT_DAY_OF_YEAR
    {0x104, 0x7E8}, // TPM2_PT_YEAR
    {0x105, 0x49424D00}, // TPM2_PT_MANUFACTURER "IBM"
    {0x106, 0x53572020}, // TPM2_PT_VENDOR_STRING_1 "SW  "
    {0x107, 0x2054504D}, // TPM2_PT_VENDOR_STRING_2 " TPM"
    {0x108, 0}, // TPM2_PT_VENDOR_STRING_3
    {0x109, 0}, // TPM2_PT_VENDOR_STRING_4
    {0x10A, 0x1}, // TPM2_PT_VENDOR_TPM_TYPE
    {0x10B, 0x20240125}, // TPM2_PT_FIRMWARE_VERSION_1
    {0x10C, 0x120000}, // TPM2_PT_FIRMWARE_VERSION_2
    {0x10D, 0x400}, // TPM2_PT_INPUT_BUFFER
};

/// swtpm 0.10.2 (Fedora 44, aarch64), answering
/// GetCapability(TPM_CAP_TPM_PROPERTIES, 0x100, 0x80) and (0x200, 2). tpm_info
/// now asks for only the 13 fixed properties it uses, but this longer answer
/// is still a valid one to that request.
const std::string kSwtpmFixedResponseHex =
    "8001000001830000000000000000060000002e00000100322e30000000010100"
    "00000000000102000000b7000001030000001900000104000007e80000010549"
    "424d000000010653572020000001072054504d00000108000000000000010900"
    "0000000000010a000000010000010b202401250000010c001200000000010d00"
    "0004000000010e000000030000010f0000000700000110000000030000011100"
    "00004000000112000000180000011300000003000001140000ffff0000011600"
    "0000000000011700000800000001180000000600000119000010000000011a00"
    "00000d0000011b000000060000011c000001000000011d000000ff0000011e00"
    "0010000000011f0000100000000120000000400000012100000a8c0000012200"
    "0001940000012300000001000001240000000000000125000001060000012600"
    "00001900000127000007e80000012800000080000001290000006e0000012a00"
    "00006e0000012b000000000000012c000004000000012d000000000000012e00"
    "000400";
const std::string kSwtpmVarResponseHex =
    "8001000000230000000001000000060000000200000200000004000000020180"
    "00000f";

std::string fromHex(const std::string& hex) {
  // Throws on an odd-length or non-hex string, so a damaged recording fails
  // the test instead of parsing as something else.
  return boost::algorithm::unhex(hex);
}

Tpm2Properties parse(const std::string& response) {
  Tpm2Properties properties;
  bool more_data = false;
  EXPECT_TRUE(
      tpm2ParsePropertiesResponse(response, properties, more_data).ok());
  return properties;
}

} // namespace

class TpmInfoTests : public testing::Test {};

TEST_F(TpmInfoTests, get_properties_command) {
  EXPECT_EQ(tpm2GetPropertiesCommand(kTpm2PtFixed, 0x80),
            std::string("\x80\x01"
                        "\x00\x00\x00\x16"
                        "\x00\x00\x01\x7A"
                        "\x00\x00\x00\x06"
                        "\x00\x00\x01\x00"
                        "\x00\x00\x00\x80",
                        22));
}

TEST_F(TpmInfoTests, tpm2_fixed_properties) {
  Row row;
  tpm2PropertiesToRow(parse(propertiesResponse(kSwtpmFixed)), row);

  EXPECT_EQ(row["spec_version"], "2.0, 0, 1.83");
  EXPECT_EQ(row["manufacturer_id"], "1229081856");
  EXPECT_EQ(row["manufacturer_name"], "IBM");
  EXPECT_EQ(row["product_name"], "SW   TPM");
  EXPECT_EQ(row["manufacturer_version"], "8228.293.18.0");

  // Without the variable properties, the state columns are left unset.
  EXPECT_EQ(row.count("enabled"), 0U);
  EXPECT_EQ(row.count("activated"), 0U);
  EXPECT_EQ(row.count("owned"), 0U);
}

TEST_F(TpmInfoTests, tpm2_hardware_style_values) {
  // Values shaped like an Infineon SLB9670's: a vendor string that ends in a
  // NUL, and a firmware version whose low 16-bit part is 0.
  Row row;
  tpm2PropertiesToRow(parse(propertiesResponse({
                          {0x100, 0x322E3000},
                          {0x101, 0},
                          {0x102, 0x74}, // 1.16
                          {0x105, 0x49465800},
                          {0x106, 0x534C4239},
                          {0x107, 0x36373000},
                          {0x108, 0},
                          {0x109, 0},
                          {0x10B, 0x00070055},
                          {0x10C, 0x11CB0000},
                      })),
                      row);

  EXPECT_EQ(row["spec_version"], "2.0, 0, 1.16");
  EXPECT_EQ(row["manufacturer_id"], "1229346816");
  EXPECT_EQ(row["manufacturer_name"], "IFX");
  EXPECT_EQ(row["product_name"], "SLB9670");
  EXPECT_EQ(row["manufacturer_version"], "7.85.4555.0");
}

TEST_F(TpmInfoTests, tpm2_state_properties) {
  auto state = [](std::uint32_t permanent, std::uint32_t startup_clear) {
    Row row;
    tpm2PropertiesToRow(parse(propertiesResponse({
                            {0x200, permanent},
                            {0x201, startup_clear},
                        })),
                        row);
    return row;
  };

  // A freshly started TPM: all hierarchies enabled, no owner authorization.
  auto row = state(0, 0x8000000F);
  EXPECT_EQ(row["enabled"], "1");
  EXPECT_EQ(row["activated"], "1");
  EXPECT_EQ(row["owned"], "0");

  // ownerAuthSet
  EXPECT_EQ(state(0x1, 0x8000000F)["owned"], "1");

  // The storage or endorsement hierarchy disabled.
  EXPECT_EQ(state(0, 0x8000000D)["enabled"], "0");
  EXPECT_EQ(state(0, 0x8000000B)["enabled"], "0");
  // Only the platform hierarchy disabled.
  EXPECT_EQ(state(0, 0x8000000E)["enabled"], "1");
}

TEST_F(TpmInfoTests, swtpm_recorded_responses) {
  Tpm2Properties properties;
  bool more_data = true;
  ASSERT_TRUE(tpm2ParsePropertiesResponse(
                  fromHex(kSwtpmFixedResponseHex), properties, more_data)
                  .ok());
  EXPECT_FALSE(more_data);
  EXPECT_EQ(properties.size(), 46U);

  // The state properties come with moreData set: the TPM has more after them.
  ASSERT_TRUE(tpm2ParsePropertiesResponse(
                  fromHex(kSwtpmVarResponseHex), properties, more_data)
                  .ok());
  EXPECT_TRUE(more_data);

  Row row;
  tpm2PropertiesToRow(properties, row);
  EXPECT_EQ(row["spec_version"], "2.0, 0, 1.83");
  EXPECT_EQ(row["manufacturer_id"], "1229081856");
  EXPECT_EQ(row["manufacturer_name"], "IBM");
  EXPECT_EQ(row["product_name"], "SW   TPM");
  EXPECT_EQ(row["manufacturer_version"], "8228.293.18.0");
  EXPECT_EQ(row["enabled"], "1");
  EXPECT_EQ(row["activated"], "1");
  // TPM2_PT_PERMANENT is 0x4: lockoutAuthSet, but no owner authorization.
  EXPECT_EQ(row["owned"], "0");
}

TEST_F(TpmInfoTests, read_properties_from_recorded_tpm) {
  std::vector<std::string> commands;
  auto const tpm = [&commands](const std::string& command,
                               std::string& response) {
    commands.push_back(command);
    response = fromHex(
        command == tpm2GetPropertiesCommand(kTpm2PtFixed, kTpm2PtFixedCount)
            ? kSwtpmFixedResponseHex
            : kSwtpmVarResponseHex);
    return Status::success();
  };

  Tpm2Properties properties;
  ASSERT_TRUE(
      tpm2ReadProperties(tpm, kTpm2PtFixed, kTpm2PtFixedCount, properties)
          .ok());
  ASSERT_TRUE(tpm2ReadProperties(tpm, kTpm2PtVar, 2, properties).ok());

  // Neither the properties past 0x10C in the first response nor moreData on
  // the state properties leads to another request: both ranges are complete.
  EXPECT_EQ(commands.size(), 2U);
  EXPECT_EQ(properties.size(), 15U);
}

TEST_F(TpmInfoTests, read_properties_in_parts) {
  // A TPM that returns at most two properties per response.
  std::vector<std::uint32_t> starts;
  auto const tpm = [&starts](const std::string& command,
                             std::string& response) {
    std::uint32_t first = 0;
    for (std::size_t i = 14; i < 18; ++i) {
      first = (first << 8) | static_cast<unsigned char>(command[i]);
    }
    starts.push_back(first);
    std::vector<std::pair<std::uint32_t, std::uint32_t>> batch;
    for (auto tag = first; tag < first + 2 && tag <= 0x104; ++tag) {
      batch.emplace_back(tag, tag * 10);
    }
    response = propertiesResponse(batch, first + 2 <= 0x104);
    return Status::success();
  };

  Tpm2Properties properties;
  ASSERT_TRUE(tpm2ReadProperties(tpm, kTpm2PtFixed, 0x80, properties).ok());
  EXPECT_EQ(starts, (std::vector<std::uint32_t>{0x100, 0x102, 0x104}));
  EXPECT_EQ(properties.size(), 5U);
  EXPECT_EQ(properties[0x104], 0x104U * 10);
}

TEST_F(TpmInfoTests, read_properties_stops_past_the_range) {
  // The TPM carries on into the next group, and claims more data.
  int requests = 0;
  auto const tpm = [&requests](const std::string&, std::string& response) {
    ++requests;
    response = propertiesResponse({{0x100, 1}, {0x101, 2}, {0x200, 3}}, true);
    return Status::success();
  };

  Tpm2Properties properties;
  ASSERT_TRUE(tpm2ReadProperties(tpm, kTpm2PtFixed, 0x80, properties).ok());
  EXPECT_EQ(requests, 1);
  EXPECT_EQ(properties.size(), 2U);
  EXPECT_EQ(properties.count(0x200), 0U);
}

TEST_F(TpmInfoTests, read_properties_fails_without_progress) {
  // A TPM that always claims more data but keeps returning the same property.
  int requests = 0;
  auto const tpm = [&requests](const std::string&, std::string& response) {
    ++requests;
    response = propertiesResponse({{0x100, 1}}, true);
    return Status::success();
  };

  Tpm2Properties properties;
  EXPECT_FALSE(tpm2ReadProperties(tpm, kTpm2PtFixed, 0x80, properties).ok());
  EXPECT_EQ(requests, 2);
  EXPECT_EQ(properties.size(), 1U);
}

TEST_F(TpmInfoTests, read_properties_fails_when_the_budget_runs_out) {
  // A TPM that returns one property per response, always with moreData set,
  // over a range longer than the request budget.
  int requests = 0;
  auto const tpm = [&requests](const std::string& command,
                               std::string& response) {
    ++requests;
    std::uint32_t first = 0;
    for (std::size_t i = 14; i < 18; ++i) {
      first = (first << 8) | static_cast<unsigned char>(command[i]);
    }
    response = propertiesResponse({{first, first}}, true);
    return Status::success();
  };

  Tpm2Properties properties;
  EXPECT_FALSE(tpm2ReadProperties(tpm, kTpm2PtFixed, 0x80, properties).ok());
  EXPECT_EQ(requests, 16);
  // What did come back is kept.
  EXPECT_EQ(properties.size(), 16U);

  // The same TPM is read in full when the range fits the budget, as the
  // properties tpm_info uses do.
  requests = 0;
  properties.clear();
  EXPECT_TRUE(
      tpm2ReadProperties(tpm, kTpm2PtFixed, kTpm2PtFixedCount, properties)
          .ok());
  EXPECT_EQ(requests, 13);
  EXPECT_EQ(properties.size(), 13U);
}

TEST_F(TpmInfoTests, read_properties_keeps_earlier_results_on_error) {
  // The first response succeeds and claims more data; the next request fails.
  int requests = 0;
  auto const tpm = [&requests](const std::string&, std::string& response) {
    if (++requests > 1) {
      return Status::failure("read failed");
    }
    response = propertiesResponse({{0x100, 1}, {0x101, 2}}, true);
    return Status::success();
  };

  Tpm2Properties properties;
  EXPECT_FALSE(tpm2ReadProperties(tpm, kTpm2PtFixed, 0x80, properties).ok());
  EXPECT_EQ(requests, 2);
  EXPECT_EQ(properties, (Tpm2Properties{{0x100, 1}, {0x101, 2}}));
}

TEST_F(TpmInfoTests, read_properties_reports_transport_errors) {
  auto const tpm = [](const std::string&, std::string&) {
    return Status::failure("write failed");
  };
  Tpm2Properties properties;
  EXPECT_FALSE(tpm2ReadProperties(tpm, kTpm2PtFixed, 0x80, properties).ok());
  EXPECT_TRUE(properties.empty());
}

TEST_F(TpmInfoTests, more_data) {
  Tpm2Properties properties;
  bool more_data = false;
  ASSERT_TRUE(tpm2ParsePropertiesResponse(
                  propertiesResponse({{0x100, 1}}, true), properties, more_data)
                  .ok());
  EXPECT_TRUE(more_data);
  EXPECT_EQ(properties.size(), 1U);
}

TEST_F(TpmInfoTests, malformed_responses_add_nothing) {
  auto const good = propertiesResponse(kSwtpmFixed);

  auto rejects = [](const std::string& response) {
    Tpm2Properties properties;
    bool more_data = true;
    auto status = tpm2ParsePropertiesResponse(response, properties, more_data);
    EXPECT_TRUE(properties.empty());
    EXPECT_FALSE(more_data);
    return !status.ok();
  };

  EXPECT_TRUE(rejects(""));
  EXPECT_TRUE(rejects(good.substr(0, 9)));
  // truncated, so the size no longer matches the header
  EXPECT_TRUE(rejects(good.substr(0, good.size() - 4)));
  // an error code (TPM_RC_FAILURE)
  EXPECT_TRUE(rejects(propertiesResponse(kSwtpmFixed, false, 0x101)));
  // a header-only success response
  EXPECT_TRUE(rejects(propertiesResponse({}).substr(0, 10).replace(
      5, 1, std::string(1, '\x0A'))));

  // a different capability
  auto other = good;
  other[14] = 0x05;
  EXPECT_TRUE(rejects(other));

  // more properties claimed than the response holds
  auto overclaimed = good;
  overclaimed[18] = 0x7F;
  EXPECT_TRUE(rejects(overclaimed));

  // fewer properties claimed than the response holds
  auto underclaimed = good;
  underclaimed[18] = static_cast<char>(underclaimed[18] - 1);
  EXPECT_TRUE(rejects(underclaimed));

  // bytes after the last property, with the header size covering them
  auto trailing = good + std::string(4, '\0');
  trailing[5] = static_cast<char>(trailing[5] + 4);
  EXPECT_TRUE(rejects(trailing));

  // a tag other than TPM_ST_NO_SESSIONS (here TPM_ST_SESSIONS)
  auto sessions = good;
  sessions[1] = 0x02;
  EXPECT_TRUE(rejects(sessions));

  // a moreData value other than 0 or 1
  auto bad_more_data = good;
  bad_more_data[10] = 0x02;
  EXPECT_TRUE(rejects(bad_more_data));
}

TEST_F(TpmInfoTests, empty_property_list) {
  Tpm2Properties properties;
  bool more_data = true;
  ASSERT_TRUE(
      tpm2ParsePropertiesResponse(propertiesResponse({}), properties, more_data)
          .ok());
  EXPECT_TRUE(properties.empty());
  EXPECT_FALSE(more_data);
}

TEST_F(TpmInfoTests, missing_properties) {
  Row row;
  tpm2PropertiesToRow({}, row);
  EXPECT_EQ(row.count("spec_version"), 0U);
  EXPECT_EQ(row.count("manufacturer_id"), 0U);
  EXPECT_EQ(row.count("manufacturer_version"), 0U);
  EXPECT_EQ(row["product_name"], "");
}

TEST_F(TpmInfoTests, tpm12_caps) {
  Row row;
  tpm12CapsToRow(
      "Manufacturer: 0x49465800\n"
      "TCG version: 1.2\n"
      "Firmware version: 3.17\n",
      row);

  EXPECT_EQ(row["manufacturer_id"], "1229346816");
  EXPECT_EQ(row["manufacturer_name"], "IFX");
  EXPECT_EQ(row["spec_version"], "1.2");
  EXPECT_EQ(row["manufacturer_version"], "3.17");
}

TEST_F(TpmInfoTests, tpm12_caps_malformed) {
  Row row;
  tpm12CapsToRow("Manufacturer: not-hex\nno colon here\n", row);
  EXPECT_TRUE(row.empty());
}

} // namespace tables
} // namespace osquery
