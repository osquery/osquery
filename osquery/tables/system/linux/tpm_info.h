/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>

#include <osquery/core/tables.h>
#include <osquery/utils/status/status.h>

namespace osquery {
namespace tables {

/// TPM 2.0 properties, as returned by
/// TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES).
using Tpm2Properties = std::map<std::uint32_t, std::uint32_t>;

/// The first fixed (PT_FIXED) and variable (PT_VAR) TPM 2.0 property tags.
constexpr std::uint32_t kTpm2PtFixed{0x100};
constexpr std::uint32_t kTpm2PtVar{0x200};

/// The fixed properties tpm_info reports: TPM_PT_FAMILY_INDICATOR (0x100)
/// through TPM_PT_FIRMWARE_VERSION_2 (0x10C).
constexpr std::uint32_t kTpm2PtFixedCount{13};

/// Returns a TPM2_GetCapability command asking for `count` TPM properties,
/// starting at the tag `first`.
std::string tpm2GetPropertiesCommand(std::uint32_t first, std::uint32_t count);

/**
 * @brief Parses a TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES) response.
 *
 * Adds the properties it holds to `properties`, and sets `more_data` when the
 * TPM has more properties after the last one returned. Fails, adding nothing,
 * if the response reports an error or is malformed: a tag other than
 * TPM_ST_NO_SESSIONS, a moreData other than 0 or 1, another capability, or a
 * size that doesn't match the property count.
 */
Status tpm2ParsePropertiesResponse(const std::string& response,
                                   Tpm2Properties& properties,
                                   bool& more_data);

/// Sends one TPM command and returns the TPM's response.
using TpmTransmit =
    std::function<Status(const std::string& command, std::string& response)>;

/**
 * @brief Reads the TPM 2.0 properties with tags in [first, first + count).
 *
 * Asks again after a response that has more data, starting after the last
 * property returned, and stops at the end of the range. Fails on a transport
 * or parse error, on a response that claims more data but adds no property,
 * and when the range is still incomplete after a bounded number of requests.
 * `properties` keeps what earlier responses returned, even on failure.
 */
Status tpm2ReadProperties(const TpmTransmit& transmit,
                          std::uint32_t first,
                          std::uint32_t count,
                          Tpm2Properties& properties);

/// Fills the tpm_info columns that TPM 2.0 properties describe.
void tpm2PropertiesToRow(const Tpm2Properties& properties, Row& row);

/// Fills the tpm_info columns from a TPM 1.2 sysfs `caps` file.
void tpm12CapsToRow(const std::string& caps, Row& row);

} // namespace tables
} // namespace osquery
