/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <map>
#include <set>
#include <string>

#include <osquery/core/tables.h>
#include <osquery/utils/linux/block_device_enumeration.h>

namespace osquery {
namespace tables {

/**
 * @brief Work out the encryption status of one block device.
 *
 * The row is stored in encryption_status under the device's name. A device
 * that is not itself an active crypt device takes the status of its parent,
 * which is worked out first if it is in block_devices and has no row yet.
 */
void genFDEStatusForBlockDevice(const BlockDevice& block_device,
                                std::set<BlockDevice>& block_devices,
                                std::map<std::string, Row>& encryption_status);

} // namespace tables
} // namespace osquery
