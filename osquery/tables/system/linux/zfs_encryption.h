/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <cstdio>
#include <set>
#include <string>

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

/**
 * @brief Lists the mounted ZFS datasets, named as the mounts table devices.
 *
 * @param mounts a mounts file opened with setmntent
 * @param names when not empty, only the datasets in this set are returned
 */
std::set<std::string> getMountedZfsDatasets(std::FILE* mounts,
                                            const std::set<std::string>& names);

/**
 * @param encryption the "encryption" property, empty if it could not be read
 */
Row genZfsDatasetEncryptionRow(const std::string& dataset,
                               const std::string& encryption);

/**
 * @brief Generates the disk_encryption rows of the mounted ZFS datasets, none
 * when libzfs is not available.
 */
QueryData genZfsEncryptionStatus(const std::set<std::string>& names);

} // namespace tables
} // namespace osquery
