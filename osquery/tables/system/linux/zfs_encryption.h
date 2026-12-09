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
 * @brief Lists the ZFS datasets that are currently mounted.
 *
 * ZFS datasets are not block devices, so they are not covered by the
 * block_devices table. The mounts table reports them with the dataset name
 * (e.g. "rpool/home") as the device, which is also what disk_encryption uses
 * as the row name so the two tables can be joined.
 *
 * Only the mount entries are parsed: unlike the mounts table, this does not
 * statfs the mounted filesystems, so a hung network or FUSE mount cannot
 * delay the disk_encryption table on hosts without ZFS.
 *
 * @param mounts a mounts file such as /proc/mounts, opened with setmntent
 * @param names when not empty, only the datasets in this set are returned
 */
std::set<std::string> getMountedZfsDatasets(std::FILE* mounts,
                                            const std::set<std::string>& names);

/**
 * @brief Builds the disk_encryption row of a ZFS dataset.
 *
 * @param dataset the dataset name
 * @param encryption the value of the dataset's "encryption" property, such
 * as "off" or "aes-256-gcm", or an empty string if it could not be read
 */
Row genZfsDatasetEncryptionRow(const std::string& dataset,
                               const std::string& encryption);

/**
 * @brief Generates the disk_encryption rows of the mounted ZFS datasets.
 *
 * The properties are read through libzfs, which is loaded at runtime when
 * one of the datasets is first queried. No rows are generated when libzfs is
 * not available.
 *
 * @param names when not empty, only the datasets in this set are returned
 */
QueryData genZfsEncryptionStatus(const std::set<std::string>& names);

} // namespace tables
} // namespace osquery
