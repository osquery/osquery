/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <optional>
#include <string>
#include <vector>

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

/**
 * @brief Namespaces fixed by --containerd_namespace and a `namespace`
 * constraint, or nullopt when neither applies and every namespace is listed.
 *
 * The flag bounds the table: a constraint can narrow it but never select a
 * namespace outside it.
 */
[[nodiscard]] std::optional<std::vector<std::string>> namespaceFilter(
    const std::string& flag_namespace, const QueryContext& context);

} // namespace tables
} // namespace osquery
