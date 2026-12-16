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
#include <osquery/utils/json/json.h>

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

/**
 * @brief The entry of an image index's `manifests` array that image size
 * follows, as containerd's Image.Size does: the first host-platform manifest,
 * else the first entry without a platform (e.g. a nested index), else nullptr.
 */
[[nodiscard]] const rapidjson::Value* selectIndexManifest(
    const rapidjson::Value& manifests);

} // namespace tables
} // namespace osquery
