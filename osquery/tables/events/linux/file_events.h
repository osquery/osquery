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
#include <string>

#include <osquery/tables/events/event_utils.h>

namespace osquery {

/**
 * @brief Whether an inotify file event should hash its path.
 *
 * Hashes on creation and on close, and at most once per limiter interval
 * while the file keeps being written.
 *
 * @param action The event action, such as UPDATED.
 * @param mask The inotify event mask.
 * @param path The path the event fired for.
 * @param limiter The per-path rehash limiter.
 * @return Should the path be hashed.
 */
bool fileEventShouldHash(const std::string& action,
                         std::uint32_t mask,
                         const std::string& path,
                         FilePathRateLimiter& limiter);
} // namespace osquery
