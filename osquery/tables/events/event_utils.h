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
#include <set>
#include <string>
#include <unordered_map>

#include <osquery/core/tables.h>

namespace osquery {

/// List of columns decorated for file events.
extern const std::set<std::string> kCommonFileColumns;

/**
 * @brief Rate limiter for expensive per-path work on file events.
 *
 * A file that keeps being written stays in one event state for a long time;
 * this limits how often that work, such as hashing, is repeated per path.
 * Entries older than the interval are dropped in the same pass, so paths
 * that stop appearing do not accumulate.
 */
class FilePathRateLimiter {
 public:
  /// A seconds clock; injectable so tests can control the interval.
  using Clock = std::function<std::int64_t()>;

  /**
   * @brief Construct a limiter with a per-path interval in seconds.
   */
  explicit FilePathRateLimiter(std::uint64_t interval_seconds);

  /**
   * @brief Construct a limiter with an injected clock, for tests.
   */
  FilePathRateLimiter(std::uint64_t interval_seconds, Clock clock);

  /**
   * @brief Whether the work may run for this path now.
   *
   * Records the path when answering yes.
   */
  bool allow(const std::string& path);

  /**
   * @brief Record a path as if the work just ran for it.
   *
   * Used when the work runs outside the limiter, such as hashing on
   * close, so the following interval skips the same work.
   */
  void record(const std::string& path);

  /// Drop a path, for example when its file goes away.
  void forget(const std::string& path) {
    last_.erase(path);
  }

  /// Forget all recorded paths.
  void clear() {
    last_.clear();
  }

  /// The number of recorded paths, for tests of the stale-entry sweep.
  std::size_t size() const {
    return last_.size();
  }

 private:
  /// Drop entries older than the interval, at most once per interval.
  void sweep(std::int64_t now);

  /// Minimum seconds between two allowances for the same path.
  std::uint64_t interval_;

  /// When each path was last allowed.
  std::unordered_map<std::string, std::int64_t> last_;

  /// When stale entries were last dropped.
  std::int64_t last_sweep_{};

  /// The clock, overridable for tests.
  Clock clock_;
};

/**
 * @brief A helper function for each platform's implementation of file_events.
 *
 * Given an action and path, this Row decorator assures a common implementation
 * of hashing and common columns from the `file` table.
 *
 * @param path The target path from the file event.
 * @param hash Should the target path be read and hashed.
 * @param r The output parameter row structure.
 */
void decorateFileEvent(const std::string& path, bool hash, Row& r);
} // namespace osquery
