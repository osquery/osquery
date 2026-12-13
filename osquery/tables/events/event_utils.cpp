/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <chrono>
#include <filesystem>

#include <osquery/hashing/hashing.h>
#include <osquery/sql/sql.h>
#include <osquery/tables/events/event_utils.h>

namespace osquery {

const std::set<std::string> kCommonFileColumns = {
    "inode", "uid", "gid", "mode", "size", "atime", "mtime", "ctime",
};

void decorateFileEvent(const std::string& path, bool hash, Row& r) {
  auto results = SQL::selectAllFrom("file", "path", EQUALS, path);
  if (results.size() == 1) {
    auto& row = results.at(0);
    for (const auto& key : kCommonFileColumns) {
      if (row.count(key) > 0) {
        r[key] = row.at(key);
      }
    }
  }

  // A path whose type cannot be read is not hashed.
  std::error_code ec;
  if (hash && std::filesystem::is_regular_file(path, ec)) {
    auto hashes = hashMultiFromFile(
        HASH_TYPE_MD5 | HASH_TYPE_SHA1 | HASH_TYPE_SHA256, path);
    r["md5"] = std::move(hashes.md5);
    r["sha1"] = std::move(hashes.sha1);
    r["sha256"] = std::move(hashes.sha256);
    // Hashed determines the success/status of hashing, -1 failed, 1 success.
    r["hashed"] = (r.at("md5").empty()) ? "-1" : "1";
  } else {
    // Alternatively if hashing wasn't needed hashed is a 0.
    r["hashed"] = "0";
  }
}

namespace {

/// The limiter's clock, as seconds. Steady, not wall time, so the interval
/// does not jump when the system clock is adjusted.
std::int64_t limiterClock() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

} // namespace

void FilePathRateLimiter::sweep(std::int64_t now) {
  // An entry older than the interval behaves exactly like a missing one;
  // drop them so paths that stop appearing do not accumulate. The sweep
  // itself runs at most once per interval.
  if (now - last_sweep_ < static_cast<std::int64_t>(interval_)) {
    return;
  }
  last_sweep_ = now;
  for (auto it = last_.begin(); it != last_.end();) {
    if (now - it->second >= static_cast<std::int64_t>(interval_)) {
      it = last_.erase(it);
    } else {
      ++it;
    }
  }
}

bool FilePathRateLimiter::allow(const std::string& path) {
  const auto now = limiterClock();
  sweep(now);

  auto it = last_.find(path);
  if (it != last_.end() &&
      now - it->second < static_cast<std::int64_t>(interval_)) {
    return false;
  }
  last_[path] = now;
  return true;
}

void FilePathRateLimiter::record(const std::string& path) {
  const auto now = limiterClock();
  sweep(now);
  last_[path] = now;
}
} // namespace osquery
