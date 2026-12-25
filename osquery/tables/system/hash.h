/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

// clang-format off
#include <sys/types.h>
#include <sys/stat.h>
// clang-format on

#include <ctime>

namespace osquery {
namespace tables {
namespace detail {

/// The stat output as the hash cache sees it, _stat under the MSVC CRT.
/// Both names are also function names, so the struct is named with the
/// global scope operator: an unqualified elaborated name would declare a new
/// incomplete type in this namespace instead of referring to the CRT's.
#if defined(WIN32)
using HashStat = struct ::_stat;
#else
using HashStat = struct ::stat;
#endif

/**
 * @brief The stat fields the hash cache keeps to decide whether to rehash.
 */
struct FileHashCacheStat {
  /// The file's modification time, changes with a touch.
  time_t file_mtime;

  /// The file's status change time, which utimes cannot set.
  time_t file_ctime;

  /// Sub-second parts of the two times above, zero where stat has none.
  long file_mtime_nsec;
  long file_ctime_nsec;

  /// The file's serial or information number (inode).
  ino_t file_inode;

  /// The file's size.
  off_t file_size;
};

/// Copies the fields statInvalid compares out of a fresh stat.
FileHashCacheStat statFields(const HashStat& st);

/**
 * @brief Checks the current stat output against the cached view.
 *
 * If the file's inode, size, modification time or status change time has
 * changed then the hash should be recalculated.
 */
bool statInvalid(const HashStat& st, const FileHashCacheStat& fh);

} // namespace detail
} // namespace tables
} // namespace osquery
