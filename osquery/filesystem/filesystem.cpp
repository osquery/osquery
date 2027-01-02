/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <codecvt>
#include <cstdio>
#include <memory>
#include <set>
#include <sstream>

#include <fcntl.h>
#include <sys/stat.h>

#ifndef WIN32
#include <glob.h>
#include <pwd.h>
#include <sys/time.h>
#endif

#include <boost/algorithm/string.hpp>
#include <boost/filesystem.hpp>
#include <boost/filesystem/fstream.hpp>
#include <boost/filesystem/operations.hpp>
#include <boost/property_tree/json_parser.hpp>

#include <osquery/core/flags.h>
#include <osquery/core/system.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/sql/sql.h>
#if WIN32
#include <osquery/utils/conversions/windows/strings.h>
#endif
#include <osquery/utils/json/json.h>
#include <osquery/utils/system/system.h>

namespace fs = boost::filesystem;
namespace errc = boost::system::errc;

namespace osquery {

FLAG(uint64, read_max, 50 * 1024 * 1024, "Maximum file read size");
FLAG(uint64,
     glob_max_files,
     0,
     "Maximum filesystem entries (files and directories) to expand during "
     "recursive glob (0 for unbounded)");

/// See reference #1382 for reasons why someone would allow unsafe.
HIDDEN_FLAG(bool, allow_unsafe, false, "Allow unsafe executable permissions");

namespace {
const size_t kMaxRecursiveGlobs = 64;

/// glibc glob() recurses once per path component (overflow at ~250 under ASan,
/// ~310 on a 512 KB stack, #6346), so a length limit alone is not enough.
const size_t kMaxGlobPatternDepth = 128;

/// glob() with GLOB_BRACE recurses per brace group (overflow at ~300+). This
/// bounds stack depth only, not the number of alternatives expanded.
const size_t kMaxGlobPatternBraces = 16;

/// glibc allocas a copy of the pattern per recursion level, so stack use is
/// depth x length. Applied on POSIX only; Windows glob is iterative.
const size_t kMaxGlobPatternLength = 4096;

constexpr std::size_t kBlockSize = 16384;

/// The streaming readFile (used for hashing) reads in larger blocks, for
/// 4x fewer read() calls on multi-GB file_events traffic. Kept separate
/// from kBlockSize: the string readFile sizes its unknown-size reads with
/// it, and those /proc reads gain nothing from a bigger block.
constexpr std::size_t kStreamingBlockSize = 65536;

Status checkFileReadLimit(std::size_t file_size,
                          const fs::path& path,
                          bool shouldLog) {
  if (file_size > FLAGS_read_max) {
    auto error_message = "Cannot read " + path.string() +
                         " size exceeds limit: " + std::to_string(file_size) +
                         " > " + std::to_string(FLAGS_read_max);
    if (shouldLog) {
      LOG(WARNING) << error_message;
    }
    return Status::failure(error_message);
  }

  return Status::success();
}
} // namespace

Status writeTextFile(const fs::path& path,
                     const std::string& content,
                     int permissions,
                     int mode) {
  // Open the file with the request permissions.
  PlatformFile output_fd(path, mode, permissions);
  if (!output_fd.isValid()) {
    return Status(1, "Could not create file: " + path.string());
  }

  // If the file existed with different permissions before our open
  // they must be restricted.
#if WIN32
  const std::string p = wstringToString(path.wstring());
#else
  const std::string p = path.string();
#endif
  if (!platformChmod(p, permissions)) {
    // Could not change the file to the requested permissions.
    return Status(1, "Failed to change permissions for file: " + path.string());
  }

  ssize_t bytes = output_fd.write(content.c_str(), content.size());
  if (static_cast<size_t>(bytes) != content.size()) {
    return Status(1, "Failed to write contents to file: " + path.string());
  }

  return Status::success();
}

void initializeFilesystemAPILocale() {
#if defined(WIN32)
  setlocale(LC_ALL, ".UTF-8");

  boost::filesystem::path::imbue(std::locale(
      std::locale(".UTF-8"), new std::codecvt_utf8_utf16<wchar_t>()));
#endif
}

Status readFile(const fs::path& path,
                std::function<void(std::string_view)> predicate,
                bool shouldLog) {
  PlatformFile file_handle(
      path, PF_OPEN_EXISTING | PF_READ | PF_NONBLOCK | PF_REGULAR_ONLY);

  if (!file_handle.isValid()) {
    return Status::failure("Cannot open file for reading: " +
                           file_handle.getFilePath().string());
  }

  const std::uint64_t file_size = file_handle.size();

  // Fail to read if the file is bigger than the configured limit.
  auto status = checkFileReadLimit(file_size, path, shouldLog);
  if (!status.ok()) {
    return status;
  }

  const bool isSpecialFile = file_handle.isSpecialFile();

  /* If the file is a regular file on disk and has no data,
     do not attempt to read */
  if (!isSpecialFile && file_size == 0) {
    return Status::success();
  }

  ssize_t res = 0;
  std::size_t total_bytes = 0;
  // Heap allocated, to keep the large block off the stack and unzeroed.
  const std::unique_ptr<char[]> buffer(new char[kStreamingBlockSize]);

  do {
    res = file_handle.read(buffer.get(), kStreamingBlockSize);

    // EOF
    if (res == 0) {
      break;
    }

    if (res > 0) {
      total_bytes += res;
      status = checkFileReadLimit(total_bytes, path, shouldLog);

      if (!status.ok()) {
        return status;
      }

      predicate({buffer.get(), static_cast<std::size_t>(res)});
    }
  } while (res > 0 || (!isSpecialFile && file_handle.hasPendingIo()));

  if (res < 0) {
    return Status::failure("Failed to read " + path.string());
  }

  return Status::success();
}

Status readFile(const fs::path& path, std::string& content, bool shouldLog) {
  PlatformFile file_handle(
      path, PF_OPEN_EXISTING | PF_READ | PF_NONBLOCK | PF_REGULAR_ONLY);

  if (!file_handle.isValid()) {
    return Status::failure("Cannot open file for reading: " +
                           file_handle.getFilePath().string());
  }

  const std::uint64_t file_size = file_handle.size();

  // Fail to read if the file is bigger than the configured limit
  auto status = checkFileReadLimit(file_size, path, shouldLog);

  if (!status.ok()) {
    return status;
  }

  const bool isSpecialFile = file_handle.isSpecialFile();

  /* If the file is a regular file on disk and has no data,
   do not attempt to read */
  if (!isSpecialFile && file_size == 0) {
    return Status::success();
  }

  /* We read in blocks only if we don't know the file size;
     otherwise use the file size for efficiency */
  std::size_t read_size = 0;
  if (file_size > 0) {
    read_size = file_size;
    content.resize(file_size);
  } else {
    read_size = kBlockSize;
    content.resize(kBlockSize);
  }

  std::size_t offset = 0;
  ssize_t res = 0;

  do {
    res = file_handle.read(&content[offset], read_size);

    // EOF
    if (res == 0) {
      break;
    }

    if (res > 0) {
      offset += res;
      auto status = checkFileReadLimit(offset, path, shouldLog);

      if (!status.ok()) {
        content.clear();
        return status;
      }

      if (file_size > 0) {
        read_size = file_size - offset;
      } else {
        // Grow only when the block filled: a short read means EOF is near, so a
        // sub-block file (most /proc entries) never over-allocates. Bound the
        // next read to the remaining buffer.
        if (offset == content.size()) {
          content.resize(content.size() + kBlockSize);
        }
        read_size = content.size() - offset;
      }
    }
  } while (read_size > 0 &&
           (res > 0 || (!isSpecialFile && file_handle.hasPendingIo())));

  if (res < 0) {
    content.clear();
    return Status::failure("Failed to read " + path.string());
  }

  content.resize(offset);
  // Release the transient block padding; without this a few-hundred-byte /proc
  // read keeps a full kBlockSize capacity, which inflates RSS across the many
  // small reads the processes table does.
  content.shrink_to_fit();

  return Status::success();
}

Status isWritable(const fs::path& path, bool effective) {
  auto path_exists = pathExists(path);
  if (!path_exists.ok()) {
    return path_exists;
  }

  if (effective) {
    PlatformFile fd(path, PF_OPEN_EXISTING | PF_WRITE);
    return Status(fd.isValid() ? 0 : 1);
  } else if (platformAccess(path.string(), W_OK) == 0) {
    return Status::success();
  }

  return Status(1, "Path is not writable: " + path.string());
}

Status isReadable(const fs::path& path, bool effective) {
  auto path_exists = pathExists(path);
  if (!path_exists.ok()) {
    return path_exists;
  }

  if (effective) {
    PlatformFile fd(path, PF_OPEN_EXISTING | PF_READ);
    return Status(fd.isValid() ? 0 : 1);
  } else if (platformAccess(path.string(), R_OK) == 0) {
    return Status::success();
  }

  return Status(1, "Path is not readable: " + path.string());
}

Status pathExists(const fs::path& path) {
  boost::system::error_code ec;
  if (path.empty()) {
    return Status(1, "-1");
  }

  // A tri-state determination of presence
  if (!fs::exists(path, ec) || ec.value() != errc::success) {
    return Status(1, ec.message());
  }
  return Status::success();
}

Status movePath(const fs::path& from, const fs::path& to) {
  boost::system::error_code ec;
  if (from.empty() || to.empty()) {
    return Status(1, "Cannot copy empty paths");
  }

  fs::rename(from, to, ec);
  if (ec.value() != errc::success) {
    return Status(1, ec.message());
  }
  return Status(0);
}

Status removePath(const fs::path& path) {
  boost::system::error_code ec;
  auto removed_files = fs::remove_all(path, ec);
  if (ec.value() != errc::success) {
    return Status(1, ec.message());
  }
  return Status(0, std::to_string(removed_files));
}

// A directory is identified by (device, inode). An inode number is only
// unique within its own filesystem, so the device has to be part of the key.
using DirIdentifier = std::pair<dev_t, ino_t>;

static bool isDirVisited(std::set<DirIdentifier>& dir_inos,
                         const std::string& path) {
  if (path.empty()) {
    return true;
  }

  struct stat d_stat;
  // On Windows systems (lstat not implemented) this immediately returns
  if (!platformLstat(path, d_stat).ok()) {
    return false;
  }

  auto [_, inserted] = dir_inos.emplace(d_stat.st_dev, d_stat.st_ino);
  return !inserted;
}

static void dfsTraverseDirectories(const std::string& current_path,
                                   std::set<DirIdentifier>& visited_dirs,
                                   std::vector<std::string>& results,
                                   size_t depth,
                                   size_t initial_count,
                                   bool& truncated) {
  if (depth >= kMaxRecursiveGlobs) {
    return;
  }

  if (isDirVisited(visited_dirs, current_path)) {
    return;
  }

  // Errors are not reported, as with globbing: a path that cannot be read is
  // not listed, and an error while reading a directory ends its listing.
  boost::system::error_code ec;
  if (!fs::exists(current_path, ec) || !fs::is_directory(current_path, ec)) {
    return;
  }

  for (fs::directory_iterator entry(
           current_path, fs::directory_options::skip_permission_denied, ec),
       end;
       entry != end;
       entry.increment(ec)) {
    if (FLAGS_glob_max_files > 0 &&
        (results.size() - initial_count) >= FLAGS_glob_max_files) {
      truncated = true;
      break;
    }
    std::string entry_path = entry->path().string();
    bool is_dir = fs::is_directory(entry->status(ec));

    // Add trailing separator for directories to match platformGlob behavior
    // (which uses GLOB_MARK to add trailing slashes)
    if (is_dir && entry_path.back() != '/' && entry_path.back() != '\\') {
      entry_path += fs::path::preferred_separator;
    }

    results.push_back(entry_path);

    if (is_dir) {
      dfsTraverseDirectories(entry_path,
                             visited_dirs,
                             results,
                             depth + 1,
                             initial_count,
                             truncated);
    }
  }
}

static void genGlobs(std::string path,
                     std::vector<std::string>& results,
                     GlobLimits limits) {
  // Use our helped escape/replace for wildcards.
  replaceGlobWildcards(path, limits);

  // A run of separators is one component. On POSIX a backslash escapes the next
  // character, so it is not a separator and an escaped brace is not a group.
  const bool posix = fs::path::preferred_separator != '\\';
  size_t depth = 0, open_braces = 0, braces = 0;
  bool prev_sep = false, escaped = false;
  for (char c : path) {
    bool sep = c == '/' || (!posix && c == '\\');
    depth += sep && !prev_sep;
    prev_sep = sep;
    if (escaped) {
      escaped = false;
    } else if (posix && c == '\\') {
      escaped = true;
    } else {
      open_braces += c == '{';
      if (c == '}' && open_braces > 0) {
        open_braces--;
        braces++;
      }
    }
  }
  if (depth > kMaxGlobPatternDepth || braces > kMaxGlobPatternBraces ||
      (posix && path.size() > kMaxGlobPatternLength)) {
    LOG(WARNING) << "Glob pattern too complex (" << depth << " components, max "
                 << kMaxGlobPatternDepth << "; " << braces
                 << " brace groups, max " << kMaxGlobPatternBraces << "; "
                 << path.size() << " bytes, max " << kMaxGlobPatternLength
                 << " on POSIX): " << path.substr(0, 100)
                 << (path.size() > 100 ? "..." : "");
    return;
  }

  // inodes of traversed directories to avoid loops from symlinks
  std::set<DirIdentifier> dir_inos;

  bool should_expand =
      (path.size() >= 2 && path.substr(path.size() - 2) == "**");
  if (should_expand) {
    // Replace ** with * since platformGlob doesn't understand ** as recursive
    // We'll handle recursion manually via dfsTraverseDirectories
    std::string glob_path = path.substr(0, path.size() - 1);
    auto initial_results = platformGlob(glob_path);

    const size_t initial_count = results.size();
    bool truncated = false;

    for (const auto& base_dir : initial_results) {
      if (FLAGS_glob_max_files > 0 &&
          (results.size() - initial_count) >= FLAGS_glob_max_files) {
        truncated = true;
        break;
      }
      boost::system::error_code ec;
      results.push_back(base_dir);
      // A path whose type cannot be read is not descended into.
      if (fs::is_directory(base_dir, ec)) {
        dfsTraverseDirectories(
            base_dir, dir_inos, results, 0, initial_count, truncated);
      }
    }

    if (truncated) {
      LOG(WARNING) << "Recursive glob reached glob_max_files limit of "
                   << FLAGS_glob_max_files << " entries for: " << path;
    }
  } else {
    auto glob_results = platformGlob(path);
    for (auto& result : glob_results) {
      results.push_back(result);
    }
  }

  // Prune results based on settings/requested glob limitations.
  auto end = std::remove_if(
      results.begin(), results.end(), [limits](const std::string& found) {
        return !(((found[found.length() - 1] == '/' ||
                   found[found.length() - 1] == '\\') &&
                  limits & GLOB_FOLDERS) ||
                 ((found[found.length() - 1] != '/' &&
                   found[found.length() - 1] != '\\') &&
                  limits & GLOB_FILES));
      });
  results.erase(end, results.end());
}

Status resolveFilePattern(const fs::path& fs_path,
                          std::vector<std::string>& results) {
  return resolveFilePattern(fs_path, results, GLOB_ALL);
}

Status resolveFilePattern(const fs::path& fs_path,
                          std::vector<std::string>& results,
                          GlobLimits setting) {
  genGlobs(fs_path.string(), results, setting);
  return Status::success();
}

inline void replaceGlobWildcards(std::string& pattern, GlobLimits limits) {
  // Replace SQL-wildcard '%' with globbing wildcard '*'.
  if (pattern.find('%') != std::string::npos) {
    boost::replace_all(pattern, "%", "*");
  }

  // Relative paths are a bad idea, but we try to accommodate.
  if ((pattern.size() == 0 || ((pattern[0] != '/' && pattern[0] != '\\') &&
                               (pattern.size() > 3 && pattern[1] != ':' &&
                                pattern[2] != '\\' && pattern[2] != '/'))) &&
      pattern[0] != '~') {
    // If the working directory cannot be found, the pattern stays relative.
    boost::system::error_code ec;
    auto working_directory = fs::current_path(ec);
    auto relative = fs::path(pattern);
    pattern = (ec ? relative : working_directory / relative)
                  .make_preferred()
                  .string();
  }

  auto base =
      fs::path(pattern.substr(0, pattern.find('*'))).make_preferred().string();

  if (base.size() > 0) {
    // A base that cannot be canonicalized, such as one that does not exist,
    // is globbed as given.
    auto canonicalized = base;
    if ((limits & GLOB_NO_CANON) == 0) {
      boost::system::error_code ec;
      auto canonical = fs::canonical(base, ec);
      if (!ec) {
        canonicalized = canonical.make_preferred().string();
      }
    }

    if (canonicalized != base) {
      if (isDirectory(canonicalized)) {
        // Canonicalized directory paths will not include a trailing '/'.
        // However, if the wildcards are applied to files within a directory
        // then the missing '/' changes the wildcard meaning.
        canonicalized += '/';
      }
      // We are unable to canonicalize the meaning of post-wildcard limiters.
      pattern = fs::path(canonicalized + pattern.substr(base.size()))
                    .make_preferred()
                    .string();
    }
  }
}

Status listInAbsoluteDirectory(const fs::path& path,
                               std::vector<std::string>& results,
                               GlobLimits limits) {
  if (path.filename() == "*" && !pathExists(path.parent_path())) {
    return Status(1, "Directory not found: " + path.parent_path().string());
  }

  if (path.filename() == "*" && !isDirectory(path.parent_path())) {
    return Status(1, "Path not a directory: " + path.parent_path().string());
  }

  genGlobs(path.string(), results, limits);
  return Status::success();
}

Status listFilesInDirectory(const fs::path& path,
                            std::vector<std::string>& results,
                            bool recursive) {
  return listInAbsoluteDirectory(
      (path / ((recursive) ? "**" : "*")), results, GLOB_FILES);
}

Status listDirectoriesInDirectory(const fs::path& path,
                                  std::vector<std::string>& results,
                                  bool recursive) {
  // A path whose type cannot be read counts as not a directory.
  boost::system::error_code ignored_ec;
  if (path.empty() || !pathExists(path) ||
      !fs::is_directory(path, ignored_ec)) {
    return Status(1, "Target directory is invalid");
  }

  auto status = listInAbsoluteDirectory(
      (path / ((recursive) ? "**" : "*")), results, GLOB_FOLDERS);

  if (!status.ok()) {
    return status;
  }

  // Remove trailing separators from directory paths
  for (auto& dir_path : results) {
    if (!dir_path.empty() &&
        (dir_path.back() == '/' || dir_path.back() == '\\')) {
      dir_path.pop_back();
    }
  }

  return Status::success();
}

Status isDirectory(const fs::path& path) {
  boost::system::error_code ec;
  if (fs::is_directory(path, ec)) {
    return Status::success();
  }

  // The success error code is returned for as a failure (undefined error)
  // We need to flip that into an error, a success would have falling
  // through in the above conditional.
  if (ec.value() == errc::success) {
    return Status(1, "Path is not a directory: " + path.string());
  }
  return Status(ec.value(), ec.message());
}

Status createDirectory(const boost::filesystem::path& dir_path,
                       bool const recursive,
                       bool const ignore_existence) {
  auto err = boost::system::error_code{};
  bool is_created = false;
  if (recursive) {
    is_created = boost::filesystem::create_directories(dir_path, err);
  } else {
    is_created = boost::filesystem::create_directory(dir_path, err);
  }
  if (is_created) {
    return Status::success();
  }
  if (ignore_existence && isDirectory(dir_path).ok()) {
    return Status::success();
  }
  auto msg = std::string{"Could not create directory \""};
  msg += dir_path.string();
  msg += '"';
  if (err) {
    msg += ": ";
    msg += err.message();
  }
  return Status::failure(msg);
}

std::set<fs::path> getHomeDirectories() {
  std::set<fs::path> results;

  auto users = SQL::selectAllFrom("users");
  for (const auto& user : users) {
    // First verify the user has a "directory" entry.
    auto dir_iter = user.find("directory");
    if (dir_iter != user.end() && user.at("directory").size() > 0) {
      results.insert(user.at("directory"));
    }
  }

  return results;
}

bool safePermissions(const fs::path& dir,
                     const fs::path& path,
                     bool executable,
                     std::string* failure_reason) {
  // Set the optional user-facing reason for each specific failed check.
  auto fail = [failure_reason](const std::string& reason) {
    if (failure_reason != nullptr) {
      *failure_reason = reason;
    }
    return false;
  };

  if (!platformIsFileAccessible(path).ok()) {
    // Path was not real, had too may links, or could not be accessed.
    return fail("file does not exist or is not accessible");
  }

  if (FLAGS_allow_unsafe) {
    return true;
  }

  Status result = platformIsTmpDir(dir);
  if (!result.ok() && result.getCode() < 0) {
    // An error has occurred in stat() on dir, most likely because the file
    // path does not exist
    return fail("parent directory is not accessible");
  } else if (result.ok()) {
    // Do not load modules from /tmp-like directories.
    return fail("parent directory " + dir.string() +
                " is a temporary directory");
  }

  PlatformFile fd(path, PF_OPEN_EXISTING | PF_READ);
  if (!fd.isValid()) {
    return fail("file is not readable");
  }

  result = isDirectory(path);
  if (!result.ok() && result.getCode() < 0) {
    // Something went wrong when determining the file's directoriness
    return fail("could not determine whether the path is a directory");
  } else if (result.ok()) {
    // Only load file-like nodes (not directories).
    return fail("path is a directory, not a file");
  }

  if (fd.isOwnerRoot().ok() || fd.isOwnerCurrentUser().ok()) {
    result = fd.isExecutable();

    // Otherwise, require matching or root file ownership.
    if (executable && result.getCode() > 0) {
      // Require executable, implies by the owner.
      return fail("file is not executable by its owner");
    }

    if (executable) {
      auto permissions = fd.hasSafePermissions();
      if (!permissions.ok()) {
#ifdef WIN32
        // Windows checks the ACLs of both the file and its parent directory,
        // and its message says which of them allows writes.
        return fail(permissions.getMessage());
#else
        return fail(permissions.getCode() < 0
                        ? "could not read the file's permissions"
                        : "file is writable by other users");
#endif
      }
    }

    return true;
  }

  // Do not load modules not owned by the user.
  return fail("file is not owned by root or the current user");
}

#ifndef WIN32
Status selectOsqueryHome(const fs::path& home_path, std::string& osquery_home) {
  // Resolve HOME, or whoever owns a symlink in it could repoint it after these
  // checks.
  boost::system::error_code ec;
  const auto home = fs::canonical(home_path, ec);
  if (ec) {
    return Status::failure(home_path.string() +
                           " could not be resolved: " + ec.message());
  }

  // sudo can keep the user's HOME, and whoever can rename entries in HOME can
  // replace ~/.osquery, so check both.
  struct stat sb;
  if (::stat(home.c_str(), &sb) != 0 || !S_ISDIR(sb.st_mode) ||
      !isWritable(home).ok()) {
    return Status::failure(home.string() + " is not a writable directory");
  }
  if (sb.st_uid != ::geteuid()) {
    return Status::failure(home.string() +
                           " is not owned by the effective user");
  }
  // A normal user's group is often theirs alone, so check it only for root.
  const mode_t others = ::geteuid() == 0 ? S_IWGRP | S_IWOTH : S_IWOTH;
  if ((sb.st_mode & others) != 0 && (sb.st_mode & S_ISVTX) == 0) {
    return Status::failure(home.string() + " is writable by other users");
  }

  // Whoever can rename entries in a parent of home can replace home itself.
  for (auto dir = home.parent_path(); !dir.empty(); dir = dir.parent_path()) {
    if (::stat(dir.c_str(), &sb) != 0) {
      return Status::failure(dir.string() + " could not be checked");
    }
    if (sb.st_uid != 0 && sb.st_uid != ::geteuid()) {
      return Status::failure(dir.string() +
                             " is not owned by root or the effective user");
    }
    if ((sb.st_mode & others) != 0 && (sb.st_mode & S_ISVTX) == 0) {
      return Status::failure(dir.string() + " is writable by other users");
    }
    if (dir == dir.root_path()) {
      break;
    }
  }

  auto osquery_dir = home / ".osquery";
  if (::lstat(osquery_dir.c_str(), &sb) == 0) {
    if (S_ISLNK(sb.st_mode)) {
      return Status::failure(osquery_dir.string() + " is a symlink");
    }
    if (!S_ISDIR(sb.st_mode)) {
      return Status::failure(osquery_dir.string() + " is not a directory");
    }
    if (sb.st_uid != ::geteuid()) {
      return Status::failure(osquery_dir.string() +
                             " is not owned by the effective user");
    }
    if ((sb.st_mode & 0777) != S_IRWXU &&
        ::chmod(osquery_dir.c_str(), S_IRWXU) != 0) {
      return Status::failure(osquery_dir.string() +
                             " could not be made private");
    }
  } else {
    auto status = platformCreatePrivateDir(osquery_dir);
    if (!status.ok()) {
      return status;
    }
  }

  osquery_home = osquery_dir.make_preferred().string();
  return Status::success();
}
#endif

const std::string& osqueryHomeDirectory() {
  static std::string homedir;

  if (homedir.size() == 0) {
    // Try to get the caller's home directory
    boost::system::error_code ec;
    auto userdir = getHomeDirectory();
    // This directory holds the shell database and the shell's extensions
    // socket, so create it without group or other access rather than
    // whatever the umask happens to allow.
#ifdef WIN32
    if (userdir.is_initialized() && isWritable(*userdir).ok()) {
      auto osquery_dir = (fs::path(*userdir) / ".osquery");
      if (isWritable(osquery_dir) ||
          platformCreatePrivateDir(osquery_dir).ok()) {
        homedir = osquery_dir.make_preferred().string();
        return homedir;
      }
    }
#else
    std::vector<std::string> homes;
    if (userdir.is_initialized()) {
      homes.push_back(*userdir);
    }
    // Under sudo, HOME can be another user's: try the effective user's own.
    auto user = ::getpwuid(::geteuid());
    if (user != nullptr && user->pw_dir != nullptr &&
        userdir != std::string(user->pw_dir)) {
      homes.push_back(user->pw_dir);
    }
    for (const auto& home : homes) {
      auto status = selectOsqueryHome(home, homedir);
      if (status.ok()) {
        return homedir;
      }
      // The shell gets here before initStatusLogger(), when VLOG is still off.
      if (Flag::getValue("verbose") == "true") {
        fprintf(stderr,
                "Not using %s/.osquery: %s\n",
                home.c_str(),
                status.getMessage().c_str());
      }
    }
#endif

    // Fail over to a temporary directory (used for the shell). The parent is
    // writable by every local user, so the name must be unpredictable and the
    // directory must be a new one: platformCreatePrivateDir fails instead of
    // adopting a path, or a symlink to a path, that somebody else created.
    auto temp_root = fs::temp_directory_path(ec);
    if (!ec) {
      auto temp = temp_root / fs::unique_path("osquery-%%%%-%%%%-%%%%", ec);
      if (!ec && platformCreatePrivateDir(temp).ok()) {
        homedir = temp.make_preferred().string();
      }
    }

    // Leaving homedir empty when none of that worked lets initShell() report
    // it and carry on with the database and extensions disabled.
  }

  return homedir;
}

std::string lsperms(int mode) {
  static const char rwx[] = {'0', '1', '2', '3', '4', '5', '6', '7'};
  std::string bits;

  bits += rwx[(mode >> 9) & 7];
  bits += rwx[(mode >> 6) & 7];
  bits += rwx[(mode >> 3) & 7];
  bits += rwx[(mode >> 0) & 7];
  return bits;
}
} // namespace osquery
