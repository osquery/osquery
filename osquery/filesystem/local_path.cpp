/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/filesystem/local_path.h>
#include <osquery/logger/logger.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <deque>
#include <memory>
#include <mutex>
#include <vector>

#ifndef WIN32
#include <climits>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef __APPLE__
#include <sys/mount.h>
#include <sys/param.h>
#endif

#include <istream>
#include <sstream>
#include <utility>

#ifdef __linux__
#include <fstream>
#endif

namespace osquery {

namespace {

const std::vector<std::string> kWindowsDeviceNames = {
    "CON",         "PRN",         "AUX",         "NUL",         "COM1",
    "COM2",        "COM3",        "COM4",        "COM5",        "COM6",
    "COM7",        "COM8",        "COM9",        "LPT1",        "LPT2",
    "LPT3",        "LPT4",        "LPT5",        "LPT6",        "LPT7",
    "LPT8",        "LPT9",        "COM\xC2\xB9", "COM\xC2\xB2", "COM\xC2\xB3",
    "LPT\xC2\xB9", "LPT\xC2\xB2", "LPT\xC2\xB3", "CONIN$",      "CONOUT$"};

std::string toUpper(std::string text) {
  std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
    return static_cast<char>(std::toupper(c));
  });
  return text;
}

bool isWindowsDeviceName(std::string component) {
  // Win32 ignores an extension, a trailing colon or stream name, and trailing
  // spaces: "nul.txt", "NUL:", "con:x" and "CON " are devices too.
  component = component.substr(0, component.find_first_of(".:"));
  while (!component.empty() && component.back() == ' ') {
    component.pop_back();
  }
  return std::find(kWindowsDeviceNames.begin(),
                   kWindowsDeviceNames.end(),
                   toUpper(component)) != kWindowsDeviceNames.end();
}

#ifndef WIN32

std::deque<std::string> splitComponents(const std::string& path) {
  std::deque<std::string> components;
  std::size_t start = 0;
  while (start < path.size()) {
    auto end = path.find('/', start);
    if (end == std::string::npos) {
      end = path.size();
    }
    if (end > start) {
      components.emplace_back(path.substr(start, end - start));
    }
    start = end + 1;
  }
  return components;
}

void removeLastComponent(std::string& path) {
  auto slash = path.rfind('/');
  path.erase(slash == std::string::npos ? 0 : slash);
}

/// How a mount point and a path are compared: without case on macOS.
std::string mountKey(const std::string& path) {
#ifdef __APPLE__
  return toUpper(path);
#else
  return path;
#endif
}

/// Whether a folder that exists is on the file system of an automount point,
/// so that looking up a name in it can mount something. Only lstat is used,
/// on a path whose every name was already looked up.
bool onAutomountDevice(const std::string& folder, const MountTable& mounts) {
  if (mounts.automount_devices.empty()) {
    return false;
  }

  struct stat st;
  return ::lstat(folder.c_str(), &st) == 0 &&
         mounts.automount_devices.count(static_cast<std::uint64_t>(st.st_dev)) >
             0;
}

#endif

/// mountinfo escapes space, tab, newline and backslash as \ooo.
std::string unescapeMountPoint(const std::string& field) {
  std::string out;
  for (std::size_t i = 0; i < field.size(); ++i) {
    if (field[i] == '\\' && i + 3 < field.size() &&
        std::isdigit(static_cast<unsigned char>(field[i + 1])) &&
        std::isdigit(static_cast<unsigned char>(field[i + 2])) &&
        std::isdigit(static_cast<unsigned char>(field[i + 3]))) {
      out.push_back(static_cast<char>((field[i + 1] - '0') * 64 +
                                      (field[i + 2] - '0') * 8 +
                                      (field[i + 3] - '0')));
      i += 3;
    } else {
      out.push_back(field[i]);
    }
  }
  return out;
}

} // namespace

bool isLocalWindowsPath(const std::string& path) {
  std::string p = path;
  std::replace(p.begin(), p.end(), '/', '\\');

  // "X:\" and nothing else: this refuses "\\server\share", "\\?\UNC\...",
  // "\\.\pipe\...", "\\?\GLOBALROOT\...", WebDAV, and "\x" or "X:x", whose
  // meaning depends on the current drive or directory.
  if (p.size() < 3 || !std::isalpha(static_cast<unsigned char>(p[0])) ||
      p[1] != ':' || p[2] != '\\') {
    return false;
  }

  std::size_t start = 3;
  while (start < p.size()) {
    auto end = p.find('\\', start);
    if (end == std::string::npos) {
      end = p.size();
    }
    if (end > start && isWindowsDeviceName(p.substr(start, end - start))) {
      return false;
    }
    start = end + 1;
  }

  return true;
}

MountTable parseMountInfo(std::istream& mountinfo) {
  struct Mount {
    std::string id;
    std::string parent;
    std::string mount_point;
    bool autofs{false};
  };
  std::vector<Mount> mounts;

  // Fields: id parent major:minor root mount-point options... - fstype ...
  std::string line;
  while (std::getline(mountinfo, line)) {
    std::istringstream fields(line);
    Mount mount;
    std::string device, root;
    if (!(fields >> mount.id >> mount.parent >> device >> root >>
          mount.mount_point)) {
      continue;
    }
    mount.mount_point = unescapeMountPoint(mount.mount_point);

    auto separator = line.find(" - ");
    if (separator != std::string::npos) {
      std::istringstream type_fields(line.substr(separator + 3));
      std::string fstype;
      mount.autofs = (type_fields >> fstype) && fstype == "autofs";
    }
    mounts.push_back(std::move(mount));
  }

  // A mount whose parent is the mount at the same path sits on that mount's
  // root and covers it. That is how a direct map or a systemd automount unit
  // looks once it has mounted: the file system is on the automount point
  // itself, not on a name inside it.
  std::set<std::pair<std::string, std::string>> covered;
  for (const auto& mount : mounts) {
    covered.insert({mount.parent, mount.mount_point});
  }

  MountTable table;
  for (const auto& mount : mounts) {
    table.mount_points.insert(mount.mount_point);
    if (mount.autofs && covered.count({mount.id, mount.mount_point}) == 0) {
      table.automount_points.insert(mount.mount_point);
    }
  }
  return table;
}

MountTable getMountTable() {
  MountTable table;

#if defined(__APPLE__)
  // MNT_NOWAIT returns the kernel's cached list without asking any file
  // system, so a hung mount cannot block it. getfsstat reads into our own
  // buffer: getmntinfo's static one can be overwritten by a concurrent
  // caller (the mounts table has its own).
  // With no buffer, getfsstat returns the number of mounts. Leave room for
  // a few that appear before the second call.
  auto expected = ::getfsstat(nullptr, 0, MNT_NOWAIT);
  if (expected <= 0) {
    return table;
  }
  std::vector<struct statfs> mounts(static_cast<std::size_t>(expected) + 8);
  auto count =
      ::getfsstat(mounts.data(),
                  static_cast<int>(mounts.size() * sizeof(struct statfs)),
                  MNT_NOWAIT);

  // The list has no parent ids, so an automount point counts as covered when
  // any other file system is mounted at the same path.
  std::set<std::string> covered;
  for (int i = 0; i < count; ++i) {
    table.mount_points.insert(mounts[i].f_mntonname);
    if (std::string(mounts[i].f_fstypename) == "autofs") {
      table.automount_points.insert(mounts[i].f_mntonname);
    } else {
      covered.insert(mounts[i].f_mntonname);
    }
  }
  for (const auto& point : covered) {
    table.automount_points.erase(point);
  }

  // Each autofs mount is its own file system, and its id is the st_dev of
  // the folders on it. That recognizes an automount point reached through
  // another spelling of its path, such as the /System/Volumes/Data form of
  // a firmlinked folder. Where a file system covers the automount point, the
  // path leads to that file system's folders, never to one with this device.
  for (int i = 0; i < count; ++i) {
    if (std::string(mounts[i].f_fstypename) == "autofs" &&
        table.automount_points.count(mounts[i].f_mntonname) > 0) {
      table.automount_devices.insert(
          static_cast<std::uint64_t>(mounts[i].f_fsid.val[0]));
    }
  }

#elif defined(__linux__)
  std::ifstream mountinfo("/proc/self/mountinfo");
  table = parseMountInfo(mountinfo);
#endif

#if defined(__APPLE__) || defined(__linux__)
  // resolvePathOutsideAutomounts refuses every path with an empty table, so
  // say once why those paths are skipped.
  static std::atomic<bool> warned{false};
  if (table.mount_points.empty() && !warned.exchange(true)) {
    LOG(WARNING) << "Could not read the mount table: paths read from files "
                    "that other users can write will not be opened";
  }
#endif

  return table;
}

std::optional<std::string> resolvePathOutsideAutomounts(
    const std::string& path, const MountTable& mounts) {
#ifdef WIN32
  return std::nullopt;
#else
  if (path.empty() || path[0] != '/') {
    return std::nullopt;
  }

  // Every mount table lists "/", so an empty one is a table that could not be
  // read. Without it nothing can be checked, so refuse rather than allow.
  if (mounts.mount_points.empty()) {
    return std::nullopt;
  }

#ifdef __APPLE__
  // Mount points are compared without case, so key a copy of each set.
  std::set<std::string> automount_points;
  for (const auto& point : mounts.automount_points) {
    automount_points.insert(mountKey(point));
  }
  std::set<std::string> mount_points;
  for (const auto& point : mounts.mount_points) {
    mount_points.insert(mountKey(point));
  }
#else
  // mountKey leaves a path unchanged here, so use the table's own sets rather
  // than copying them for every path: a host with many containers has
  // thousands of mounts.
  const auto& automount_points = mounts.automount_points;
  const auto& mount_points = mounts.mount_points;
#endif

  // The same limit as the kernel's MAXSYMLINKS.
  int symlinks_left = 40;
  auto pending = splitComponents(path);
  std::string resolved;
  // How many of the last components of resolved do not exist. Nothing below a
  // missing component can be looked up, so those are only text, until a ".."
  // leaves them and the walk goes back to looking names up.
  std::size_t missing_depth = 0;

  while (!pending.empty()) {
    auto component = std::move(pending.front());
    pending.pop_front();

    if (component == ".") {
      continue;
    }
    if (component == "..") {
      removeLastComponent(resolved);
      if (missing_depth > 0) {
        --missing_depth;
      }
      continue;
    }

    auto next = resolved + "/" + component;

    // Looking up a name inside an automount point is what mounts the server
    // or share it names, unless that name is already mounted. An automount
    // point that its own file system already covers is not in the set.
    auto parent = resolved.empty() ? "/" : resolved;
    if (automount_points.count(mountKey(parent)) > 0 &&
        mount_points.count(mountKey(next)) == 0) {
      return std::nullopt;
    }

    // The same check by device, for an automount point that the path reached
    // by a spelling the mount table does not list. The parent exists, and it
    // was looked up on the way here.
    if (missing_depth == 0 && onAutomountDevice(parent, mounts) &&
        mount_points.count(mountKey(next)) == 0) {
      return std::nullopt;
    }

    if (missing_depth > 0) {
      ++missing_depth;
      resolved = std::move(next);
      continue;
    }

    struct stat st;
    if (::lstat(next.c_str(), &st) != 0) {
      missing_depth = 1;
      resolved = std::move(next);
      continue;
    }

    if (S_ISLNK(st.st_mode)) {
      if (--symlinks_left < 0) {
        return std::nullopt;
      }

      // Some file systems report a symlink's size as 0.
      std::string target(
          std::max<std::size_t>(static_cast<std::size_t>(st.st_size) + 1,
                                PATH_MAX),
          '\0');
      auto length = ::readlink(next.c_str(), &target[0], target.size());
      if (length <= 0 || static_cast<std::size_t>(length) >= target.size()) {
        return std::nullopt;
      }
      target.resize(static_cast<std::size_t>(length));

      if (target[0] == '/') {
        resolved.clear();
      }
      auto target_components = splitComponents(target);
      pending.insert(
          pending.begin(), target_components.begin(), target_components.end());
      continue;
    }

    resolved = std::move(next);
  }

  // The path can end on an automount point that has nothing mounted on it. It
  // was only lstat'ed, but a caller that opens it, as a folder listing does,
  // would mount what it names.
  if (resolved.empty()) {
    resolved = "/";
  }
  if (automount_points.count(mountKey(resolved)) > 0) {
    return std::nullopt;
  }
  if (missing_depth == 0 && onAutomountDevice(resolved, mounts)) {
    return std::nullopt;
  }

  return resolved;
#endif
}

#ifndef WIN32
namespace {

/// The mount table, read at most once a second. A table can resolve many
/// paths, and on hosts with many containers it has thousands of entries. A
/// stale table can refuse a name that was just mounted, or allow one that
/// has just expired; the check and the lookup that follows are never atomic,
/// so a short window remains either way.
std::mutex& mountTableMutex() {
  static std::mutex mutex;
  return mutex;
}

/// Set by tests, and used in place of the real mount table while set.
std::shared_ptr<const MountTable>& testMountTable() {
  static std::shared_ptr<const MountTable> table;
  return table;
}

std::shared_ptr<const MountTable> recentMountTable() {
  static std::shared_ptr<const MountTable> table;
  static std::chrono::steady_clock::time_point read_at;

  std::lock_guard<std::mutex> lock(mountTableMutex());
  if (testMountTable() != nullptr) {
    return testMountTable();
  }

  auto now = std::chrono::steady_clock::now();
  if (table == nullptr || now - read_at > std::chrono::seconds(1)) {
    table = std::make_shared<const MountTable>(getMountTable());
    read_at = now;
  }
  return table;
}

} // namespace
#endif

void setMountTableForTesting(std::shared_ptr<const MountTable> table) {
#ifndef WIN32
  std::lock_guard<std::mutex> lock(mountTableMutex());
  testMountTable() = std::move(table);
#endif
}

std::optional<std::string> resolveLocalPath(const std::string& path) {
#ifdef WIN32
  if (!isLocalWindowsPath(path)) {
    return std::nullopt;
  }
  return path;
#else
  return resolvePathOutsideAutomounts(path, *recentMountTable());
#endif
}

} // namespace osquery
