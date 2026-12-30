/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <sstream>
#include <utility>

#include <osquery/core/flags.h>
#include <osquery/filesystem/automount.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/utils/conversions/tryto.h>

namespace osquery {

FLAG(bool,
     automount_home_dirs,
     false,
     "Read home directories that are not mounted yet, which makes the "
     "automounter mount them");

namespace {

bool isOctalDigit(char c, char max = '7') {
  return c >= '0' && c <= max;
}

/// Decodes the \ooo escapes the kernel writes for space, tab, newline and
/// backslash in mount points.
std::string unescapeMountPoint(const std::string& path) {
  std::string unescaped;
  unescaped.reserve(path.size());
  for (size_t i = 0; i < path.size(); ++i) {
    if (path[i] == '\\' && i + 3 < path.size() &&
        isOctalDigit(path[i + 1], '3') && isOctalDigit(path[i + 2]) &&
        isOctalDigit(path[i + 3])) {
      unescaped +=
          static_cast<char>((path[i + 1] - '0') * 64 + (path[i + 2] - '0') * 8 +
                            (path[i + 3] - '0'));
      i += 3;
    } else {
      unescaped += path[i];
    }
  }
  return unescaped;
}

/// Removes ".", "..", repeated separators and a trailing separator from an
/// absolute path, without accessing the filesystem.
std::string normalizeAbsolutePath(const std::string& path) {
  std::vector<std::string> components;
  size_t start = 0;
  while (start <= path.size()) {
    auto end = path.find('/', start);
    if (end == std::string::npos) {
      end = path.size();
    }

    auto component = path.substr(start, end - start);
    if (component == "..") {
      if (!components.empty()) {
        components.pop_back();
      }
    } else if (!component.empty() && component != ".") {
      components.push_back(std::move(component));
    }
    start = end + 1;
  }

  std::string normalized;
  for (const auto& component : components) {
    normalized += "/" + component;
  }
  return normalized.empty() ? "/" : normalized;
}

/// Tells whether path is mount_point or under it. Both must be normalized.
bool isAtOrUnder(const std::string& mount_point, const std::string& path) {
  if (mount_point == "/" || path == mount_point) {
    return true;
  }
  return path.size() > mount_point.size() &&
         path.compare(0, mount_point.size(), mount_point) == 0 &&
         path[mount_point.size()] == '/';
}

/// Tells whether a comma-separated option list contains the option.
bool hasOption(const std::string& options, const std::string& option) {
  std::istringstream list(options);
  std::string entry;
  while (std::getline(list, entry, ',')) {
    if (entry == option) {
      return true;
    }
  }
  return false;
}

/// A mount whose mount point is a path or one of its parents, and that mount
/// point, normalized.
struct Candidate {
  const MountPoint* mount;
  std::string mount_point;
};

/// Tells whether ancestor is the parent of mount, or the parent of one of its
/// parents. A mount point is always at or under its parent's mount point, so
/// the ancestors of a candidate are candidates too.
bool isAncestor(const std::vector<Candidate>& candidates,
                const MountPoint& ancestor,
                const MountPoint& mount) {
  if (ancestor.id < 0) {
    return false;
  }

  const auto* current = &mount;
  // Bounded, in case a malformed table has a cycle.
  for (size_t step = 0; step < candidates.size(); ++step) {
    if (current->parent_id < 0) {
      return false;
    }
    if (current->parent_id == ancestor.id) {
      return true;
    }

    auto parent =
        std::find_if(candidates.begin(),
                     candidates.end(),
                     [current](const Candidate& candidate) {
                       return candidate.mount->id == current->parent_id;
                     });
    if (parent == candidates.end()) {
      return false;
    }
    current = parent->mount;
  }
  return false;
}

/**
 * @brief Finds the mount a path is on.
 *
 * That is the mount whose mount point is the longest one that is the path or
 * one of its parents, among the mounts that are not covered. A mount is
 * covered by one listed after it whose mount point is the same or a parent,
 * unless that one is its ancestor. This is how stacked mounts are ordered,
 * bottom first, and how a mount made later on a parent directory, such as an
 * autofs mount on /home, hides one already under it, such as an NFS mount on
 * /home/alice. Where the IDs are unknown, every later mount on the same or a
 * parent mount point covers.
 *
 * @param target A normalized absolute path.
 * @param mount_point Receives the normalized mount point of the mount found.
 * @return The mount, or nullptr if no mount point is the path or a parent.
 */
const MountPoint* findContainingMount(const std::vector<MountPoint>& mounts,
                                      const std::string& target,
                                      std::string& mount_point) {
  std::vector<Candidate> candidates;
  for (const auto& mount : mounts) {
    auto candidate = normalizeAbsolutePath(mount.path);
    if (isAtOrUnder(candidate, target)) {
      candidates.push_back({&mount, std::move(candidate)});
    }
  }

  const MountPoint* containing = nullptr;
  for (size_t i = 0; i < candidates.size(); ++i) {
    const auto& candidate = candidates[i];
    bool covered = false;
    for (size_t j = i + 1; j < candidates.size() && !covered; ++j) {
      covered = isAtOrUnder(candidates[j].mount_point, candidate.mount_point) &&
                !isAncestor(candidates, *candidates[j].mount, *candidate.mount);
    }

    if (!covered && (containing == nullptr ||
                     candidate.mount_point.size() >= mount_point.size())) {
      containing = candidate.mount;
      mount_point = candidate.mount_point;
    }
  }
  return containing;
}

} // namespace

std::vector<MountPoint> parseMountInfo(const std::string& content) {
  std::vector<MountPoint> mounts;
  std::istringstream lines(content);
  std::string line;
  while (std::getline(lines, line)) {
    // Each line is: mount ID, parent ID, major:minor, root, mount point,
    // mount options, zero or more optional fields, "-", filesystem type,
    // source and superblock options.
    std::istringstream line_fields(line);
    std::vector<std::string> fields;
    std::string field;
    while (line_fields >> field) {
      fields.push_back(std::move(field));
    }
    if (fields.size() < 7) {
      continue;
    }

    auto separator = std::find(fields.begin() + 6, fields.end(), "-");
    if (separator == fields.end() || separator + 1 == fields.end()) {
      continue;
    }

    auto mount_point = unescapeMountPoint(fields[4]);
    if (mount_point.empty() || mount_point[0] != '/') {
      continue;
    }

    MountPoint mount{std::move(mount_point), *(separator + 1)};
    // The IDs tell a mount's ancestors apart from mounts that cover it.
    auto id = tryTo<int>(fields[0]);
    auto parent_id = tryTo<int>(fields[1]);
    if (id.isValue() && parent_id.isValue()) {
      mount.id = id.get();
      mount.parent_id = parent_id.get();
    }
    // An autofs mount's superblock options say which kind of map it is:
    // "indirect", or "direct" (including systemd automounts) and "offset",
    // which are mounted on as soon as they are accessed.
    if (mount.type == "autofs" && fields.end() - separator > 3) {
      mount.indirect_map = hasOption(*(separator + 3), "indirect");
    }
    mounts.push_back(std::move(mount));
  }
  return mounts;
}

bool isUnmountedAutomount(const std::vector<MountPoint>& mounts,
                          const std::string& path) {
  if (path.empty() || path[0] != '/') {
    return false;
  }

  std::string mount_point;
  auto containing =
      findContainingMount(mounts, normalizeAbsolutePath(path), mount_point);
  return containing != nullptr && containing->type == "autofs";
}

bool isUnmountedAutomountToList(const std::vector<MountPoint>& mounts,
                                const std::string& directory) {
  if (directory.empty() || directory[0] != '/') {
    return false;
  }

  auto target = normalizeAbsolutePath(directory);
  std::string mount_point;
  auto containing = findContainingMount(mounts, target, mount_point);
  if (containing == nullptr || containing->type != "autofs") {
    return false;
  }

  // The mount point of an indirect map lists its keys without mounting them.
  return !(containing->indirect_map && mount_point == target);
}

AutomountHomeFilter::AutomountHomeFilter() {
#ifdef __linux__
  if (FLAGS_automount_home_dirs) {
    return;
  }

  // If the mount table cannot be read, no home directory is skipped, as
  // before this filter existed.
  std::string content;
  if (readFile("/proc/self/mountinfo", content, false).ok()) {
    mounts_ = parseMountInfo(content);
  } else {
    VLOG(1) << "Cannot read the mount table, home directories that are not "
               "mounted yet may be automounted";
  }
#endif
}

AutomountHomeFilter::AutomountHomeFilter(std::vector<MountPoint> mounts)
    : mounts_(std::move(mounts)) {}

bool AutomountHomeFilter::skip(const std::string& home) const {
  if (FLAGS_automount_home_dirs || !isUnmountedAutomount(mounts_, home)) {
    return false;
  }

  VLOG(1) << "Skipping home directory " << home
          << " which is not mounted: reading it would make the automounter "
             "mount it";
  return true;
}

bool AutomountHomeFilter::skipListing(const std::string& directory) const {
  if (FLAGS_automount_home_dirs ||
      !isUnmountedAutomountToList(mounts_, directory)) {
    return false;
  }

  VLOG(1) << "Not listing home directories in " << directory
          << " which is not mounted: listing it would make the automounter "
             "mount it";
  return true;
}

} // namespace osquery
