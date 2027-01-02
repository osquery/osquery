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
#include <iosfwd>
#include <memory>
#include <optional>
#include <set>
#include <string>

namespace osquery {

/*
 * Checks for paths that a table read from a file another user can write, such
 * as an extension path in a browser's Preferences. Opening such a path as root
 * or SYSTEM must not reach another machine: on Windows a UNC or WebDAV path
 * authenticates to the named server with the machine account, and on POSIX a
 * path inside an automount point (such as autofs `-hosts` on /net) mounts the
 * server it names.
 */

/**
 * @brief Whether a Windows path names a file on a local drive, by its text.
 *
 * Accepts only drive-absolute paths ("X:\..." or "X:/..."). Refuses everything
 * in the "\\" namespace (UNC, "\\?\", "\\.\", WebDAV "\\host@SSL@443\"),
 * root- and drive-relative paths, and paths with a component that Win32 maps
 * to a device (CON, PRN, AUX, NUL, COM1-9, LPT1-9, CONIN$, CONOUT$, with or
 * without an extension, a trailing colon or a stream name). Does no I/O, so it
 * can run on any platform.
 */
bool isLocalWindowsPath(const std::string& path);

/// Mount points, as listed by the mount table.
struct MountTable {
  /// autofs mount points with nothing mounted over them: looking up a name
  /// inside one can mount something. A direct map or a systemd automount unit
  /// that has already mounted its file system on the same path is not here.
  std::set<std::string> automount_points;

  /// Every mount point, including what an automount has already mounted.
  std::set<std::string> mount_points;

  /// The device ids (st_dev) of the file systems in automount_points, where
  /// the mount table gives them. A path can reach an automount point by a
  /// spelling that the table does not list: on macOS a firmlinked folder such
  /// as /opt is also /System/Volumes/Data/opt. The device of a folder does
  /// not depend on how its path is spelled.
  std::set<std::uint64_t> automount_devices;
};

/**
 * @brief The mount table described by text in /proc/self/mountinfo format.
 *
 * Only parses text, so it can run on any platform.
 */
MountTable parseMountInfo(std::istream& mountinfo);

/**
 * @brief The current mount table, read without waiting on any file system.
 *
 * Empty on Windows, and where the table cannot be read.
 */
MountTable getMountTable();

/**
 * @brief Resolves the symlinks in an absolute POSIX path without making an
 * automount mount anything.
 *
 * Works one component at a time with lstat and readlink. A name inside an
 * automount point is only looked up if it is already mounted, so a path or
 * symlink into /net/<host> is refused, while a home directory that autofs has
 * already mounted is resolved as usual, whether it was mounted on a name
 * inside the automount point or on the automount point itself. Below a
 * missing component the path is only text, until a ".." climbs out of the
 * missing part and names are looked up again. On macOS, where file systems
 * usually ignore case, mount points are compared without case, and a folder
 * on an automount's own file system is recognized by its device as well,
 * whatever path led to it.
 *
 * @return the resolved path, or nothing if the path is relative, would trigger
 * an automount, ends on an automount point with nothing mounted on it, or has
 * too many symlinks, or if the mount table is empty (it could not be read).
 */
std::optional<std::string> resolvePathOutsideAutomounts(
    const std::string& path, const MountTable& mounts);

/**
 * @brief The local form of a path read from a file another user can write.
 *
 * On Windows, the path if isLocalWindowsPath accepts it. Elsewhere, the path
 * with its symlinks resolved, if resolving it triggers no automount.
 *
 * @return the path to open, or nothing if it must not be opened.
 */
std::optional<std::string> resolveLocalPath(const std::string& path);

/**
 * @brief Makes resolveLocalPath use the given mount table instead of the
 * machine's, until it is called again with nullptr. For tests, which cannot
 * create real automount points. Does nothing on Windows.
 */
void setMountTableForTesting(std::shared_ptr<const MountTable> table);

} // namespace osquery
