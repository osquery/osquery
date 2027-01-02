/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <memory>
#include <string>

#include <boost/filesystem/path.hpp>

#include <osquery/core/tables.h>
#include <osquery/filesystem/fileops.h>

namespace osquery {
namespace tables {

/**
 * @brief Get a list of users given a context.
 *
 * If no user is provided the current user is returned.
 *
 * @param context The context given to a table implementation.
 * @param optional all Return all users regardless of context.
 * @return A complete set of rows for each user.
 */
QueryData usersFromContext(const QueryContext& context, bool all = false);

/**
 * Get a list of pids given a context.
 *
 * If no pid is provided all pids are returned.
 *
 * @param context The context given to a table implementation.
 * @param optional Return all pids regardless of context.
 * @return A complete set of rows for each process.
 */
QueryData pidsFromContext(const QueryContext& context, bool all = true);

/**
 * @brief Open a file in the home directory of a user, to read it.
 *
 * Users decide what is in their home directory, and osquery often runs as root.
 * On POSIX the file is therefore opened with the privileges of the user, who
 * cannot use a symlink then to have a file read that they cannot read.
 *
 * If the user has no access to it, a file that is in the home directory itself,
 * not behind a symlink, is opened with the privileges of osquery. An example is
 * a shell history that was created with sudo.
 *
 * @param uid The user's uid, as in the users table.
 * @param gid The user's gid, as in the users table.
 * @param directory The user's home directory.
 * @param path The file, a path in that directory.
 * @return The open file, or nullptr if it cannot be opened.
 */
std::unique_ptr<PlatformFile> openUserFile(
    const std::string& uid,
    const std::string& gid,
    const boost::filesystem::path& directory,
    const boost::filesystem::path& path);
}
}
