/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <boost/algorithm/string.hpp>
#include <boost/filesystem.hpp>
#include <boost/system/error_code.hpp>

#include <set>
#include <stdlib.h>
#include <string>

#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/conversions/tryto.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>

#ifdef WIN32
#include "windows/registry.h"
#endif

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

/// Number of fields when splitting metadata and info.
const size_t kNumFields = 2;
const std::set<std::string> kPythonPath = {
    "/usr/local/lib/python%/dist-packages",
    "/usr/local/lib/python%/site-packages",
    "/usr/local/lib64/python%/site-packages",
    "/opt/homebrew/lib/python%/dist-packages",
    "/opt/homebrew/lib/python%/site-packages",
    "/usr/lib/python%/dist-packages",
    "/usr/lib/python%/site-packages",
    "/Library/Python/%/site-packages",
    // conda (system-level)
    "/opt/conda/lib/python%/dist-packages",
    "/opt/conda/lib/python%/site-packages",
    "/opt/miniconda3/lib/python%/site-packages",
    "/opt/anaconda3/lib/python%/site-packages",
};

// clang-format off
const std::set<std::string> kDarwinPythonPath = {
    "/System/Library/Frameworks/Python.framework/Versions",
    "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions",
    // MacPorts
    "/opt/local/Library/Frameworks/Python.framework/Versions",
};
// clang-format on

const std::set<std::string> kUserDirectoryPaths = {
    ".pyenv/versions",
    // User site packages, where pip install --user places metadata.
    ".local/lib/python%/site-packages",
    // asdf
    ".asdf/installs/python",
    // uv (uv tool install)
    ".local/share/uv/tools",
    // mise
    ".local/share/mise/installs/python",
    // pipx (v1.2+)
    ".local/share/pipx/venvs",
    // pipx legacy (pre-v1.2, macOS)
    ".local/pipx/venvs",
    // Poetry (Linux XDG)
    ".cache/pypoetry/virtualenvs",
    // conda/miniforge base envs
    "miniforge3/lib/python%/site-packages",
    "miniconda3/lib/python%/site-packages",
    "anaconda3/lib/python%/site-packages",
    "mambaforge/lib/python%/site-packages",
    // conda/miniforge named envs
    "miniforge3/envs",
    "miniconda3/envs",
    "anaconda3/envs",
    "mambaforge/envs",
    // virtualenvwrapper
    ".virtualenvs",
    // pew (Linux XDG)
    ".local/share/virtualenvs",
};

const std::set<std::string> kDarwinUserDirectoryPaths = {
    // The macOS user site layout is ~/Library/Python/<version>/site-packages,
    // with no lib/python level for the version walk to find.
    "Library/Python/%/site-packages",
    // Poetry (macOS)
    "Library/Caches/pypoetry/virtualenvs",
    // pew (macOS)
    "Library/Application Support/virtualenvs",
};

const std::string kWinPythonInstallKey =
    "SOFTWARE\\Python\\PythonCore\\%\\InstallPath";

struct UserPath {
  enum class Type { Int64, String };

  Type type;
  std::int64_t intValue;
  std::string stringValue;

  UserPath(std::int64_t value) : type(Type::Int64), intValue(value) {}
  UserPath(std::string value)
      : type(Type::String), stringValue(std::move(value)) {}
};

void genPackage(const std::string& path, Row& r, Logger& logger) {
  std::string content;
  auto s = readFile(path, content);
  if (!s.ok()) {
    logger.log(google::GLOG_WARNING, s.getMessage());
    logger.vlog(1, "Cannot find info file: " + path);
    return;
  }

  auto lines = split(content, "\n");

  for (const auto& line : lines) {
    auto fields = split(line, ":");

    if (fields.size() != kNumFields) {
      continue;
    }

    if (fields[0] == "Name") {
      r["name"] = fields[1];
    } else if (fields[0] == "Version") {
      r["version"] = fields[1];
    } else if (fields[0] == "Summary") {
      r["summary"] = fields[1];
    } else if (fields[0] == "Author") {
      r["author"] = fields[1];
    } else if (fields[0] == "License") {
      r["license"] = fields[1];
      break;
    }
  }
}

void genSiteDirectories(const std::string& site,
                        QueryData& results,
                        Logger& logger,
                        const std::int64_t& user_id,
                        bool recursive) {
  std::vector<std::string> directories;

  if (!listDirectoriesInDirectory(site, directories, recursive).ok()) {
    return;
  }

  for (const auto& directory : directories) {
    if (!isDirectory(directory).ok()) {
      continue;
    }

    Row r;
    if (boost::algorithm::ends_with(directory, ".dist-info")) {
      auto path = directory + "/METADATA";
      genPackage(path, r, logger);
    } else if (boost::algorithm::ends_with(directory, ".egg-info")) {
      auto path = directory + "/PKG-INFO";
      genPackage(path, r, logger);
    } else {
      continue;
    }

    r["directory"] = site;
    r["path"] = directory;
    r["pid_with_namespace"] = "0";
    r["uid"] = BIGINT(user_id);
    results.push_back(r);
  }
}

std::vector<std::string> listWinPythonPaths(const std::string& keyGlob) {
#ifdef WIN32
  std::vector<std::string> results;

  std::set<std::string> installPathKeys;
  auto status = expandRegistryGlobs(keyGlob, installPathKeys);
  if (!status.ok()) {
    return {};
  }

  QueryData pythonInstallLocation;
  for (const auto& installKey : installPathKeys) {
    queryKey(installKey, pythonInstallLocation);
    for (const auto& p : pythonInstallLocation) {
      if (p.at("name") != "(Default)") {
        continue;
      }
      results.push_back(p.at("data"));
    }
    pythonInstallLocation.clear();
  }
  return results;
#else
  return {};
#endif
}

std::vector<std::string> traverseVersions(const std::string& path) {
  std::vector<std::string> versions;
  if (!listDirectoriesInDirectory(path, versions, false).ok()) {
    return {};
  }

  std::vector<std::string> all_paths;
  // Resolved versions, so an alias of an entry already in the listing
  // (a pyenv version symlink pointing at a sibling) collapses to it.
  std::set<std::string> seen;
  for (const auto& version : versions) {
    // A symlinked environment is followed to its target, so a container
    // of symlinked virtualenvs still resolves to real site directories.
    boost::system::error_code ec;
    auto resolved = fs::canonical(fs::path(version), ec);
    if (ec) {
      continue;
    }
    if (!seen.insert(resolved.string()).second) {
      continue;
    }

    auto path = resolved.string() + "/lib/python%/site-packages";
    std::vector<std::string> sites;
    resolveFilePattern(path, sites);
    for (const auto& site : sites) {
      all_paths.push_back(site);
    }
  }

  return all_paths;
}

/// The site directories under one home directory, from the
/// kUserDirectoryPaths entries. Each is a site-packages or dist-packages
/// directory, or a version tree containing them.
std::vector<std::string> getSiteDirectoriesForHome(
    const std::string& home_directory) {
  std::set<std::string> user_paths = kUserDirectoryPaths;

  if (isPlatform(PlatformType::TYPE_OSX)) {
    user_paths.insert(kDarwinUserDirectoryPaths.begin(),
                      kDarwinUserDirectoryPaths.end());
  }

  std::vector<std::string> site_paths;
  for (const auto& path_postfix : user_paths) {
    auto dir = home_directory + "/" + path_postfix + "/";

    // check versioned pattern, nested
    // versions/%d.%d/lib/python%d.%d
    std::vector<std::string> versions = traverseVersions(dir);
    if (!versions.empty()) {
      site_paths.insert(site_paths.end(), versions.begin(), versions.end());
    } else {
      // check basic path, non-versioned
      // lib/python%d.%d
      std::vector<std::string> sites;
      resolveFilePattern(dir, sites);
      site_paths.insert(site_paths.end(), sites.begin(), sites.end());
    }
  }
  return site_paths;
}

std::vector<std::map<std::string, UserPath>> getUserPathList(
    const QueryContext& context) {
  std::vector<std::map<std::string, UserPath>> paths_list;

  // `all` is set to true for windows to not break existing behavior.
  // Windows will always return all users' packages.
  auto user_list =
      usersFromContext(context, isPlatform(PlatformType::TYPE_WINDOWS));
  for (const auto& user : user_list) {
    if (user.count("uid") == 0 || user.count("directory") == 0) {
      continue;
    }

    const auto& uid_as_string = user.at("uid");
    auto uid_as_big_int = tryTo<int64_t>(uid_as_string, 10);
    if (uid_as_big_int.isError()) {
      LOG(ERROR) << "Invalid uid field returned: " << uid_as_string;
      continue;
    }
    const auto& path = user.at("directory");

    if (!isPlatform(PlatformType::TYPE_WINDOWS)) {
      for (const auto& site_path : getSiteDirectoriesForHome(path)) {
        std::map<std::string, UserPath> user_path;
        user_path = {
            {"user_id", uid_as_big_int.get()},
            {"path", site_path},
        };
        paths_list.push_back(user_path);
      }
    }

    if (isPlatform(PlatformType::TYPE_WINDOWS)) {
      const auto& uuid_as_string = user.at("uuid");
      auto installPathKey =
          "HKEY_USERS\\" + uuid_as_string + "\\" + kWinPythonInstallKey;
      auto win_paths = listWinPythonPaths(installPathKey);

      for (const auto& win_path : win_paths) {
        std::map<std::string, UserPath> user_path;
        user_path = {
            {"user_id", uid_as_big_int.get()},
            {"path", win_path},
        };
        paths_list.push_back(user_path);
      }
    }
  }

  return paths_list;
}

QueryData genPythonPackagesImpl(QueryContext& context, Logger& logger) {
  QueryData results;
  std::set<std::string> paths;
  bool directory_filter = context.constraints.count("directory") > 0 &&
                          context.constraints.at("directory").exists(EQUALS);

  if (directory_filter) {
    paths = context.constraints["directory"].getAll(EQUALS);
  } else {
    for (const auto& path : kPythonPath) {
      std::vector<std::string> sites;
      resolveFilePattern(path, sites);
      for (const auto& site : sites) {
        paths.insert(site);
      }
    }
  }
  for (const auto& key : paths) {
    // A user-provided directory may be any parent of one or more
    // site-packages trees, so keep searching it recursively. The
    // enumerated paths are already site-packages directories, where
    // PEP 376 places .dist-info/.egg-info directly inside, so listing
    // them without recursion is enough and avoids walking every
    // installed package subtree.
    genSiteDirectories(key, results, logger, 0, directory_filter);
  }
  // If user has specified `where directory = "path"` then return results early.
  if (directory_filter) {
    return results;
  }

  // Enumerate user installed python packages
  auto user_paths = getUserPathList(context);
  for (const auto& user_path : user_paths) {
    // On Windows these are Python InstallPath values (for example
    // C:\Python311\), with the packages beneath them; on POSIX they
    // resolve to site-packages directories.
    genSiteDirectories(user_path.at("path").stringValue,
                       results,
                       logger,
                       user_path.at("user_id").intValue,
                       isPlatform(PlatformType::TYPE_WINDOWS));
  }

  if (isPlatform(PlatformType::TYPE_OSX)) {
    for (const auto& dir : kDarwinPythonPath) {
      std::vector<std::string> versions = traverseVersions(dir);
      for (const auto& site_path : versions) {
        genSiteDirectories(site_path, results, logger, 0, false);
      }
    }
  } else if (isPlatform(PlatformType::TYPE_WINDOWS)) {
    // Enumerate any system installed python packages
    auto installPathKey = "HKEY_LOCAL_MACHINE\\" + kWinPythonInstallKey;
    auto win_paths = listWinPythonPaths(installPathKey);

    for (const auto& win_path : win_paths) {
      genSiteDirectories(win_path, results, logger, 0, true);
    }
  }

  return results;
}

QueryData genPythonPackages(QueryContext& context) {
  if (hasNamespaceConstraint(context)) {
    return generateInNamespace(
        context, "python_packages", genPythonPackagesImpl);
  } else {
    GLOGLogger logger;
    return genPythonPackagesImpl(context, logger);
  }
}
} // namespace tables
} // namespace osquery
