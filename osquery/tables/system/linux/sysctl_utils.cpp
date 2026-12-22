/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include <boost/algorithm/string/trim.hpp>
#include <boost/filesystem.hpp>

#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/tables/system/posix/sysctl_utils.h>
#include <osquery/utils/conversions/split.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

namespace {

const std::string kSystemControlPath = "/proc/sys";

bool isValidControlName(const std::string& name) {
  if (name.empty() || name.front() == '.' || name.back() == '.') {
    return false;
  }

  if (name.find("..") != std::string::npos) {
    return false;
  }

  for (const auto c : name) {
    if (c == '/' || c == '\\' || static_cast<unsigned char>(c) < 0x20) {
      return false;
    }
  }
  return true;
}

std::string controlNameFromPath(const fs::path& root, const fs::path& path) {
  auto relative = path.lexically_relative(root);
  auto name = relative.generic_string();
  if (name.empty() || name == "." || name == ".." ||
      name.rfind("../", 0) == 0) {
    return {};
  }

  std::replace(name.begin(), name.end(), '/', '.');
  return name;
}

} // namespace

void genControlInfoUnder(const std::string& root,
                         const std::string& mib_path,
                         QueryData& results,
                         const std::map<std::string, std::string>& config) {
  if (isDirectory(mib_path).ok()) {
    // List directories and files separately; reusing one vector would make
    // the second loop recurse into every subdirectory again.
    std::vector<std::string> subdirectories;
    if (listDirectoriesInDirectory(mib_path, subdirectories).ok()) {
      for (const auto& subdirectory : subdirectories) {
        genControlInfoUnder(root, subdirectory, results, config);
      }
    }

    std::vector<std::string> files;
    if (listFilesInDirectory(mib_path, files).ok()) {
      for (const auto& file : files) {
        genControlInfoUnder(root, file, results, config);
      }
    }
    return;
  }

  // This is a file (leaf-control).
  auto name = controlNameFromPath(fs::path(root), fs::path(mib_path));
  if (name.empty()) {
    return;
  }

  Row r;
  r["name"] = std::move(name);
  // No known way to convert name MIB to int array.
  r["subsystem"] = osquery::split(r.at("name"), ".")[0];

  if (isReadable(mib_path).ok()) {
    std::string content;
    readFile(mib_path, content);
    boost::trim(content);
    r["current_value"] = content;
  }

  if (config.count(r.at("name")) > 0) {
    r["config_value"] = config.at(r.at("name"));
  }
  r["type"] = "string";
  results.push_back(std::move(r));
}

void genControlInfo(const std::string& mib_path,
                    QueryData& results,
                    const std::map<std::string, std::string>& config) {
  genControlInfoUnder(kSystemControlPath, mib_path, results, config);
}

void genControlInfo(int* oid,
                    size_t oid_size,
                    QueryData& results,
                    const std::map<std::string, std::string>& config) {
  // Linux controls have no numeric MIB to look up: the binary sysctl syscall
  // was removed in Linux 5.5 (and sysctl() in glibc 2.32), and the rows read
  // from /proc/sys never report an oid. Query by name or subsystem instead.
}

void genAllControls(QueryData& results,
                    const std::map<std::string, std::string>& config,
                    const std::string& subsystem) {
  // Linux sysctl subsystems are directories in /proc
  std::vector<std::string> subsystems;
  if (!listDirectoriesInDirectory(kSystemControlPath, subsystems).ok()) {
    return;
  }

  for (const auto& sub : subsystems) {
    if (subsystem.size() != 0 &&
        fs::path(sub).filename().string() != subsystem) {
      // Request is limiting subsystem.
      continue;
    }
    genControlInfoUnder(kSystemControlPath, sub, results, config);
  }
}

void genControlInfoFromNameUnder(
    const std::string& root,
    const std::string& name,
    QueryData& results,
    const std::map<std::string, std::string>& config) {
  if (!isValidControlName(name)) {
    return;
  }

  // Convert '.'-tokenized name to path.
  std::string name_path = name;
  std::replace(name_path.begin(), name_path.end(), '.', '/');
  auto mib_path = fs::path(root) / name_path;

  genControlInfoUnder(root, mib_path.string(), results, config);
}

void genControlInfoFromName(const std::string& name,
                            QueryData& results,
                            const std::map<std::string, std::string>& config) {
  genControlInfoFromNameUnder(kSystemControlPath, name, results, config);
}
}
}
