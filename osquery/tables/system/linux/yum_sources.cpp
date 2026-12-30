/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <boost/algorithm/string/trim.hpp>
#include <boost/property_tree/ini_parser.hpp>
#include <fstream>
#include <iostream>
#include <sstream>

#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/system/system.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>

namespace osquery {
namespace tables {

const std::string kYumConf{"/etc/yum.conf"};
const std::string kYumReposDir{"/etc/yum.repos.d"};
const std::string kYumConfigFileExtension{".repo"};

// An indented line after an option continues its value, as in a baseurl or
// gpgkey with one URL per line, and dnf reads it. Boost's INI parser rejects
// such a line, and the whole file with it, so join it to the option first.
static std::string joinContinuationLines(std::istream& source) {
  std::string content;
  std::string line;
  bool in_option = false;

  while (std::getline(source, line)) {
    auto start = line.find_first_not_of(" \t\r");
    if (in_option && start != std::string::npos && start > 0 &&
        line[start] != '[') {
      auto end = line.find_last_not_of(" \t\r");
      content += " " + line.substr(start, end - start + 1);
      continue;
    }

    if (!line.empty() && start == std::string::npos) {
      // A line of only whitespace does not end the option.
      continue;
    }

    // A line without "=" is an error, a URL below it must not hide that.
    in_option = start == 0 && line[0] != '#' && line[0] != ';' &&
                line[0] != '[' && line.find('=') != std::string::npos;
    boost::algorithm::trim_right(line);
    content += "\n" + line;
  }

  return content;
}

void parseYumConf(const std::string& source_filename,
                  std::istream& source,
                  QueryData& results,
                  std::string& repos_dir) {
  boost::property_tree::ptree tree;
  std::istringstream joined(joinContinuationLines(source));
  if (source.bad()) {
    throw boost::property_tree::ini_parser::ini_parser_error(
        "read error", source_filename, 0);
  }
  boost::property_tree::ini_parser::read_ini(joined, tree);
  repos_dir = tree.get("main.reposdir", kYumReposDir);

  for (auto it1 : tree) {
    // Section
    if (it1.first == "main") {
      continue;
    }

    Row r;
    r["source"] = source_filename;
    for (auto it2 : it1.second) {
      // Option
      if ("baseurl" == it2.first || "enabled" == it2.first ||
          "gpgcheck" == it2.first || "name" == it2.first ||
          "gpgkey" == it2.first || "mirrorlist" == it2.first ||
          "metalink" == it2.first) {
        r[it2.first] = it2.second.data();
      }
    }
    r["pid_with_namespace"] = "0";
    results.push_back(r);
  }
}

void parseYumConf(const std::string& source,
                  QueryData& results,
                  std::string& repos_dir,
                  Logger& logger) {
  std::ifstream stream(source.c_str());
  if (!stream) {
    logger.vlog(1, "File " + source + " cannot be read");
    repos_dir = kYumReposDir;
    return;
  }

  try {
    parseYumConf(source, stream, results, repos_dir);
  } catch (boost::property_tree::ini_parser::ini_parser_error& e) {
    logger.vlog(
        1,
        "File " + source + " either cannot be read or cannot be parsed as ini");
    repos_dir = kYumReposDir;
  }
}

// The reposdir option is a list, separated by spaces, commas or newlines.
std::vector<std::string> findRepoFiles(const std::string& repos_dirs,
                                       Logger& logger) {
  std::vector<std::string> files;
  for (const auto& dir : osquery::split(repos_dirs, " ,\t")) {
    std::vector<std::string> found;
    if (!resolveFilePattern(
            dir + "/%" + kYumConfigFileExtension, found, GLOB_FILES)) {
      logger.vlog(1,
                  "Cannot resolve yum conf files under " + dir + "/*" +
                      kYumConfigFileExtension);
      continue;
    }
    // A directory can be listed twice
    for (const auto& file : found) {
      if (std::find(files.begin(), files.end(), file) == files.end()) {
        files.push_back(file);
      }
    }
  }
  return files;
}

QueryData genYumSrcsImpl(QueryContext& context, Logger& logger) {
  QueryData results;
  // Expect the YUM home to be /etc/yum.conf
  std::string repos_dir;
  parseYumConf(kYumConf, results, repos_dir, logger);

  for (const auto& source : findRepoFiles(repos_dir, logger)) {
    parseYumConf(source, results, repos_dir, logger);
  }

  return results;
}

QueryData genYumSrcs(QueryContext& context) {
  if (hasNamespaceConstraint(context)) {
    return generateInNamespace(context, "yum_sources", genYumSrcsImpl);
  } else {
    GLOGLogger logger;
    return genYumSrcsImpl(context, logger);
  }
}
} // namespace tables
} // namespace osquery
