/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <array>
#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string/regex.hpp>
#include <boost/algorithm/string/trim.hpp>
#include <boost/filesystem/path.hpp>
#include <boost/regex/v5/regex_fwd.hpp>
#include <cstddef>
#include <filesystem>
#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/linux/apt_sources.h>
#include <osquery/utils/conversions/join.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/status/status.h>
#include <osquery/utils/system/system.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>
#include <string_view>

namespace osquery {
namespace tables {

namespace {

/**
 * @brief Characters escaped by APT's URItoFileName() via QuoteString().
 *
 * Mirrors the bad-character set passed to QuoteString() in APT's
 * apt-pkg/contrib/strutl.cc. QuoteString() additionally escapes '%',
 * space/control bytes (<= 0x20), and DEL/non-ASCII bytes (>= 0x7F) as
 * lowercase "%xx".
 */
constexpr std::string_view kAptUriEscapeChars = "\\|{}[]<>\"^~_=!@#$%^&*";

/**
 * @brief Locate the end of the authority component in a scheme-less URI.
 *
 * Mirrors APT's URI::CopyFrom() (apt-pkg/contrib/strutl.cc): scans for the
 * first '/' outside RFC 2732 '[...]' host brackets.
 */
std::size_t findAuthorityEnd(std::string_view uri_no_scheme) {
  bool in_bracket = false;
  for (std::size_t i = 0; i < uri_no_scheme.size(); ++i) {
    if (uri_no_scheme[i] == '[') {
      in_bracket = true;
    } else if (in_bracket && uri_no_scheme[i] == ']') {
      in_bracket = false;
    } else if (uri_no_scheme[i] == '/' && !in_bracket) {
      return i;
    }
  }
  return uri_no_scheme.size();
}

/**
 * @brief Strip inline user[:password]@ credentials from a scheme-less URI.
 *
 * Mirrors APT's URI::CopyFrom() (apt-pkg/contrib/strutl.cc): searches backward
 * for '@' within the authority component while ignoring a leading '@' at index
 * 0. Any '@' in the path component is preserved.
 */
std::string_view stripAuthorityCredentials(std::string_view uri_no_scheme) {
  const auto authority_end = findAuthorityEnd(uri_no_scheme);
  const auto authority = uri_no_scheme.substr(0, authority_end);
  const auto at_pos = authority.rfind('@');
  if (at_pos != std::string_view::npos && at_pos > 0) {
    return uri_no_scheme.substr(at_pos + 1);
  }
  return uri_no_scheme;
}

/**
 * @brief Unwrap RFC 2732 '[...]' brackets from the authority host.
 *
 * Mirrors APT's URI::CopyFrom() + URI::operator string() when URItoFileName()
 * clears U.Access (apt-pkg/contrib/strutl.cc), which omits brackets around IPv6
 * hosts in the generated list filename while preserving brackets in the path.
 */
std::string stripHostBrackets(std::string_view uri_no_scheme) {
  const auto authority_end = findAuthorityEnd(uri_no_scheme);
  const auto authority = uri_no_scheme.substr(0, authority_end);
  if (authority.find('[') == std::string_view::npos) {
    return std::string(uri_no_scheme);
  }

  std::string host;
  host.reserve(authority.size());
  bool in_bracket = false;
  for (char ch : authority) {
    if (ch == '[') {
      in_bracket = true;
      continue;
    }
    if (in_bracket && ch == ']') {
      in_bracket = false;
      continue;
    }
    host.push_back(ch);
  }
  if (in_bracket) {
    host.clear();
  }

  host.append(uri_no_scheme.substr(authority_end));
  return host;
}

/**
 * @brief Percent-encode a URI string using APT's QuoteString() rules.
 *
 * Escapes bytes <= 0x20, bytes >= 0x7F, '%', and characters in
 * kAptUriEscapeChars as lowercase "%xx".
 */
std::string quoteAptUri(std::string_view input) {
  static constexpr char kHexDigits[] = "0123456789abcdef";

  std::string result;
  result.reserve(input.size());
  for (char ch : input) {
    const auto byte = static_cast<unsigned char>(ch);
    if (byte <= 0x20 || byte >= 0x7F || byte == '%' ||
        kAptUriEscapeChars.find(ch) != std::string_view::npos) {
      result.push_back('%');
      result.push_back(kHexDigits[byte >> 4]);
      result.push_back(kHexDigits[byte & 0x0F]);
    } else {
      result.push_back(ch);
    }
  }
  return result;
}

} // namespace

Status parseAptSourceLine(const std::string& input_line,
                          AptSource& apt_source) {
  // attempts to follow conventions in this doc
  // http://manpages.ubuntu.com/manpages/xenial/man5/sources.list.5.html

  // Remove everything after # from the line for comments
  auto comment_pos = input_line.find("#");
  std::string line;
  if (comment_pos != std::string::npos) {
    line = input_line.substr(0, comment_pos);
  } else {
    line = input_line;
  }

  // Only look for deb names (not deb-src).
  auto deb_pos = line.find("deb ");
  if (deb_pos == std::string::npos) {
    return Status::failure("No deb prefix");
  }
  line = line.substr(deb_pos + 4); // for "deb " length

  // Split on whitespace
  // additional leading whitespace will get clobbered by split
  auto tokens = osquery::split(line, " ");
  if (tokens.empty()) {
    return Status::failure("Empty line");
  }
  if (tokens.size() < 2) {
    return Status::failure("not enough tokens specified");
  }

  size_t offset = 0;

  // The source name could set [arch=ARCH option2=something ].
  if (tokens[offset][0] == '[') {
    // Seek to the end of the options
    for (size_t i = offset; i < tokens.size(); i++) {
      if (tokens[i].find("]") != std::string::npos) {
        offset = i;
        break;
      }
    }
    // go to the next token after the close of options ']'
    offset++;
  }
  if (offset >= tokens.size()) {
    return Status::failure("incomplete line no suite");
  }

  auto host = tokens[offset].find("://");
  if (host == std::string::npos) {
    return Status::failure("Cannot find protocol");
  }

  apt_source.base_uri = tokens[offset];
  // Cannot have trailing slashes
  while (!apt_source.base_uri.empty() && apt_source.base_uri.back() == '/') {
    apt_source.base_uri.pop_back();
  }

  // go on to parse the suite
  offset++;
  if (offset >= tokens.size()) {
    return Status::failure("incomplete line no suite");
  }
  std::string suite = tokens[offset];

  // get the target of the uri for the name
  if (apt_source.base_uri.size() <= host + 3) {
    return Status::failure("empty uri");
  }
  const auto uri_target = std::string(stripAuthorityCredentials(
      std::string_view(apt_source.base_uri).substr(host + 3)));
  if (uri_target.empty()) {
    return Status::failure("empty uri");
  }
  apt_source.base_uri = apt_source.base_uri.substr(0, host + 3) + uri_target;
  apt_source.name = uri_target;
  // include target uri in cache name
  apt_source.cache_file.push_back(apt_source.name);

  // Construct the source 'name' from uri and suite.
  apt_source.name += ' ' + suite;

  auto suite_parts = osquery::split(suite, "/");
  if (suite_parts.size() == 1) { // this means it is a dists format
    apt_source.cache_file.push_back(suite);
    apt_source.cache_file.insert(apt_source.cache_file.begin() + 1, "dists");
  } else {
    apt_source.cache_file.insert(
        apt_source.cache_file.end(), suite_parts.begin(), suite_parts.end());
  }

  return Status::success();
}

std::string getCacheFilename(const std::vector<std::string>& cache_file) {
  if (cache_file.empty()) {
    return {};
  }

  // Reconstruct the URI path before escaping so literal '_' characters are
  // percent-encoded as "%5f" rather than confused with '/' path separators.
  // Mirrors APT's URItoFileName() in apt-pkg/contrib/strutl.cc.
  const auto uri = osquery::join(cache_file, "/");
  std::string_view uri_view(uri);

  // Drop scheme if a caller passed a full URI (e.g. "https://...").
  const auto scheme_pos = uri_view.find("://");
  if (scheme_pos != std::string_view::npos) {
    const auto scheme = uri_view.substr(0, scheme_pos);
    if (!scheme.empty() &&
        scheme.find_first_of("/:@") == std::string_view::npos) {
      uri_view.remove_prefix(scheme_pos + 3);
    }
  }

  uri_view = stripAuthorityCredentials(uri_view);
  const auto normalized = stripHostBrackets(uri_view);
  auto filename = quoteAptUri(normalized);
  std::replace(filename.begin(), filename.end(), '/', '_');
  return filename;
}

std::string getCacheFilePath(const std::string& cache_filename,
                             const std::string& lists_dir) {
  if (cache_filename.empty()) {
    return {};
  }

  // Match APT's ReleaseFileName() (apt-pkg/deb/debmetaindex.cc) using exact
  // path checks instead of resolveFilePattern(), which treats '%' in
  // percent-encoded cache names (e.g. "%5f") as wildcards.
  const boost::filesystem::path dir(lists_dir);
  for (const auto* suffix : {"_InRelease", "_Release"}) {
    const auto candidate = dir / (cache_filename + suffix);
    if (pathExists(candidate).ok() && !isDirectory(candidate).ok()) {
      return candidate.string();
    }
  }
  return {};
}

void aptSourceToRow(const std::string& source,
                    const AptSource& apt_source,
                    QueryData& results,
                    Logger& logger) {
  Row r;
  r["source"] = source;
  r["base_uri"] = std::move(apt_source.base_uri);
  r["name"] = std::move(apt_source.name);

  const auto cache_filename = getCacheFilename(apt_source.cache_file);
  const auto cache_file_path = getCacheFilePath(cache_filename);
  if (cache_file_path.empty()) {
    return;
  }

  std::string content;
  auto s = readFile(cache_file_path, content);
  if (!s.ok()) {
    logger.log(google::GLOG_WARNING, s.getMessage());
    return;
  }

  for (const auto& header : osquery::split(content, "\n")) {
    if (header.empty()) {
      continue;
    }
    if (header == "-----BEGIN PGP SIGNATURE-----") {
      // We have entered the file hashes section.
      break;
    }
    auto fields = osquery::split(header, ":");
    if (fields.size() != 2) {
      continue;
    }

    if (fields[0] == "Codename") {
      r["release"] = fields[1];
    } else if (fields[0] == "Version") {
      r["version"] = fields[1];
    } else if (fields[0] == "Origin") {
      r["maintainer"] = fields[1];
    } else if (fields[0] == "Components") {
      r["components"] = fields[1];
    } else if (fields[0] == "Architectures") {
      r["architectures"] = fields[1];
    }
  }
  r["pid_with_namespace"] = "0";
  results.push_back(r);
}

void genAptUrl(const std::string& source,
               const std::string& line,
               QueryData& results,
               Logger& logger) {
  AptSource apt_source;
  if (!parseAptSourceLine(line, apt_source).ok()) {
    return;
  }

  aptSourceToRow(source, apt_source, results, logger);
}

static void genAptSource(const std::string& source,
                         QueryData& results,
                         Logger& logger) {
  std::string content;

  auto s = readFile(source, content);
  if (!s.ok()) {
    logger.log(google::GLOG_WARNING, s.getMessage());
    return;
  }

  for (const auto& line : osquery::split(content, "\n")) {
    // Skip empty lines
    if (line.empty()) {
      continue;
    }
    genAptUrl(source, line, results, logger);
  }
}

/**
 * @brief Values that mark a deb822 stanza as disabled.
 *
 * This mirrors the negative set accepted by APT's StringToBool()
 * (apt-pkg/contrib/strutl.cc), which is what
 * pkgSourceList::Type::ParseStanza() uses to evaluate the Enabled field.
 * Comparison there is case-insensitive (strcasecmp) and an absent Enabled
 * field means the source is enabled. An unrecognized value also leaves the
 * source enabled: ParseStanza() calls StringToBool(Enabled) with no Default,
 * so the declared default of -1 (apt-pkg/contrib/strutl.h) is returned for
 * unknown input, and the stanza is only skipped when the result is false (0).
 */
constexpr std::array<const char*, 6> kDeb822DisabledValues = {
    {"no", "false", "without", "off", "disable", "0"}};

Status parseDeb822Block(const std::string& input_block,
                        std::vector<AptSource>& apt_sources) {
  std::vector<std::string> uris;
  std::vector<std::string> suites;

  for (const auto& input_line : osquery::split(input_block, "\n")) {
    // Skip empty lines
    if (input_line.empty()) {
      continue;
    }

    // Remove everything after # from the line for comments
    auto comment_pos = input_line.find("#");
    std::string line;
    if (comment_pos != std::string::npos) {
      line = input_line.substr(0, comment_pos);
    } else {
      line = input_line;
    }

    auto colon_pos = line.find(":");
    if (colon_pos == std::string::npos) {
      continue;
    }

    auto key = line.substr(0, colon_pos);
    std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) {
      return std::tolower(c);
    });
    auto value = line.substr(colon_pos + 1, std::string::npos);
    boost::trim(value);

    if (value.empty()) {
      continue;
    }

    if (key == "types") {
      auto types = osquery::split(value);
      if (std::find(types.begin(), types.end(), "deb") == types.end()) {
        return Status::failure("not a deb type repo");
      }
    }

    if (key == "enabled") {
      auto is_disabled_value = [&value](const char* disabled_value) {
        return boost::iequals(value, disabled_value);
      };
      if (std::any_of(kDeb822DisabledValues.begin(),
                      kDeb822DisabledValues.end(),
                      is_disabled_value)) {
        return Status::success();
      }
    }

    if (key == "uris") {
      for (auto& uri : osquery::split(value)) {
        const auto proto_end = uri.find("://");
        if (proto_end == std::string::npos) {
          continue;
        }
        // Cannot have trailing slashes
        while (!uri.empty() && uri.back() == '/') {
          uri.pop_back();
        }
        if (uri.size() <= proto_end + 3) {
          continue;
        }
        const auto uri_target = std::string(stripAuthorityCredentials(
            std::string_view(uri).substr(proto_end + 3)));
        if (uri_target.empty()) {
          continue;
        }
        uris.push_back(uri.substr(0, proto_end + 3) + uri_target);
      }
    }

    if (key == "suites") {
      for (const auto& suite : osquery::split(value)) {
        suites.push_back(suite);
      }
    }
  }

  if (uris.size() == 0) {
    return Status::failure("missing valid URIs");
  }

  if (suites.size() == 0) {
    return Status::failure("missing Suites");
  }

  for (const auto& uri : uris) {
    // All URLs should have protocol, checked earlier
    auto proto_end = uri.find("://");
    auto name = uri.substr(proto_end + 3);
    for (const auto& suite : suites) {
      auto suite_parts = osquery::split(suite, "/");
      AptSource apt_source;

      apt_source.base_uri = uri;
      apt_source.name = name + ' ' + suite;
      apt_source.cache_file.push_back(name);

      if (suite_parts.size() == 1) {
        apt_source.cache_file.push_back("dists");
        apt_source.cache_file.push_back(suite);
      } else {
        apt_source.cache_file.insert(apt_source.cache_file.end(),
                                     suite_parts.begin(),
                                     suite_parts.end());
      }

      apt_sources.push_back(apt_source);
    }
  }

  return Status::success();
}

void genDeb822Block(const std::string& source,
                    const std::string& block,
                    QueryData& results,
                    Logger& logger) {
  std::vector<AptSource> apt_sources;
  auto status = parseDeb822Block(block, apt_sources);

  if (!status.ok()) {
    logger.vlog(1,
                "failed to parse DEB822 block in " + source + ": " +
                    status.getMessage());
  }

  for (const auto& apt_source : apt_sources) {
    aptSourceToRow(source, apt_source, results, logger);
  }
}

static void genDeb822Source(const std::string& source,
                            QueryData& results,
                            Logger& logger) {
  std::string content;

  auto s = readFile(source, content);
  if (!s.ok()) {
    logger.log(google::GLOG_WARNING, s.getMessage());
    return;
  }

  std::vector<std::string> blocks;
  boost::algorithm::split_regex(blocks, content, boost::regex("\n\n"));
  for (const auto& block : blocks) {
    // Skip empty lines
    if (block.empty()) {
      continue;
    }
    genDeb822Block(source, block, results, logger);
  }
}

QueryData genAptSrcsImpl(QueryContext& context, Logger& logger) {
  QueryData results;

  // We are going to read a few files.
  auto dropper = DropPrivileges::get();
  dropper->dropTo("nobody");

  // Expect the APT home to be /etc/apt.
  std::vector<std::string> source_lists;
  if (pathExists("/etc/apt/sources.list")) {
    source_lists.push_back("/etc/apt/sources.list");
  }
  if (!resolveFilePattern(
          "/etc/apt/sources.list.d/%.list", source_lists, GLOB_FILES)) {
    logger.vlog(1, "Cannot resolve apt sources /etc/apt/sources.list.d");
    return results;
  }

  for (const auto& source : source_lists) {
    genAptSource(source, results, logger);
  }

  std::vector<std::string> source_deb822;
  if (!resolveFilePattern(
          "/etc/apt/sources.list.d/%.sources", source_deb822, GLOB_FILES)) {
    logger.vlog(1, "Cannot resolve apt sources /etc/apt/sources.list.d");
    return results;
  }

  for (const auto& source : source_deb822) {
    genDeb822Source(source, results, logger);
  }

  return results;
}

QueryData genAptSrcs(QueryContext& context) {
  if (hasNamespaceConstraint(context)) {
    return generateInNamespace(context, "apt_sources", genAptSrcsImpl);
  } else {
    GLOGLogger logger;
    return genAptSrcsImpl(context, logger);
  }
}
} // namespace tables
} // namespace osquery
