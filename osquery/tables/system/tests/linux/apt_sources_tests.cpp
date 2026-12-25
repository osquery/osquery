/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>

#include <osquery/tables/system/linux/apt_sources.h>

#include <boost/filesystem.hpp>

#include <gtest/gtest.h>

//#include <osquery/tables/system/posix/known_hosts.h>
//#include <osquery/utils/scope_guard.h>

namespace osquery {
namespace tables {

class AptSourcesImplTests : public testing::Test {};

struct AptTestCase {
  std::string input_line;
  std::string base_uri;
  std::string name;
  std::string cache_filename;
};

TEST_F(AptSourcesImplTests, parse_apt_source_line) {
  std::vector<AptTestCase> test_cases = {
      // normal line
      {"deb [arch=amd64] https://pkg.osquery.io/deb bionic main",
       "https://pkg.osquery.io/deb",
       "pkg.osquery.io/deb bionic",
       "pkg.osquery.io_deb_dists_bionic"},
      // extra leading spaces
      {"      deb [arch=amd64] https://pkg.osquery.io/deb bionic main",
       "https://pkg.osquery.io/deb",
       "pkg.osquery.io/deb bionic",
       "pkg.osquery.io_deb_dists_bionic"},
      // "dists" is not used in the cache name
      {"deb https://pkg.osquery.io apt/source/",
       "https://pkg.osquery.io",
       "pkg.osquery.io apt/source/",
       "pkg.osquery.io_apt_source"},
      // trailing slashes are stripped from URIs
      {"deb https://pkg.osquery.io/// apt/source/",
       "https://pkg.osquery.io",
       "pkg.osquery.io apt/source/",
       "pkg.osquery.io_apt_source"},
      // trailing comments are ok
      {"deb https://pkg.osquery.io deb main # this is a trailing comment",
       "https://pkg.osquery.io",
       "pkg.osquery.io deb",
       "pkg.osquery.io_dists_deb"},
      // components aren't required
      {"deb https://pkg.osquery.io deb",
       "https://pkg.osquery.io",
       "pkg.osquery.io deb",
       "pkg.osquery.io_dists_deb"},
      // multiple options are ok
      {"deb [arch=amd64 trusted=yes,no] https://pkg.osquery.io deb main",
       "https://pkg.osquery.io",
       "pkg.osquery.io deb",
       "pkg.osquery.io_dists_deb"},
      // multiple components is ok
      {"deb https://pkg.osquery.io deb main universe multiverse restricted",
       "https://pkg.osquery.io",
       "pkg.osquery.io deb",
       "pkg.osquery.io_dists_deb"},
      // ftp repos ok
      {"deb ftp://pkg.osquery.io deb main universe multiverse restricted",
       "ftp://pkg.osquery.io",
       "pkg.osquery.io deb",
       "pkg.osquery.io_dists_deb"},
      // underscores in host and path are escaped as %5f
      {"deb http://example.test_server.com/test_repo/deb noble main",
       "http://example.test_server.com/test_repo/deb",
       "example.test_server.com/test_repo/deb noble",
       "example.test%5fserver.com_test%5frepo_deb_dists_noble"},
      // tilde in path is escaped as %7e
      {"deb http://people.example.org/~alice/debian bookworm main",
       "http://people.example.org/~alice/debian",
       "people.example.org/~alice/debian bookworm",
       "people.example.org_%7ealice_debian_dists_bookworm"},
      // percent sign in path is escaped as %25
      {"deb http://repo.example.com/my%20repo/deb noble main",
       "http://repo.example.com/my%20repo/deb",
       "repo.example.com/my%20repo/deb noble",
       "repo.example.com_my%2520repo_deb_dists_noble"},
      // inline user:password credentials are stripped from URI, name, and cache
      {"deb http://user:secret@repo.example.com/debian bookworm main",
       "http://repo.example.com/debian",
       "repo.example.com/debian bookworm",
       "repo.example.com_debian_dists_bookworm"},
      // inline username-only credentials are stripped
      {"deb https://user@repo.example.com/debian bookworm main",
       "https://repo.example.com/debian",
       "repo.example.com/debian bookworm",
       "repo.example.com_debian_dists_bookworm"},
      // credentials with '@' in username/password and explicit port
      {"deb https://alice@corp.com:p@ss@repo.example.com:8443/debian bookworm "
       "main",
       "https://repo.example.com:8443/debian",
       "repo.example.com:8443/debian bookworm",
       "repo.example.com:8443_debian_dists_bookworm"},
      // '@' in path is preserved and escaped as %40 (not treated as userinfo)
      {"deb https://example.com/packages/@scope/repo noble main",
       "https://example.com/packages/@scope/repo",
       "example.com/packages/@scope/repo noble",
       "example.com_packages_%40scope_repo_dists_noble"},
      // inline credentials stripped while '@' in path is preserved and escaped
      {"deb https://user:pass@example.com/packages/@scope/repo noble main",
       "https://example.com/packages/@scope/repo",
       "example.com/packages/@scope/repo noble",
       "example.com_packages_%40scope_repo_dists_noble"},
      // port and '+' in suite are not escaped by APT URItoFileName
      {"deb http://mirror.example.com:8080/debian stable+next main",
       "http://mirror.example.com:8080/debian",
       "mirror.example.com:8080/debian stable+next",
       "mirror.example.com:8080_debian_dists_stable+next"},
      // escaped characters in suite name
      {"deb http://repo.example.com/apt noble_test~1 main",
       "http://repo.example.com/apt",
       "repo.example.com/apt noble_test~1",
       "repo.example.com_apt_dists_noble%5ftest%7e1"},
      // IPv6 host with credentials and port
      {"deb http://user:pass@[::1]:8080/debian bookworm main",
       "http://[::1]:8080/debian",
       "[::1]:8080/debian bookworm",
       "::1:8080_debian_dists_bookworm"},
      // non-ASCII UTF-8 bytes in URI path
      {"deb http://repo.example.com/caf\xc3\xa9 noble main",
       "http://repo.example.com/caf\xc3\xa9",
       "repo.example.com/caf\xc3\xa9 noble",
       "repo.example.com_caf%c3%a9_dists_noble"},
      // local file:/// repository with underscores
      {"deb file:///var/my_repo noble main",
       "file:///var/my_repo",
       "/var/my_repo noble",
       "_var_my%5frepo_dists_noble"},
  };

  for (const auto& test_case : test_cases) {
    AptSource apt_source;

    auto s = parseAptSourceLine(test_case.input_line, apt_source);
    ASSERT_TRUE(s.ok()) << "Test case \"" << test_case.input_line
                        << "\" Failed with " << s.getMessage();

    EXPECT_EQ(apt_source.base_uri, test_case.base_uri);
    EXPECT_EQ(apt_source.name, test_case.name);

    auto cache_filename = getCacheFilename(apt_source.cache_file);
    EXPECT_EQ(cache_filename, test_case.cache_filename);
  }
}

TEST_F(AptSourcesImplTests, test_failures) {
  AptSource apt_source;

  auto s = parseAptSourceLine(
      "debby [arch=amd64] https://pkg.osquery.io/bionic something main",
      apt_source);
  EXPECT_FALSE(s.ok()) << "no deb prefix";

  s = parseAptSourceLine(
      "debby [arch=amd64] https://pkg.osquery.io/deb deb main", apt_source);
  EXPECT_FALSE(s.ok()) << "deb elsewhere in line, no protocol found";

  s = parseAptSourceLine("# this is entirely a comment line", apt_source);
  ASSERT_FALSE(s.ok()) << "Comment line is invalid";

  s = parseAptSourceLine("   # comment https://pkg.osquery.io", apt_source);
  ASSERT_FALSE(s.ok()) << "Comment line is invalid";

  s = parseAptSourceLine("", apt_source);
  ASSERT_FALSE(s.ok()) << "Empty line is invalid";

  s = parseAptSourceLine("deb [arch=amd64] https:/pkg.osquery.io/deb deb main",
                         apt_source);
  EXPECT_FALSE(s.ok()) << "bad protocol";

  s = parseAptSourceLine("deb pkg.osquery.io", apt_source);
  EXPECT_FALSE(s.ok()) << "Protocol is required";

  s = parseAptSourceLine("deb [some=stuff more=stuff and=more] pkg.osquery.io",
                         apt_source);
  EXPECT_FALSE(s.ok()) << "Protocol is required";

  s = parseAptSourceLine(
      "deb [some=stuff more=stuff and=more] https://pkg.osquery.io",
      apt_source);
  EXPECT_FALSE(s.ok()) << "suite is required";

  s = parseAptSourceLine("deb [arch=amd64] https:// deb main", apt_source);
  EXPECT_FALSE(s.ok()) << "empty uri";

  s = parseAptSourceLine("deb https://user:secret@ deb main", apt_source);
  EXPECT_FALSE(s.ok()) << "empty uri after stripping credentials";

  s = parseAptSourceLine("deb https://pkg.osquery.io # deb main", apt_source);
  ASSERT_FALSE(s.ok()) << "incomplete line no suite";

  s = parseAptSourceLine("deb [option=1 options=2   ]", apt_source);
  ASSERT_FALSE(s.ok()) << "incomplete line no protocol";

  s = parseAptSourceLine(
      "deb [arch=amd64 trusted=yes,no https://pkg.osquery.io deb main",
      apt_source);
  ASSERT_FALSE(s.ok()) << "incomplete line run on options:";
}

TEST_F(AptSourcesImplTests, parse_deb_822_block) {
  std::vector<AptTestCase> test_cases = {
      // normal line
      {"Types: deb \n\
URIs: https://pkg.osquery.io/deb \n\
InvalidOption:\n\
# Commented Line\n\
Suites: noble \n\
Components: main \n\
Signed-By: /usr/share/keyrings/osquery-archive-keyring.gpg",
       "https://pkg.osquery.io/deb",
       "pkg.osquery.io/deb noble",
       "pkg.osquery.io_deb_dists_noble"},
      // extra leading spaces
      {"Types:          deb \n\
URIs:          https://pkg.osquery.io/deb \n\
Suites: noble \n\
Components: main \n\
Signed-By: /usr/share/keyrings/osquery-archive-keyring.gpg",
       "https://pkg.osquery.io/deb",
       "pkg.osquery.io/deb noble",
       "pkg.osquery.io_deb_dists_noble"},
      // "dists" is not used in the cache name
      {"Types: deb \n\
URIs: https://pkg.osquery.io \n\
Suites: noble/other \n\
Components: main \n\
Signed-By: /usr/share/keyrings/osquery-archive-keyring.gpg",
       "https://pkg.osquery.io",
       "pkg.osquery.io noble/other",
       "pkg.osquery.io_noble_other"},
      // trailing slashes are stripped from URIs
      {"Types: deb \n\
URIs: https://pkg.osquery.io//// \n\
Suites: noble \n\
Components: main \n\
Signed-By: /usr/share/keyrings/osquery-archive-keyring.gpg",
       "https://pkg.osquery.io",
       "pkg.osquery.io noble",
       "pkg.osquery.io_dists_noble"},
      // trailing comments are ok
      {"Types: deb # commented line \n\
uris: https://pkg.osquery.io \n\
# Entire commented line \n\
suites: noble \n\
Components: main # trailing comment \n\
Signed-By: /usr/share/keyrings/osquery-archive-keyring.gpg",
       "https://pkg.osquery.io",
       "pkg.osquery.io noble",
       "pkg.osquery.io_dists_noble"},
      // ftp repos ok
      {"Types: deb \n\
URIs: ftp://pkg.osquery.io \n\
Suites: noble \n\
Components: main \n\
Signed-By: /usr/share/keyrings/osquery-archive-keyring.gpg",
       "ftp://pkg.osquery.io",
       "pkg.osquery.io noble",
       "pkg.osquery.io_dists_noble"},
      // URIs with underscores in domain and path (issues #8624, #9470)
      {"Types: deb \n\
URIs: http://example.test_server.com/test_repo/deb \n\
Suites: noble \n\
Components: main",
       "http://example.test_server.com/test_repo/deb",
       "example.test_server.com/test_repo/deb noble",
       "example.test%5fserver.com_test%5frepo_deb_dists_noble"},
      // URI with tilde
      {"Types: deb \n\
URIs: http://people.example.org/~alice/debian \n\
Suites: bookworm \n\
Components: main",
       "http://people.example.org/~alice/debian",
       "people.example.org/~alice/debian bookworm",
       "people.example.org_%7ealice_debian_dists_bookworm"},
      // URI with inline credentials
      {"Types: deb \n\
URIs: http://user:secret@repo.example.com/debian \n\
Suites: bookworm \n\
Components: main",
       "http://repo.example.com/debian",
       "repo.example.com/debian bookworm",
       "repo.example.com_debian_dists_bookworm"},
      // URI with percent encoding and non-ASCII UTF-8 bytes
      {"Types: deb \n\
URIs: https://repo.example.com/my%20repo/caf\xc3\xa9 \n\
Suites: noble \n\
Components: main",
       "https://repo.example.com/my%20repo/caf\xc3\xa9",
       "repo.example.com/my%20repo/caf\xc3\xa9 noble",
       "repo.example.com_my%2520repo_caf%c3%a9_dists_noble"},
      // URI with '@' in path and inline credentials
      {"Types: deb \n\
URIs: https://user:pass@example.com/packages/@scope/repo \n\
Suites: noble \n\
Components: main",
       "https://example.com/packages/@scope/repo",
       "example.com/packages/@scope/repo noble",
       "example.com_packages_%40scope_repo_dists_noble"},
      // URI with IPv6 host and credentials
      {"Types: deb \n\
URIs: http://user:pass@[::1]:8080/debian \n\
Suites: bookworm \n\
Components: main",
       "http://[::1]:8080/debian",
       "[::1]:8080/debian bookworm",
       "::1:8080_debian_dists_bookworm"},
  };

  for (const auto& test_case : test_cases) {
    std::vector<AptSource> apt_sources;

    auto s = parseDeb822Block(test_case.input_line, apt_sources);
    ASSERT_TRUE(s.ok()) << "Test case \"" << test_case.input_line
                        << "\" Failed with " << s.getMessage();

    EXPECT_EQ(apt_sources[0].base_uri, test_case.base_uri);
    EXPECT_EQ(apt_sources[0].name, test_case.name);

    auto cache_filename = getCacheFilename(apt_sources[0].cache_file);
    EXPECT_EQ(cache_filename, test_case.cache_filename);
  }
}

TEST_F(AptSourcesImplTests, test_deb822_failures) {
  std::vector<AptSource> apt_sourecs;

  auto s = parseDeb822Block("", apt_sourecs);
  EXPECT_FALSE(s.ok()) << "missing valid URIs";
  EXPECT_EQ(apt_sourecs.size(), 0);

  s = parseDeb822Block("URIs: http://example.com", apt_sourecs);
  EXPECT_FALSE(s.ok()) << "missing Suites";
  EXPECT_EQ(apt_sourecs.size(), 0);

  s = parseDeb822Block("URIs: example.com http://example.com\nSuites: main",
                       apt_sourecs);
  EXPECT_TRUE(s.ok()) << "missing URL protocol skips that URL";
  EXPECT_EQ(apt_sourecs.size(), 1);
  apt_sourecs.clear();

  s = parseDeb822Block("URIs: https://\nSuites: noble", apt_sourecs);
  EXPECT_FALSE(s.ok()) << "empty URI without host is skipped";
  EXPECT_EQ(apt_sourecs.size(), 0);

  s = parseDeb822Block("URIs: https://user:secret@\nSuites: noble",
                       apt_sourecs);
  EXPECT_FALSE(s.ok()) << "empty URI after stripping credentials is skipped";
  EXPECT_EQ(apt_sourecs.size(), 0);
}

TEST_F(AptSourcesImplTests, test_deb822_enabled_field) {
  // The Enabled field follows APT's StringToBool() (apt-pkg/contrib/strutl.cc):
  // matching is case-insensitive, only an explicit negative disables a stanza,
  // and an absent or unrecognized value leaves the source enabled.
  struct EnabledTestCase {
    std::string value;
    bool expect_enabled;
    std::string description;
  };

  const std::vector<EnabledTestCase> test_cases = {
      // Negative values recognized by StringToBool()
      {"no", false, "no"},
      {"false", false, "false"},
      {"without", false, "without"},
      {"off", false, "off"},
      {"disable", false, "disable"},
      {"0", false, "0"},

      // Matching is case-insensitive
      {"No", false, "No (mixed case)"},
      {"OFF", false, "OFF (upper case)"},
      {"FaLsE", false, "FaLsE (mixed case)"},

      // Affirmative values recognized by StringToBool(). "yes" and "true" were
      // previously dropped because the parser only accepted "on".
      {"yes", true, "yes"},
      {"true", true, "true"},
      {"with", true, "with"},
      {"on", true, "on"},
      {"enable", true, "enable"},
      {"1", true, "1"},
      {"YES", true, "YES (upper case)"},

      // Unrecognized values leave the source enabled: APT's ParseStanza()
      // calls StringToBool(Enabled) with no Default, so the declared default
      // of -1 (apt-pkg/contrib/strutl.h) is returned for unknown input, and
      // the stanza is only skipped when the result is false (0).
      {"banana", true, "unrecognized value"},
  };

  for (const auto& test_case : test_cases) {
    std::vector<AptSource> apt_sources;

    auto block =
        "URIs: http://example.com\nSuites: main\nEnabled: " + test_case.value;
    auto s = parseDeb822Block(block, apt_sources);

    // A disabled stanza is skipped, not an error.
    ASSERT_TRUE(s.ok()) << "Enabled: " << test_case.description
                        << " failed with " << s.getMessage();
    EXPECT_EQ(apt_sources.size(), test_case.expect_enabled ? 1U : 0U)
        << "Enabled: " << test_case.description;
  }

  // An Enabled field with no value is treated as absent, so the source stays
  // enabled.
  std::vector<AptSource> apt_sources;
  auto s = parseDeb822Block("URIs: http://example.com\nSuites: main\nEnabled:",
                            apt_sources);
  EXPECT_TRUE(s.ok()) << "empty Enabled value";
  EXPECT_EQ(apt_sources.size(), 1U) << "empty Enabled value stays enabled";
  apt_sources.clear();

  // An absent Enabled field means enabled.
  s = parseDeb822Block("URIs: http://example.com\nSuites: main", apt_sources);
  EXPECT_TRUE(s.ok()) << "absent Enabled field";
  EXPECT_EQ(apt_sources.size(), 1U) << "absent Enabled field stays enabled";
}

TEST_F(AptSourcesImplTests, get_cache_filename) {
  struct CacheFilenameTestCase {
    std::vector<std::string> components;
    std::string expected;
    std::string description;
  };

  const std::vector<CacheFilenameTestCase> test_cases = {
      {{}, "", "empty input"},
      {{"pkg.osquery.io/deb", "dists", "bionic"},
       "pkg.osquery.io_deb_dists_bionic",
       "standard URI"},
      {{"example.test_server.com/test_repo/deb", "dists", "noble"},
       "example.test%5fserver.com_test%5frepo_deb_dists_noble",
       "underscores in host and path"},
      {{"people.example.org/~alice/debian", "dists", "bookworm"},
       "people.example.org_%7ealice_debian_dists_bookworm",
       "tilde in path"},
      {{"example.com/my%20repo/100%pure", "dists", "noble"},
       "example.com_my%2520repo_100%25pure_dists_noble",
       "percent signs escaped as %25"},
      {{"example.com/my repo", "dists", "noble"},
       "example.com_my%20repo_dists_noble",
       "spaces escaped as %20"},
      {{"example.com/ctrl\x01\t\x1f\x7f"
        "end",
        "dists",
        "noble"},
       "example.com_ctrl%01%09%1f%7fend_dists_noble",
       "control bytes and DEL escaped"},
      {{"example.com/caf\xc3\xa9/\xff", "dists", "noble"},
       "example.com_caf%c3%a9_%ff_dists_noble",
       "non-ASCII and high bytes >= 0x7F escaped"},
      {{"example.com/\\|{}[]<>\"^~_=!@#$%^&*", "dists", "noble"},
       "example.com_%5c%7c%7b%7d%5b%5d%3c%3e%22%5e%7e%5f%3d%21%40%23%24%25%5e%"
       "26%2a_dists_noble",
       "all APT QuoteString bad characters"},
      {{"example.com/a-b.c+d:e;f,g(h)i?j'k`l", "dists", "noble"},
       "example.com_a-b.c+d:e;f,g(h)i?j'k`l_dists_noble",
       "safe ASCII punctuation left unescaped"},
      {{"user:secret@repo.example.com/debian", "dists", "bookworm"},
       "repo.example.com_debian_dists_bookworm",
       "user:pass@ stripped without scheme"},
      {{"https://user:secret@repo.example.com/debian", "dists", "bookworm"},
       "repo.example.com_debian_dists_bookworm",
       "scheme and user:pass@ stripped"},
      {{"user@repo.example.com/debian", "dists", "bookworm"},
       "repo.example.com_debian_dists_bookworm",
       "user@ stripped"},
      {{"user:@repo.example.com/debian", "dists", "bookworm"},
       "repo.example.com_debian_dists_bookworm",
       "user:@ stripped"},
      {{":secret@repo.example.com/debian", "dists", "bookworm"},
       "repo.example.com_debian_dists_bookworm",
       ":pass@ stripped"},
      {{"alice@corp.com:p@ss@repo.example.com:8443/debian",
        "dists",
        "bookworm"},
       "repo.example.com:8443_debian_dists_bookworm",
       "multiple '@' in authority credentials"},
      {{"@repo.example.com/debian", "dists", "bookworm"},
       "%40repo.example.com_debian_dists_bookworm",
       "leading '@' at index 0 is escaped like APT"},
      {{"user_name:pass_word@test_host.example.com/my_repo", "dists", "noble"},
       "test%5fhost.example.com_my%5frepo_dists_noble",
       "credentials stripped before escaping host and path"},
      {{"example.com/packages/@scope/repo", "dists", "noble"},
       "example.com_packages_%40scope_repo_dists_noble",
       "'@' in path is escaped rather than treated as credentials"},
      {{"user:pass@example.com/packages/@scope/repo", "dists", "noble"},
       "example.com_packages_%40scope_repo_dists_noble",
       "credentials stripped while '@' in path is escaped"},
      {{"user:pass@[::1]:8080/path/[bracket]", "dists", "bookworm"},
       "::1:8080_path_%5bbracket%5d_dists_bookworm",
       "IPv6 host brackets unwrapped while path brackets are escaped"},
      {{"example.com/proxy/http://upstream", "dists", "noble"},
       "example.com_proxy_http:__upstream_dists_noble",
       "'://' in path is not mistaken for a scheme"},
      {{"file:///var/my_repo", "dists", "noble"},
       "_var_my%5frepo_dists_noble",
       "file:/// URI with scheme"},
      {{"/var/@local/my_repo", "dists", "noble"},
       "_var_%40local_my%5frepo_dists_noble",
       "scheme-less local path with '@' and '_'"},
  };

  for (const auto& test_case : test_cases) {
    EXPECT_EQ(getCacheFilename(test_case.components), test_case.expected)
        << "Case: " << test_case.description;
  }
}

TEST_F(AptSourcesImplTests, get_cache_file_path) {
  struct TempDirGuard {
    boost::filesystem::path path;
    TempDirGuard()
        : path(boost::filesystem::temp_directory_path() /
               boost::filesystem::unique_path(
                   "osquery_apt_sources_test_%%%%-%%%%")) {
      boost::filesystem::create_directories(path);
    }
    ~TempDirGuard() {
      boost::system::error_code ec;
      boost::filesystem::remove_all(path, ec);
    }
  };

  TempDirGuard temp_dir;
  const auto lists_dir = temp_dir.path.string();
  const std::string cache_name =
      "example.test%5fserver.com_test%5frepo_deb_dists_noble";

  EXPECT_TRUE(getCacheFilePath("", lists_dir).empty());
  EXPECT_TRUE(getCacheFilePath(cache_name, lists_dir).empty());

  // A decoy file matching a '%'->'*' glob must not match an exact lookup.
  const auto decoy_path =
      temp_dir.path /
      "example.testX5fserver.com_testX5frepo_deb_dists_noble_InRelease";
  {
    std::ofstream decoy(decoy_path.string());
    decoy << "Origin: Decoy\n";
  }
  EXPECT_TRUE(getCacheFilePath(cache_name, lists_dir).empty());

  // A directory named <cache_name>_InRelease must be ignored.
  const auto dir_inrelease = temp_dir.path / (cache_name + "_InRelease");
  boost::filesystem::create_directory(dir_inrelease);
  EXPECT_TRUE(getCacheFilePath(cache_name, lists_dir).empty());

  // Falls back to _Release when _InRelease is not a file.
  const auto release_path = temp_dir.path / (cache_name + "_Release");
  {
    std::ofstream release_file(release_path.string());
    release_file << "Origin: Example\n";
  }
  EXPECT_EQ(getCacheFilePath(cache_name, lists_dir), release_path.string());

  // Prefers _InRelease over _Release when both files exist.
  boost::filesystem::remove(dir_inrelease);
  {
    std::ofstream inrelease_file(dir_inrelease.string());
    inrelease_file << "Origin: Example\n";
  }
  EXPECT_EQ(getCacheFilePath(cache_name, lists_dir), dir_inrelease.string());
}

} // namespace tables
} // namespace osquery
