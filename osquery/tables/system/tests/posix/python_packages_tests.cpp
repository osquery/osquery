/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <set>
#include <string>

#include <boost/filesystem.hpp>
#include <gtest/gtest.h>

#include <osquery/core/tables.h>
#include <osquery/worker/logging/glog/glog_logger.h>

namespace osquery {
namespace tables {

void genSiteDirectories(const std::string& site,
                        QueryData& results,
                        Logger& logger,
                        const std::int64_t& user_id,
                        bool recursive);

std::vector<std::string> getSiteDirectoriesForHome(
    const std::string& home_directory);

namespace fs = boost::filesystem;

class PythonPackagesTests : public testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            fs::unique_path("osquery.python_packages_tests.%%%%-%%%%");
    ASSERT_TRUE(fs::create_directories(root_));
    // Canonical, because listing a directory canonicalizes its path: on
    // macOS the temp directory is behind a /var symlink.
    root_ = fs::canonical(root_);
  }

  void TearDown() override {
    fs::remove_all(root_);
  }

  /// Writes a metadata file of the given kind, with a directory tree
  /// relative to the test root.
  void writeMetadata(const std::string& dir,
                     const char* metadata_file,
                     const std::string& name) {
    auto full = root_ / dir;
    ASSERT_TRUE(fs::create_directories(full));
    std::ofstream stream((full / metadata_file).string());
    stream << "Metadata-Version: 2.1\n"
           << "Name: " << name << "\n"
           << "Version: 1.0\n"
           << "Summary: test package\n";
  }

  /// Lists site with the given recursion and returns the reported names.
  std::set<std::string> listSite(const std::string& site, bool recursive) {
    GLOGLogger logger;
    QueryData results;
    genSiteDirectories(site, results, logger, 0, recursive);

    std::set<std::string> names;
    for (const auto& row : results) {
      EXPECT_EQ(row.at("directory"), site);
      EXPECT_TRUE(row.count("name") > 0);
      EXPECT_TRUE(row.count("version") > 0);
      names.insert(row.at("name"));
    }
    return names;
  }

  fs::path root_;
};

TEST_F(PythonPackagesTests, test_top_level_metadata_without_recursion) {
  // A site-packages tree: top-level metadata, plus a package with vendored
  // metadata nested inside it.
  writeMetadata("site-packages/foo.dist-info", "METADATA", "foo");
  writeMetadata("site-packages/bar.egg-info", "PKG-INFO", "bar");
  writeMetadata("site-packages/somelib/somelib_vendored.dist-info",
                "METADATA",
                "vendored");

  auto site = (root_ / "site-packages").string();
  auto names = listSite(site, false);

  // The non-recursive listing reports the installed distributions only.
  std::set<std::string> expected{"foo", "bar"};
  EXPECT_EQ(names, expected);
}

TEST_F(PythonPackagesTests, test_vendored_metadata_with_recursion) {
  // The recursive search, still used for user-supplied directories,
  // also reports vendored metadata nested inside packages.
  writeMetadata("site-packages/foo.dist-info", "METADATA", "foo");
  writeMetadata("site-packages/somelib/somelib_vendored.dist-info",
                "METADATA",
                "vendored");

  auto site = (root_ / "site-packages").string();
  auto names = listSite(site, true);

  std::set<std::string> expected{"foo", "vendored"};
  EXPECT_EQ(names, expected);
}

TEST_F(PythonPackagesTests, test_user_site_layout) {
  // The ~/.local/lib/pythonX.Y/site-packages layout, enumerated without
  // recursion.
  writeMetadata("home/.local/lib/python3.11/site-packages/baz.dist-info",
                "METADATA",
                "baz");

  auto site = (root_ / "home/.local/lib/python3.11/site-packages").string();
  auto names = listSite(site, false);

  std::set<std::string> expected{"baz"};
  EXPECT_EQ(names, expected);
}

TEST_F(PythonPackagesTests, test_site_directories_for_home) {
  // A home directory holding the three layouts from kUserDirectoryPaths
  // that resolve through different mechanisms: the pip user site and the
  // conda base environment resolve the % pattern directly, and the pyenv
  // version tree resolves through the nested version walk.
  auto home = root_ / "home";
  writeMetadata(
      "home/.local/lib/python3.11/site-packages/x.dist-info", "METADATA", "x");
  writeMetadata("home/miniconda3/lib/python3.12/site-packages/y.dist-info",
                "METADATA",
                "y");
  writeMetadata(
      "home/.pyenv/versions/3.12.0/lib/python3.12/site-packages/"
      "z.dist-info",
      "METADATA",
      "z");
#ifdef __APPLE__
  // The macOS user site layout, with no lib/python level.
  writeMetadata(
      "home/Library/Python/3.9/site-packages/w.dist-info", "METADATA", "w");
#endif

  // A symlinked virtualenv, as virtualenvwrapper setups manage them: the
  // container holds only links, so the version walk must follow them to
  // the real environment.
  writeMetadata("home/work/proj/lib/python3.11/site-packages/v.dist-info",
                "METADATA",
                "v");
  {
    auto container = home / ".virtualenvs";
    ASSERT_TRUE(fs::create_directories(container));
    fs::create_symlink("../work/proj", container / "proj");
    // An alias of a version already in the listing collapses to it.
    fs::create_symlink("3.12.0", home / ".pyenv/versions/3.12");
  }

  auto sites = getSiteDirectoriesForHome(home.string());

  std::set<std::string> expected{
      (home / ".local/lib/python3.11/site-packages").string(),
      (home / "miniconda3/lib/python3.12/site-packages").string(),
      (home / ".pyenv/versions/3.12.0/lib/python3.12/site-packages").string(),
      // The symlinked environment resolves to its target.
      (home / "work/proj/lib/python3.11/site-packages").string(),
  };
#ifdef __APPLE__
  expected.insert((home / "Library/Python/3.9/site-packages").string());
#endif
  std::set<std::string> found(sites.begin(), sites.end());
  for (const auto& site : expected) {
    // The enumerated paths keep the trailing slash of their pattern.
    EXPECT_TRUE(found.count(site + "/") > 0) << "missing site " << site;
  }
  // The 3.12 alias collapsed into 3.12.0, not a second entry.
  auto alias_site =
      (home / ".pyenv/versions/3.12/lib/python3.12/site-packages").string();
  EXPECT_EQ(found.count(alias_site + "/"), 0u);
}

} // namespace tables
} // namespace osquery
