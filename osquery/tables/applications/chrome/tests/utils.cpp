/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <memory>

#include <gtest/gtest.h>

#include <boost/filesystem.hpp>
#include <boost/property_tree/json_parser.hpp>

#include <osquery/filesystem/local_path.h>
#include <osquery/hashing/hashing.h>
#include <osquery/tables/applications/chrome/utils.h>

namespace osquery {

namespace tables {

namespace {

namespace fs = boost::filesystem;

#ifdef WIN32
constexpr auto kTestProfilePath =
    "C:\\Users\\user\\AppData\\Local\\Google\\Chrome\\User Data\\Default";

constexpr auto kTestExtensionPath =
    "C:\\Users\\user\\AppData\\Local\\Google\\Chrome\\User "
    "Data\\Default\\Extensions\\extension\\1.00.0_0";

constexpr auto kTestProfilePreferences = R"PREFERENCES(
{
  "extensions": {
    "settings": {
      "extension_identifier1": {
        "from_webstore": true,
        "install_time": "13251308956895241",
        "path": "extension\\1.00.0_0",
        "state": 1
      },
      "extension_identifier2": {
        "from_webstore": false,
        "install_time": "13251308956895242",
        "path": "C:\\absolute\\path\\to\\extension\\1.00.0_0",
        "state": 0
      }
    }
  },
  "profile": { "name": "test" }
}
)PREFERENCES";

constexpr auto kOutOfProfileTestExtensionPath =
    "C:\\absolute\\path\\to\\extension\\1.00.0_0";
constexpr auto kTestExtensionPreferencesPath = "extension\\\\1.00.0_0";

#else
// A root that does not exist anywhere: on macOS /home is an automount point,
// where the extension paths would be refused.
constexpr auto kTestProfilePath =
    "/osquery-tests/home/user/.config/google-chrome/Default";

constexpr auto kTestExtensionPath =
    "/osquery-tests/home/user/.config/google-chrome/Default/Extensions/"
    "extension/1.00.0_0";

constexpr auto kTestProfilePreferences = R"PREFERENCES(
{
  "extensions": {
    "settings": {
      "extension_identifier1": {
        "from_webstore": true,
        "install_time": "13251308956895241",
        "path": "extension/1.00.0_0",
        "state": 1
      },
      "extension_identifier2": {
        "from_webstore": false,
        "install_time": "13251308956895242",
        "path": "/absolute/path/to/extension/1.00.0_0",
        "state": 0
      }
    }
  },
  "profile": { "name": "test" }
}
)PREFERENCES";

constexpr auto kOutOfProfileTestExtensionPath =
    "/absolute/path/to/extension/1.00.0_0";
constexpr auto kTestExtensionPreferencesPath = "extension/1.00.0_0";
#endif

std::string makeTestPreferences(const std::string& extension_properties) {
  auto properties = extension_properties;
  if (!properties.empty()) {
    properties += ",";
  }

  return R"PREFERENCES({
  "extensions": {
    "settings": {
      "extension_identifier1": {
        )PREFERENCES" +
         properties + "\"path\": \"" + kTestExtensionPreferencesPath +
         R"PREFERENCES("
      }
    }
  },
  "profile": { "name": "test" }
})PREFERENCES";
}

constexpr auto kTestPreferencesWithoutExtension = R"PREFERENCES(
{
  "extensions": { "settings": {} },
  "profile": { "name": "test" }
}
)PREFERENCES";

constexpr auto kTestExtensionManifest = R"MANIFEST(
{
  "author": "Author",
  "background": { "persistent": "true" },
  "content_scripts": [
    {
      "js": [ "/js/1.js", "/js/2.js" ],
      "matches": [ "http://*/1*", "https://*/2*" ]
    },
    {
      "js": [ "/js/3.js", "/js/4.js" ],
      "matches": [ "http://*/3*", "https://*/4*" ]
    }
  ],
  "default_locale": "en",
  "current_locale": "en",
  "description": "Description",
  "key": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmJNzUNVjS6Q1qe0NRqpmfX/oSJdgauSZNdfeb5RV1Hji21vX0TivpP5gq0fadwmvmVCtUpOaNUopgejiUFm/iKHPs0o3x7hyKk/eX0t2QT3OZGdXkPiYpTEC0f0p86SQaLoA2eHaOG4uCGi7sxLJmAXc6IsxGKVklh7cCoLUgWEMnj8ZNG2Y8UKG3gBdrpES5hk7QyFDMraO79NmSlWRNgoJHX6XRoY66oYThFQad8KL8q3pf3Oe8uBLKywohU0ZrDPViWHIszXoE9HEvPTFAbHZ1umINni4W/YVs+fhqHtzRJcaKJtsTaYy+cholu5mAYeTZqtHf6bcwJ8t9i2afwIDAQAB",
  "name": "Test extension",
  "permissions": [ "1", "2" ],
  "optional_permissions": [ "3", "4" ],
  "update_url": "https://clients2.google.com/service/update2/crx",
  "version": "1.00.0"
}
)MANIFEST";

constexpr auto kTestLocalizationFile = R"LOCALIZATION(
{
   "appdesc": {
      "message": "Description"
   },
   "appname": {
      "message": "Name"
   }
}
)LOCALIZATION";

constexpr auto kTestProfilePreferencesWithSearchEngine = R"PREFERENCES(
{
  "default_search_provider_data": {
    "template_url_data": {
      "short_name": "Test Search",
      "keyword": "test",
      "url": "https://search.example.com/?q={searchTerms}"
    }
  },
  "profile": { "name": "test" }
}
)PREFERENCES";

const std::vector<std::pair<std::string, std::string>>
    kExpectedContentScriptsMatches = {
        {"/js/1.js", "http://*/1*"},
        {"/js/2.js", "http://*/1*"},
        {"/js/1.js", "https://*/2*"},
        {"/js/2.js", "https://*/2*"},
        {"/js/3.js", "http://*/3*"},
        {"/js/4.js", "http://*/3*"},
        {"/js/3.js", "https://*/4*"},
        {"/js/4.js", "https://*/4*"},
};

const std::unordered_map<std::string, std::string>
    kExpectedExtensionProperties = {
        {"name", "Test extension"},
        {"key",
         "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmJNzUNVjS6Q1qe0NRqpmfX/"
         "oSJdgauSZNdfeb5RV1Hji21vX0TivpP5gq0fadwmvmVCtUpOaNUopgejiUFm/"
         "iKHPs0o3x7hyKk/"
         "eX0t2QT3OZGdXkPiYpTEC0f0p86SQaLoA2eHaOG4uCGi7sxLJmAXc6IsxGKVklh7cCoLU"
         "gWEMnj8ZNG2Y8UKG3gBdrpES5hk7QyFDMraO79NmSlWRNgoJHX6XRoY66oYThFQad8KL8"
         "q3pf3Oe8uBLKywohU0ZrDPViWHIszXoE9HEvPTFAbHZ1umINni4W/"
         "YVs+fhqHtzRJcaKJtsTaYy+cholu5mAYeTZqtHf6bcwJ8t9i2afwIDAQAB"},
        {"update_url", "https://clients2.google.com/service/update2/crx"},
        {"version", "1.00.0"},
        {"author", "Author"},
        {"default_locale", "en"},
        {"current_locale", "en"},
        {"persistent", "true"},
        {"description", "Description"},
        {"permissions", "1, 2"},
        {"optional_permissions", "3, 4"},
        {"permissions_json", "{\"\":\"1\",\"\":\"2\"}"},
        {"optional_permissions_json", "{\"\":\"3\",\"\":\"4\"}"},
};

const std::string kExpectedComputedExtensionIdentifier{
    "cjpalhdlnbpafiamejdnhcphjbkeiagm"};

ChromeProfileList getProfilesForTestPreferences(
    const std::string& preferences,
    const std::string& secure_preferences = {}) {
  ChromeProfileSnapshot::Extension extension_snapshot;
  extension_snapshot.path = kTestExtensionPath;
  extension_snapshot.manifest = kTestExtensionManifest;

  ChromeProfileSnapshot snapshot;
  snapshot.type = ChromeBrowserType::GoogleChrome;
  snapshot.path = kTestProfilePath;
  snapshot.preferences = preferences;
  snapshot.secure_preferences = secure_preferences;
  snapshot.uid = 1000;
  snapshot.referenced_extensions.insert(
      {extension_snapshot.path, extension_snapshot});

  return getChromeProfilesFromSnapshotList({snapshot});
}

} // namespace

class ChromeUtilsTests : public ::testing::Test {};

TEST_F(ChromeUtilsTests, getChromeBrowserName) {
  auto browser_name = getChromeBrowserName(ChromeBrowserType::GoogleChrome);
  EXPECT_EQ(browser_name, "chrome");

  browser_name = getChromeBrowserName(ChromeBrowserType::Brave);
  EXPECT_EQ(browser_name, "brave");

  browser_name = getChromeBrowserName(ChromeBrowserType::Chromium);
  EXPECT_EQ(browser_name, "chromium");

  browser_name = getChromeBrowserName(ChromeBrowserType::Yandex);
  EXPECT_EQ(browser_name, "yandex");

  browser_name = getChromeBrowserName(ChromeBrowserType::Opera);
  EXPECT_EQ(browser_name, "opera");

  browser_name = getChromeBrowserName(ChromeBrowserType::Edge);
  EXPECT_EQ(browser_name, "edge");

  browser_name = getChromeBrowserName(ChromeBrowserType::EdgeBeta);
  EXPECT_EQ(browser_name, "edge_beta");

  browser_name = getChromeBrowserName(ChromeBrowserType::GoogleChromeBeta);
  EXPECT_EQ(browser_name, "chrome_beta");

  browser_name = getChromeBrowserName(ChromeBrowserType::GoogleChromeDev);
  EXPECT_EQ(browser_name, "chrome_dev");

  browser_name = getChromeBrowserName(ChromeBrowserType::GoogleChromeCanary);
  EXPECT_EQ(browser_name, "chrome_canary");

  browser_name = getChromeBrowserName(ChromeBrowserType::BraveBeta);
  EXPECT_EQ(browser_name, "brave_beta");

  browser_name = getChromeBrowserName(ChromeBrowserType::BraveNightly);
  EXPECT_EQ(browser_name, "brave_nightly");

  browser_name = getChromeBrowserName(ChromeBrowserType::EdgeDev);
  EXPECT_EQ(browser_name, "edge_dev");

  browser_name = getChromeBrowserName(ChromeBrowserType::EdgeCanary);
  EXPECT_EQ(browser_name, "edge_canary");

  browser_name = getChromeBrowserName(ChromeBrowserType::Vivaldi);
  EXPECT_EQ(browser_name, "vivaldi");

  browser_name = getChromeBrowserName(ChromeBrowserType::Arc);
  EXPECT_EQ(browser_name, "arc");

  browser_name = getChromeBrowserName(ChromeBrowserType::Dia);
  EXPECT_EQ(browser_name, "dia");

  browser_name = getChromeBrowserName(ChromeBrowserType::PerplexityComet);
  EXPECT_EQ(browser_name, "comet");
}

TEST_F(ChromeUtilsTests, getExtensionContentScriptsMatches) {
  pt::iptree parsed_manifest;

  std::stringstream json_stream;
  json_stream << kTestExtensionManifest;
  pt::read_json(json_stream, parsed_manifest);

  auto entry_list = getExtensionContentScriptsMatches(parsed_manifest);
  ASSERT_EQ(entry_list.size(), kExpectedContentScriptsMatches.size());

  for (const auto& expected : kExpectedContentScriptsMatches) {
    const auto& script = std::get<0>(expected);
    const auto& match = std::get<1>(expected);

    auto entry_it =
        std::find_if(entry_list.begin(),
                     entry_list.end(),

                     [&script, &match](const ContentScriptsEntry& e) -> bool {
                       return (e.script == script && e.match == match);
                     });

    EXPECT_TRUE(entry_it != entry_list.end());
  }
}

std::string trim_trailing_newline(const std::string& str) {
  auto end = str.find_last_not_of('\n');
  return (end == std::string::npos) ? "" : str.substr(0, end + 1);
}

TEST_F(ChromeUtilsTests, getExtensionProperties) {
  pt::iptree parsed_manifest;

  std::stringstream json_stream;
  json_stream << kTestExtensionManifest;
  pt::read_json(json_stream, parsed_manifest);

  ChromeProfile::Extension::Properties properties;
  auto status = getExtensionProperties(properties, parsed_manifest);
  ASSERT_TRUE(status.ok()) << "Failed to parse the extension properties: "
                           << status.getMessage();

  ASSERT_EQ(properties.size(), kExpectedExtensionProperties.size());

  for (const auto& expected : kExpectedExtensionProperties) {
    const auto& property_name = expected.first;
    const auto& expected_value = expected.second;

    auto property_it = properties.find(property_name);
    ASSERT_TRUE(property_it != properties.end());

    const auto& value = property_it->second;
    std::string trimmed_value = trim_trailing_newline(value);
    EXPECT_EQ(trimmed_value, expected_value);
  }
}

TEST_F(ChromeUtilsTests, getProfileNameFromPreferences) {
  pt::iptree parsed_preferences;

  std::stringstream json_stream;
  json_stream << kTestProfilePreferences;
  pt::read_json(json_stream, parsed_preferences);

  std::string name;
  auto status = getProfileNameFromPreferences(name, parsed_preferences);
  EXPECT_TRUE(status.ok());
  EXPECT_EQ(name, "test");
}

TEST_F(ChromeUtilsTests, getStringLocalization) {
  pt::iptree parsed_localization;

  std::stringstream json_stream;
  json_stream << kTestLocalizationFile;
  pt::read_json(json_stream, parsed_localization);

  std::string localized_string;
  auto status = getStringLocalization(
      localized_string, parsed_localization, "test_string");

  EXPECT_TRUE(status.ok());
  EXPECT_EQ(localized_string, "test_string");

  status = getStringLocalization(
      localized_string, parsed_localization, "__MSG_appdesc__");

  EXPECT_TRUE(status.ok());
  EXPECT_EQ(localized_string, "Description");

  status = getStringLocalization(
      localized_string, parsed_localization, "__MSG_appname__");

  EXPECT_TRUE(status.ok());
  EXPECT_EQ(localized_string, "Name");

  status = getStringLocalization(
      localized_string, parsed_localization, "__MSG_ApPNamE__");

  EXPECT_TRUE(status.ok());
  EXPECT_EQ(localized_string, "Name");

  status = getStringLocalization(
      localized_string, parsed_localization, "__MSG_missing__");

  EXPECT_FALSE(status.ok());
  EXPECT_EQ(localized_string, "__MSG_missing__");
}

TEST_F(ChromeUtilsTests, getExtensionProfileSettings) {
  pt::iptree parsed_preferences;

  std::stringstream json_stream;
  json_stream << kTestProfilePreferences;
  pt::read_json(json_stream, parsed_preferences);

  ChromeProfile::Extension extension;
  auto status = getExtensionProfileSettings(extension.profile_settings,
                                            parsed_preferences,
                                            kTestExtensionPath,
                                            kTestProfilePath);

  auto state = getExtensionProfileSettingsValue(extension, "state");
  auto from_webstore =
      getExtensionProfileSettingsValue(extension, "from_webstore");

  auto install_time =
      getExtensionProfileSettingsValue(extension, "install_time");

  auto ref_identifier =
      getExtensionProfileSettingsValue(extension, "referenced_identifier");

  EXPECT_EQ(state, "1");
  EXPECT_EQ(from_webstore, "true");
  EXPECT_EQ(install_time, "13251308956895241");
  EXPECT_EQ(ref_identifier, "extension_identifier1");

  status = getExtensionProfileSettings(extension.profile_settings,
                                       parsed_preferences,
                                       kOutOfProfileTestExtensionPath,
                                       kTestProfilePath);

  state = getExtensionProfileSettingsValue(extension, "state");
  from_webstore = getExtensionProfileSettingsValue(extension, "from_webstore");
  install_time = getExtensionProfileSettingsValue(extension, "install_time");
  ref_identifier =
      getExtensionProfileSettingsValue(extension, "referenced_identifier");

  EXPECT_EQ(state, "0");
  EXPECT_EQ(from_webstore, "false");
  EXPECT_EQ(install_time, "13251308956895242");
  EXPECT_EQ(ref_identifier, "extension_identifier2");
}

TEST_F(ChromeUtilsTests, getExtensionPathFromPreferences) {
#ifdef WIN32
  const std::string relative_path = "extension\\1.00.0_0";
#else
  const std::string relative_path = "extension/1.00.0_0";
#endif

  // A relative path is in the profile's Extensions folder; an absolute one,
  // an unpacked extension, is used as is.
  EXPECT_EQ(getExtensionPathFromPreferences(kTestProfilePath, relative_path),
            std::string(kTestExtensionPath));
  EXPECT_EQ(getExtensionPathFromPreferences(kTestProfilePath,
                                            kOutOfProfileTestExtensionPath),
            std::string(kOutOfProfileTestExtensionPath));

#ifdef WIN32
  // Opening these as SYSTEM would authenticate to the named server, or open a
  // device.
  for (const auto& path : {"\\\\attacker\\share\\ext",
                           "//attacker/share/ext",
                           "\\\\attacker@SSL@443\\dav\\ext",
                           "\\\\?\\UNC\\attacker\\share\\ext",
                           "C:\\ext\\NUL"}) {
    EXPECT_FALSE(getExtensionPathFromPreferences(kTestProfilePath, path))
        << path;
  }
#endif
}

#ifndef WIN32
TEST_F(ChromeUtilsTests, getExtensionPathFromPreferences_resolvesSymlinks) {
  auto base = fs::canonical(fs::temp_directory_path()) /
              fs::unique_path("osquery.chrome_paths.%%%%-%%%%");
  fs::create_directories(base / "unpacked");
  fs::create_symlink(base / "unpacked", base / "link");

  EXPECT_EQ(getExtensionPathFromPreferences(kTestProfilePath,
                                            (base / "link").string()),
            (base / "unpacked").string());

  fs::remove_all(base);
}

TEST_F(ChromeUtilsTests, getExtensionPathFromPreferences_refusesAutomounts) {
  // Looking up a name inside an automount point mounts the server it names
  // (autofs -hosts on /net), so an extension path there is never read.
  auto mounts = getMountTable();
  std::string automount_point;
  for (const auto& point : mounts.automount_points) {
    automount_point = point;
    break;
  }
  if (automount_point.empty()) {
    GTEST_SKIP() << "no automount point on this machine";
  }

  auto path = automount_point + "/osquery-test-not-mounted/extension";
  EXPECT_FALSE(getExtensionPathFromPreferences(kTestProfilePath, path)) << path;

  // getExtensionProfileSettings does not match an extension to it either.
  auto preferences = R"({"extensions": {"settings": {"id": {"path": ")" + path +
                     R"(", "state": 1}}}})";
  pt::iptree parsed_preferences;
  std::stringstream json_stream(preferences);
  pt::read_json(json_stream, parsed_preferences);

  ChromeProfile::Extension extension;
  EXPECT_FALSE(getExtensionProfileSettings(extension.profile_settings,
                                           parsed_preferences,
                                           path,
                                           kTestProfilePath)
                   .ok());
}

/// A real profile in a temporary directory, next to a directory that the
/// mount table used by these tests calls an automount point. Nothing is
/// mounted on "remote/host", so reading anything in it stands for reaching
/// another machine. The files there exist, so a read that is not refused
/// succeeds and shows up in the results.
class ChromeProfileSnapshotTests : public ::testing::Test {
 protected:
  void SetUp() override {
    base_ = fs::canonical(fs::temp_directory_path()) /
            fs::unique_path("osquery.chrome_profile.%%%%-%%%%");
    profile_ = base_ / "profile";
    remote_ = base_ / "remote" / "host";

    writeFile(profile_ / "Preferences", kTestPreferencesWithoutExtension);
    writeFile(profile_ / "Secure Preferences", "{}");
    writeExtension(profile_ / "Extensions" / "local" / "1.0_0");

    writeFile(remote_ / "Preferences", kTestPreferencesWithoutExtension);
    writeExtension(remote_ / "1.0_0");

    auto mounts = std::make_shared<MountTable>();
    mounts->automount_points = {(base_ / "remote").string()};
    mounts->mount_points = {"/", (base_ / "remote").string()};
    setMountTableForTesting(mounts);
  }

  void TearDown() override {
    setMountTableForTesting(nullptr);
    fs::remove_all(base_);
  }

  static void writeFile(const fs::path& path, const std::string& content) {
    fs::create_directories(path.parent_path());
    std::ofstream file(path.string());
    file << content;
  }

  /// An extension whose name comes from its localization data.
  static void writeExtension(const fs::path& path) {
    writeFile(path / "manifest.json",
              R"({"name": "__MSG_appName__", "default_locale": "en"})");
    writeFile(path / "_locales" / "en" / "messages.json",
              R"({"appName": {"message": "Localized name"}})");
  }

  bool capture(ChromeProfileSnapshot& snapshot) {
    return captureProfileSnapshot(
        snapshot, ChromeBrowserType::GoogleChrome, profile_.string(), 1000);
  }

  std::string extensionName(const fs::path& path) {
    ChromeProfileSnapshot::Extension snapshot;
    snapshot.path = path.string();
    snapshot.manifest =
        R"({"name": "__MSG_appName__", "default_locale": "en"})";

    ChromeProfile::Extension extension;
    EXPECT_TRUE(getExtensionFromSnapshot(extension, snapshot).ok());
    return getExtensionProperty(extension, "name", false);
  }

  fs::path base_;
  fs::path profile_;
  fs::path remote_;
};

TEST_F(ChromeProfileSnapshotTests, reads_a_local_profile) {
  // An extension folder that is a symlink to a local folder is still read.
  writeExtension(base_ / "elsewhere" / "1.0_0");
  fs::create_symlink(base_ / "elsewhere", profile_ / "Extensions" / "linked");

  ChromeProfileSnapshot snapshot;
  ASSERT_TRUE(capture(snapshot));

  EXPECT_EQ(snapshot.preferences, kTestPreferencesWithoutExtension);
  ASSERT_EQ(snapshot.unreferenced_extensions.size(), 2U);
  EXPECT_EQ(snapshot.unreferenced_extensions.count(
                (profile_ / "Extensions/local/1.0_0").string()),
            1U);
  EXPECT_EQ(snapshot.unreferenced_extensions.count(
                (base_ / "elsewhere/1.0_0").string()),
            1U);
}

TEST_F(ChromeProfileSnapshotTests, skips_extension_folders_on_other_machines) {
  // At either level of Extensions/<identifier>/<version>.
  fs::create_symlink(remote_, profile_ / "Extensions" / "identifier-link");
  fs::create_directories(profile_ / "Extensions" / "version-link");
  fs::create_symlink(remote_ / "1.0_0",
                     profile_ / "Extensions" / "version-link" / "1.0_0");

  ChromeProfileSnapshot snapshot;
  ASSERT_TRUE(capture(snapshot));

  ASSERT_EQ(snapshot.unreferenced_extensions.size(), 1U);
  EXPECT_EQ(snapshot.unreferenced_extensions.count(
                (profile_ / "Extensions/local/1.0_0").string()),
            1U);
}

TEST_F(ChromeProfileSnapshotTests, skips_a_manifest_on_another_machine) {
  auto extension = profile_ / "Extensions" / "manifest-link" / "1.0_0";
  fs::create_directories(extension);
  fs::create_symlink(remote_ / "1.0_0" / "manifest.json",
                     extension / "manifest.json");

  ChromeProfileSnapshot snapshot;
  ASSERT_TRUE(capture(snapshot));

  EXPECT_EQ(snapshot.unreferenced_extensions.size(), 1U);
  EXPECT_EQ(snapshot.unreferenced_extensions.count(extension.string()), 0U);
}

TEST_F(ChromeProfileSnapshotTests, refuses_preferences_on_another_machine) {
  fs::remove(profile_ / "Preferences");
  fs::create_symlink(remote_ / "Preferences", profile_ / "Preferences");

  ChromeProfileSnapshot snapshot;
  EXPECT_FALSE(capture(snapshot));
}

TEST_F(ChromeProfileSnapshotTests, skips_localization_on_another_machine) {
  auto extension = profile_ / "Extensions" / "local" / "1.0_0";
  EXPECT_EQ(extensionName(extension), "Localized name");

  // The same extension with its _locales folder on another machine keeps
  // the name its manifest gives.
  fs::remove_all(extension / "_locales");
  fs::create_symlink(remote_ / "1.0_0" / "_locales", extension / "_locales");
  EXPECT_EQ(extensionName(extension), "__MSG_appName__");
}
#endif

TEST_F(ChromeUtilsTests, getExtensionFromSnapshot) {
  ChromeProfileSnapshot::Extension snapshot;
  snapshot.path = kTestExtensionPath;
  snapshot.manifest = kTestExtensionManifest;

  ChromeProfile::Extension extension;
  auto status = getExtensionFromSnapshot(extension, snapshot);
  ASSERT_TRUE(status.ok());

  EXPECT_EQ(extension.path, kTestExtensionPath);
  EXPECT_FALSE(extension.manifest_json.empty());

  // This is not yet initialized; the table code will update it
  // by calling getExtensionProfileSettings()
  EXPECT_FALSE(extension.referenced);

  auto expected_manifest_hash = hashFromBuffer(
      HASH_TYPE_SHA256, snapshot.manifest.c_str(), snapshot.manifest.size());

  EXPECT_EQ(extension.manifest_hash, expected_manifest_hash);

  // We have already checked getExtensionProperties and
  // getExtensionContentScriptsMatches, so just make sure
  // they are not empty
  EXPECT_EQ(extension.properties.size(), kExpectedExtensionProperties.size());

  EXPECT_EQ(extension.content_scripts_matches.size(),
            kExpectedContentScriptsMatches.size());

  // Also make sure that the computed identifier is correct
  ASSERT_TRUE(extension.opt_computed_identifier.has_value());

  const auto& computed_identifier = *extension.opt_computed_identifier;
  EXPECT_EQ(computed_identifier, kExpectedComputedExtensionIdentifier);
}

TEST_F(ChromeUtilsTests, getExtensionFromSnapshot_deeplyNestedManifest) {
  // Nested deeply enough to overflow the stack of a recursive JSON parser
  const std::size_t depth = 1000000;

  ChromeProfileSnapshot::Extension snapshot;
  snapshot.path = kTestExtensionPath;
  snapshot.manifest =
      R"({"name": )" + std::string(depth, '[') + std::string(depth, ']') + "}";

  ChromeProfile::Extension extension;
  auto status = getExtensionFromSnapshot(extension, snapshot);
  EXPECT_FALSE(status.ok());
}

TEST_F(ChromeUtilsTests, getChromeProfilesFromSnapshotList) {
  ChromeProfileSnapshot::Extension ref_ext_snapshot;
  ref_ext_snapshot.path = kTestExtensionPath;
  ref_ext_snapshot.manifest = kTestExtensionManifest;

  ChromeProfileSnapshot::Extension unref_ext_snapshot;
  unref_ext_snapshot.path = std::string("/root/") + kTestExtensionPath;
  unref_ext_snapshot.manifest = kTestExtensionManifest;

  ChromeProfileSnapshot snapshot;
  snapshot.type = ChromeBrowserType::GoogleChrome;
  snapshot.path = kTestProfilePath;
  snapshot.preferences = kTestProfilePreferences;
  snapshot.uid = 1000;

  snapshot.referenced_extensions.insert(
      {ref_ext_snapshot.path, ref_ext_snapshot});

  snapshot.unreferenced_extensions.insert(
      {unref_ext_snapshot.path, unref_ext_snapshot});

  auto chrome_profile_list = getChromeProfilesFromSnapshotList({snapshot});
  ASSERT_EQ(chrome_profile_list.size(), 1U);

  const auto& profile = chrome_profile_list.at(0);
  EXPECT_EQ(profile.type, ChromeBrowserType::GoogleChrome);
  EXPECT_EQ(profile.name, "test");
  EXPECT_EQ(profile.uid, 1000);

  // As we have already tested the functions generating this data, just
  // make sure they are not empty
  ASSERT_EQ(profile.extension_list.size(), 2U);

  const auto& unreferenced_extension = profile.extension_list.at(0U);
  ASSERT_FALSE(unreferenced_extension.referenced);
  ASSERT_TRUE(unreferenced_extension.profile_settings.empty());
  EXPECT_EQ(getExtensionProfileSettingsValue(unreferenced_extension, "state"),
            "");

  const auto& referenced_extension = profile.extension_list.at(1U);
  ASSERT_TRUE(referenced_extension.referenced);
  ASSERT_FALSE(referenced_extension.profile_settings.empty());
}

TEST_F(ChromeUtilsTests,
       getChromeProfilesFromSnapshotList_modernExtensionState) {
  const std::vector<std::pair<std::string, std::string>> test_cases = {
      {R"("from_webstore": true)", "1"},
      {R"("disable_reasons": [1])", "0"},
      {R"("disable_reasons": [])", "1"},
      {R"("disable_reasons": ["1"])", "1"},
      {R"("disable_reasons": ["ignored", 1])", "0"},
      {R"("disable_reasons": 1)", ""},
      {R"("disable_reasons": {"reason": 1})", ""},
      {R"("disable_reasons": [0])", "0"},
      {R"("disable_reasons": [-1])", "0"},
      {R"("state": 2)", "2"},
      {R"("state": 1, "disable_reasons": [1])", "1"},
      {R"("state": {"value": 1})", ""},
  };

  for (const auto& test_case : test_cases) {
    SCOPED_TRACE(test_case.first);
    const auto profile_list =
        getProfilesForTestPreferences(makeTestPreferences(test_case.first));
    ASSERT_EQ(profile_list.size(), 1U);
    ASSERT_EQ(profile_list.at(0).extension_list.size(), 1U);

    const auto& extension = profile_list.at(0).extension_list.at(0);
    EXPECT_EQ(getExtensionProfileSettingsValue(extension, "state"),
              test_case.second);
  }
}

TEST_F(ChromeUtilsTests,
       getChromeProfilesFromSnapshotList_modernStateSecurePreferencesFallback) {
  struct TestCase final {
    std::string preferences;
    std::string secure_preferences;
    std::string expected_state;
  };

  const std::vector<TestCase> test_cases = {
      {makeTestPreferences(R"("from_webstore": true)"),
       makeTestPreferences(R"("disable_reasons": [1])"),
       "0"},
      {makeTestPreferences(R"("disable_reasons": [1])"),
       makeTestPreferences(R"("state": 1)"),
       "1"},
      {makeTestPreferences(R"("from_webstore": true)"),
       makeTestPreferences(R"("disable_reasons": 1)"),
       ""},
      {makeTestPreferences(R"("disable_reasons": 1)"),
       makeTestPreferences(R"("disable_reasons": [1])"),
       "0"},
      {makeTestPreferences(R"("state": 1)"),
       makeTestPreferences(R"("disable_reasons": [1])"),
       "0"},
      {makeTestPreferences(R"("disable_reasons": [1])"),
       makeTestPreferences(R"("disable_reasons": [])"),
       "1"},
      {makeTestPreferences(R"("disable_reasons": [1])"),
       makeTestPreferences(R"("disable_reasons": ["1"])"),
       "1"},
      {makeTestPreferences(R"("disable_reasons": [1])"),
       makeTestPreferences(R"("from_webstore": true)"),
       "0"},
  };

  for (const auto& test_case : test_cases) {
    const auto profile_list = getProfilesForTestPreferences(
        test_case.preferences, test_case.secure_preferences);
    ASSERT_EQ(profile_list.size(), 1U);
    ASSERT_EQ(profile_list.at(0).extension_list.size(), 1U);

    const auto& extension = profile_list.at(0).extension_list.at(0);
    EXPECT_EQ(getExtensionProfileSettingsValue(extension, "state"),
              test_case.expected_state);
  }

  const auto secure_only_profile_list = getProfilesForTestPreferences(
      kTestPreferencesWithoutExtension,
      makeTestPreferences(R"("from_webstore": false,
                              "install_time": "42",
                              "disable_reasons": [1])"));
  ASSERT_EQ(secure_only_profile_list.size(), 1U);
  ASSERT_EQ(secure_only_profile_list.at(0).extension_list.size(), 1U);

  const auto& secure_only_extension =
      secure_only_profile_list.at(0).extension_list.at(0);
  EXPECT_EQ(getExtensionProfileSettingsValue(secure_only_extension, "state"),
            "0");
  EXPECT_EQ(
      getExtensionProfileSettingsValue(secure_only_extension, "from_webstore"),
      "false");
  EXPECT_EQ(
      getExtensionProfileSettingsValue(secure_only_extension, "install_time"),
      "42");
}

TEST_F(ChromeUtilsTests,
       getChromeProfilesFromSnapshotList_defaultSearchEngine) {
  ChromeProfileSnapshot snapshot;
  snapshot.type = ChromeBrowserType::GoogleChrome;
  snapshot.path = kTestProfilePath;
  snapshot.preferences = kTestProfilePreferencesWithSearchEngine;
  snapshot.uid = 1000;

  auto chrome_profile_list = getChromeProfilesFromSnapshotList({snapshot});
  ASSERT_EQ(chrome_profile_list.size(), 1U);

  const auto& profile = chrome_profile_list.at(0);

  ASSERT_TRUE(profile.search_engine_name.has_value());
  EXPECT_EQ(*profile.search_engine_name, "Test Search");

  ASSERT_TRUE(profile.search_engine_keyword.has_value());
  EXPECT_EQ(*profile.search_engine_keyword, "test");

  ASSERT_TRUE(profile.search_engine_url.has_value());
  EXPECT_EQ(*profile.search_engine_url,
            "https://search.example.com/?q={searchTerms}");
}

TEST_F(ChromeUtilsTests, getChromeProfilesFromSnapshotList_noSearchEngine) {
  // kTestProfilePreferences (used throughout the rest of this file) has no
  // default_search_provider_data node; make sure the new fields are left
  // unset in that case rather than defaulting to empty strings.
  ChromeProfileSnapshot snapshot;
  snapshot.type = ChromeBrowserType::GoogleChrome;
  snapshot.path = kTestProfilePath;
  snapshot.preferences = kTestProfilePreferences;
  snapshot.uid = 1000;

  auto chrome_profile_list = getChromeProfilesFromSnapshotList({snapshot});
  ASSERT_EQ(chrome_profile_list.size(), 1U);

  const auto& profile = chrome_profile_list.at(0);
  EXPECT_FALSE(profile.search_engine_name.has_value());
  EXPECT_FALSE(profile.search_engine_keyword.has_value());
  EXPECT_FALSE(profile.search_engine_url.has_value());
}

TEST_F(ChromeUtilsTests, webkitTimeToUnixTimestamp) {
  auto timestamp_exp = webkitTimeToUnixTimestamp("13251227857389874");
  ASSERT_FALSE(timestamp_exp.isError());

  auto timestamp = timestamp_exp.take();
  ASSERT_EQ(timestamp, 1606754257);

  timestamp_exp = webkitTimeToUnixTimestamp("100");
  ASSERT_TRUE(timestamp_exp.isError());
  ASSERT_EQ(timestamp_exp.getErrorCode(), ConversionError::InvalidArgument);
}

TEST_F(ChromeUtilsTests, computeExtensionIdentifier) {
  ChromeProfile::Extension extension;
  auto identifier_exp = computeExtensionIdentifier(extension);
  ASSERT_TRUE(identifier_exp.isError());
  EXPECT_EQ(identifier_exp.getErrorCode(), ExtensionKeyError::MissingProperty);

  extension.properties.insert({"key", "hello, world!"});

  identifier_exp = computeExtensionIdentifier(extension);
  ASSERT_TRUE(identifier_exp.isError());
  EXPECT_EQ(identifier_exp.getErrorCode(), ExtensionKeyError::InvalidValue);

  extension.properties.clear();
  extension.properties.insert(
      {"key",
       "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmJNzUNVjS6Q1qe0NRqpmfX/"
       "oSJdgauSZNdfeb5RV1Hji21vX0TivpP5gq0fadwmvmVCtUpOaNUopgejiUFm/"
       "iKHPs0o3x7hyKk/"
       "eX0t2QT3OZGdXkPiYpTEC0f0p86SQaLoA2eHaOG4uCGi7sxLJmAXc6IsxGKVklh7cCoLUgW"
       "EMnj8ZNG2Y8UKG3gBdrpES5hk7QyFDMraO79NmSlWRNgoJHX6XRoY66oYThFQad8KL8q3pf"
       "3Oe8uBLKywohU0ZrDPViWHIszXoE9HEvPTFAbHZ1umINni4W/"
       "YVs+fhqHtzRJcaKJtsTaYy+cholu5mAYeTZqtHf6bcwJ8t9i2afwIDAQAB"});
  identifier_exp = computeExtensionIdentifier(extension);
  ASSERT_FALSE(identifier_exp.isError());

  auto identifier = identifier_exp.get();
  EXPECT_EQ(identifier, kExpectedComputedExtensionIdentifier);
}

} // namespace tables

} // namespace osquery
