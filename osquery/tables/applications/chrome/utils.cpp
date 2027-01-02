/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <boost/algorithm/string/join.hpp>
#include <boost/algorithm/string/replace.hpp>
#include <boost/property_tree/json_parser.hpp>

#include <osquery/filesystem/local_path.h>
#include <osquery/hashing/hashing.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/applications/chrome/utils.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/utils/base64.h>
#include <osquery/utils/conversions/tryto.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/utils/json/json.h>
#include <osquery/utils/property_tree.h>

namespace osquery {

namespace tables {

namespace {

/// The prefix that identifies localized strings
const std::string kLocalizedMessagePrefix{"__MSG_"};

/// The Preferences file included in each profile
const std::string kProfilePreferencesFile = "Preferences";

/// The alternative 'Secure Preferences' file included in each profile
const std::string kSecureProfilePreferencesFile = "Secure Preferences";

/// Extension manifest name
const std::string kExtensionManifestName{"manifest.json"};

/// The name of the profile child folder containing extensions
const std::string kExtensionsFolderName{"Extensions"};

/// The possible configuration file names
const std::vector<std::reference_wrapper<const std::string>>
    kPossibleConfigFileNames = {std::ref(kProfilePreferencesFile),
                                std::ref(kSecureProfilePreferencesFile)};

/// A list of possible path suffixes for each browser type
using ChromePathSuffixMap =
    std::vector<std::tuple<ChromeBrowserType, std::string>>;

// clang-format off
const ChromePathSuffixMap kWindowsPathList = {
    {ChromeBrowserType::GoogleChrome, "AppData\\Local\\Google\\Chrome\\User Data"},
    {ChromeBrowserType::GoogleChromeBeta, "AppData\\Local\\Google\\Chrome Beta\\User Data"},
    {ChromeBrowserType::GoogleChromeDev, "AppData\\Local\\Google\\Chrome Dev\\User Data"},
    {ChromeBrowserType::GoogleChromeCanary, "AppData\\Local\\Google\\Chrome SxS\\User Data"},
    {ChromeBrowserType::Brave, "AppData\\Roaming\\brave"},
    {ChromeBrowserType::Brave, "AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data"},
    {ChromeBrowserType::BraveBeta, "AppData\\Local\\BraveSoftware\\Brave-Browser-Beta\\User Data"},
    {ChromeBrowserType::BraveNightly, "AppData\\Local\\BraveSoftware\\Brave-Browser-Nightly\\User Data"},
    {ChromeBrowserType::Chromium, "AppData\\Local\\Chromium"},
    {ChromeBrowserType::Yandex, "AppData\\Local\\Yandex\\YandexBrowser\\User Data"},
    {ChromeBrowserType::Edge, "AppData\\Local\\Microsoft\\Edge\\User Data"},
    {ChromeBrowserType::EdgeBeta, "AppData\\Local\\Microsoft\\Edge Beta\\User Data"},
    {ChromeBrowserType::EdgeDev, "AppData\\Local\\Microsoft\\Edge Dev\\User Data"},
    {ChromeBrowserType::EdgeCanary, "AppData\\Local\\Microsoft\\Edge SxS\\User Data"},
    {ChromeBrowserType::Opera, "AppData\\Roaming\\Opera Software\\Opera Stable"},
    {ChromeBrowserType::Vivaldi, "AppData\\Local\\Vivaldi\\User Data"},
    {ChromeBrowserType::PerplexityComet, "AppData\\Local\\Perplexity\\Comet\\User Data"}};
// clang-format on

// clang-format off
const ChromePathSuffixMap kMacOsPathList = {
    {ChromeBrowserType::GoogleChrome, "Library/Application Support/Google/Chrome"},
    {ChromeBrowserType::GoogleChromeBeta, "Library/Application Support/Google/Chrome Beta"},
    {ChromeBrowserType::GoogleChromeDev, "Library/Application Support/Google/Chrome Dev"},
    {ChromeBrowserType::GoogleChromeCanary, "Library/Application Support/Google/Chrome Canary"},
    {ChromeBrowserType::Brave, "Library/Application Support/BraveSoftware/Brave-Browser"},
    {ChromeBrowserType::BraveBeta, "Library/Application Support/BraveSoftware/Brave-Browser-Beta"},
    {ChromeBrowserType::BraveNightly, "Library/Application Support/BraveSoftware/Brave-Browser-Nightly"},
    {ChromeBrowserType::Chromium, "Library/Application Support/Chromium"},
    {ChromeBrowserType::Yandex, "Library/Application Support/Yandex/YandexBrowser"},
    {ChromeBrowserType::Edge, "Library/Application Support/Microsoft Edge"},
    {ChromeBrowserType::EdgeBeta, "Library/Application Support/Microsoft Edge Beta"},
    {ChromeBrowserType::EdgeDev, "Library/Application Support/Microsoft Edge Dev"},
    {ChromeBrowserType::EdgeCanary, "Library/Application Support/Microsoft Edge Canary"},
    {ChromeBrowserType::Opera, "Library/Application Support/com.operasoftware.Opera"},
    {ChromeBrowserType::Vivaldi, "Library/Application Support/Vivaldi"},
    {ChromeBrowserType::Arc, "Library/Application Support/Arc/User Data"},
    {ChromeBrowserType::Dia, "Library/Application Support/Dia/User Data"},
    {ChromeBrowserType::PerplexityComet, "Library/Application Support/Comet"}};
// clang-format on

// clang-format off
const ChromePathSuffixMap kLinuxPathList = {
    {ChromeBrowserType::GoogleChrome, ".config/google-chrome"},
    {ChromeBrowserType::GoogleChromeBeta, ".config/google-chrome-beta"},
    {ChromeBrowserType::GoogleChromeDev, ".config/google-chrome-unstable"},
    {ChromeBrowserType::Brave, ".config/BraveSoftware/Brave-Browser"},
    {ChromeBrowserType::Brave, ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"},
    {ChromeBrowserType::BraveBeta, ".config/BraveSoftware/Brave-Browser-Beta"},
    {ChromeBrowserType::BraveBeta, ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser-Beta"},
    {ChromeBrowserType::BraveNightly, ".config/BraveSoftware/Brave-Browser-Nightly"},
    {ChromeBrowserType::BraveNightly, ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser-Nightly"},
    {ChromeBrowserType::Chromium, ".config/chromium"},
    {ChromeBrowserType::Chromium, "snap/chromium/common/chromium"},
    {ChromeBrowserType::Chromium, ".var/app/org.chromium.Chromium/config/chromium"},
    {ChromeBrowserType::Yandex, ".config/yandex-browser-beta"},
    {ChromeBrowserType::Edge, ".config/microsoft-edge"},
    {ChromeBrowserType::EdgeBeta, ".config/microsoft-edge-beta"},
    {ChromeBrowserType::EdgeDev, ".config/microsoft-edge-dev"},
    {ChromeBrowserType::Opera, ".config/opera"},
    {ChromeBrowserType::Vivaldi, ".config/vivaldi"},
    {ChromeBrowserType::Vivaldi, ".var/app/com.vivaldi.Vivaldi/config/vivaldi"},
};
// clang-format on

/// Maps ChromeBrowserType values to readable strings
const std::unordered_map<ChromeBrowserType, std::string>
    kChromeBrowserTypeToString = {
        {ChromeBrowserType::GoogleChrome, "chrome"},
        {ChromeBrowserType::GoogleChromeBeta, "chrome_beta"},
        {ChromeBrowserType::GoogleChromeDev, "chrome_dev"},
        {ChromeBrowserType::GoogleChromeCanary, "chrome_canary"},
        {ChromeBrowserType::Brave, "brave"},
        {ChromeBrowserType::BraveBeta, "brave_beta"},
        {ChromeBrowserType::BraveNightly, "brave_nightly"},
        {ChromeBrowserType::Chromium, "chromium"},
        {ChromeBrowserType::Yandex, "yandex"},
        {ChromeBrowserType::Opera, "opera"},
        {ChromeBrowserType::Edge, "edge"},
        {ChromeBrowserType::EdgeBeta, "edge_beta"},
        {ChromeBrowserType::EdgeDev, "edge_dev"},
        {ChromeBrowserType::EdgeCanary, "edge_canary"},
        {ChromeBrowserType::Vivaldi, "vivaldi"},
        {ChromeBrowserType::Arc, "arc"},
        {ChromeBrowserType::Dia, "dia"},
        {ChromeBrowserType::PerplexityComet, "comet"},
};

/// Base paths for built-in extensions; used to silence warnings for
/// extensions that have unreadable manifest.json files
const std::vector<std::string> kBuiltInExtPathList{
    "resources/cloud_print/manifest.json",
    "resources/cryptotoken/manifest.json",
    "resources/feedback/manifest.json",
    "resources/hangout_services/manifest.json",
    "resources/network_speech_synthesis/manifest.json",
    "resources/pdf/manifest.json",
    "resources/web_store/manifest.json",
    "resources/edge_clipboard/manifest.json",
    "resources/media_internals_services/manifest.json",
    "resources/edge_collections/manifest.json",
    "resources/microsoft_web_store/manifest.json",
    "resources/edge_feedback/manifest.json",
    "resources/microsoft_voices/manifest.json",
    "resources/edge_pdf/manifest.json",
    "resources/identity_scope_approval_dialog/manifest.json",
    "resources/brave_rewards/manifest.json",
    "resources/brave_webtorrent/manifest.json",
    "resources/brave_extension/manifest.json",
    "resources/webrtc_internals/manifest.json"};

/// A extension property that needs to be copied
struct ExtensionProperty final {
  enum class Type {
    String,
    StringArray,
  };

  Type type{Type::String};
  std::string path;
  std::string name;
};

/// A list of extension properties that need to be copied
using ExtensionPropertyMap = std::vector<ExtensionProperty>;

/// Active extension properties
const ExtensionPropertyMap kExtensionPropertyList = {
    {ExtensionProperty::Type::String, "name", "name"},
    {ExtensionProperty::Type::String, "update_url", "update_url"},
    {ExtensionProperty::Type::String, "version", "version"},
    {ExtensionProperty::Type::String, "author", "author"},
    {ExtensionProperty::Type::String, "default_locale", "default_locale"},
    {ExtensionProperty::Type::String, "current_locale", "current_locale"},
    {ExtensionProperty::Type::String, "background.persistent", "persistent"},
    {ExtensionProperty::Type::String, "description", "description"},
    {ExtensionProperty::Type::StringArray, "permissions", "permissions"},

    {ExtensionProperty::Type::StringArray,
     "optional_permissions",
     "optional_permissions"},

    {ExtensionProperty::Type::String, "key", "key"},
};

/// Active extension profile settings
const std::vector<std::string> kExtensionProfileSettingsList = {
    "from_webstore", "state", "install_time"};

enum class ExtensionStateKind {
  NotFound,
  Legacy,
  EnabledByAbsence,
  Enabled,
  Disabled,
  Malformed,
};

struct ExtensionState final {
  ExtensionStateKind kind{ExtensionStateKind::NotFound};
  std::string value;
};

const rapidjson::Value* getExtensionSettingsRecord(
    const rapidjson::Document& preferences, const std::string& extension_id) {
  if (!preferences.IsObject()) {
    return nullptr;
  }

  const auto extensions_it = preferences.FindMember("extensions");
  if (extensions_it == preferences.MemberEnd() ||
      !extensions_it->value.IsObject()) {
    return nullptr;
  }

  const auto& extensions = extensions_it->value;
  auto settings_it = extensions.FindMember("settings");
  if (settings_it == extensions.MemberEnd()) {
    settings_it = extensions.FindMember("opsettings");
  }

  if (settings_it == extensions.MemberEnd() || !settings_it->value.IsObject()) {
    return nullptr;
  }

  const auto extension_it = settings_it->value.FindMember(extension_id.c_str());
  if (extension_it == settings_it->value.MemberEnd()) {
    return nullptr;
  }

  return &extension_it->value;
}

ExtensionState getExtensionState(const rapidjson::Document& preferences,
                                 const std::string& extension_id) {
  const auto* extension = getExtensionSettingsRecord(preferences, extension_id);
  if (extension == nullptr) {
    return {};
  }

  if (!extension->IsObject()) {
    return {ExtensionStateKind::Malformed, {}};
  }

  const auto state_it = extension->FindMember("state");
  if (state_it != extension->MemberEnd()) {
    const auto& state = state_it->value;
    if (!state.IsString() && !state.IsNumber() && !state.IsBool()) {
      return {ExtensionStateKind::Malformed, {}};
    }

    const auto value = JSON::valueToString(state);
    if (!value) {
      return {ExtensionStateKind::Malformed, {}};
    }

    return {ExtensionStateKind::Legacy, value.get()};
  }

  const auto disable_reasons_it = extension->FindMember("disable_reasons");
  if (disable_reasons_it == extension->MemberEnd()) {
    return {ExtensionStateKind::EnabledByAbsence, "1"};
  }

  const auto& disable_reasons = disable_reasons_it->value;
  if (!disable_reasons.IsArray()) {
    return {ExtensionStateKind::Malformed, {}};
  }

  // Chromium reads only integer members into its disable-reason set. Unknown
  // integer values still make that set nonempty; non-integer members do not.
  for (const auto& disable_reason : disable_reasons.GetArray()) {
    if (disable_reason.IsInt()) {
      return {ExtensionStateKind::Disabled, "0"};
    }
  }

  return {ExtensionStateKind::Enabled, "1"};
}

boost::optional<std::string> resolveExtensionState(
    const boost::optional<ExtensionState>& primary_state,
    const boost::optional<ExtensionState>& secure_state) {
  const auto is_decisive = [](const ExtensionState& state) {
    return state.kind == ExtensionStateKind::Legacy ||
           state.kind == ExtensionStateKind::Disabled;
  };

  // Chrome protects extension metadata in Secure Preferences. Prefer the
  // state derived from a record there, while retaining Preferences as the
  // fallback for browsers and profiles that use the older location.
  if (secure_state && is_decisive(secure_state.get())) {
    return secure_state->value;
  }

  // A present list is an explicit modern-schema signal, even if Chromium
  // ignores all of its members. A missing list is weaker: consult an older
  // Preferences record before inferring that the extension is enabled.
  if (secure_state && secure_state->kind == ExtensionStateKind::Enabled) {
    return secure_state->value;
  }

  if (primary_state && is_decisive(primary_state.get())) {
    return primary_state->value;
  }

  if ((primary_state && primary_state->kind == ExtensionStateKind::Malformed) ||
      (secure_state && secure_state->kind == ExtensionStateKind::Malformed)) {
    return boost::none;
  }

  if ((secure_state &&
       secure_state->kind == ExtensionStateKind::EnabledByAbsence) ||
      (primary_state &&
       (primary_state->kind == ExtensionStateKind::EnabledByAbsence ||
        primary_state->kind == ExtensionStateKind::Enabled))) {
    return std::string{"1"};
  }

  return boost::none;
}

/// A single profile and browser type
struct ChromeProfilePath final {
  ChromeBrowserType type{ChromeBrowserType::GoogleChrome};
  std::string value;
  std::int64_t uid{};
};

/// A list of profile paths and their types
using ChromeProfilePathList = std::vector<ChromeProfilePath>;

/// Returns a list of possible profile path suffixes
const ChromePathSuffixMap& getChromePathSuffixMap() {
  if (isPlatform(PlatformType::TYPE_WINDOWS)) {
    return kWindowsPathList;

  } else if (isPlatform(PlatformType::TYPE_OSX)) {
    return kMacOsPathList;

  } else {
    return kLinuxPathList;
  }
}

/// Returns an iptree/ptree object from the given JSON string
bool parseJsonString(pt::iptree& tree, const std::string& json) {
  tree = {};

  try {
    readJsonTree(json, tree);
    return true;

  } catch (const pt::json_parser::json_parser_error&) {
    return false;
  }
}

/// A user id/user home path pair
struct UserInformation final {
  std::int64_t uid{};
  std::string path;
};

/// Returns a list of UserInformation structures matching the given
/// SQL constraints
std::vector<UserInformation> getUserInformationList(
    const QueryContext& context) {
  std::vector<UserInformation> user_info_list;

  auto user_list_as_rows = usersFromContext(context);
  for (const auto& row : user_list_as_rows) {
    if (row.count("uid") == 0 || row.count("directory") == 0) {
      continue;
    }

    const auto& uid_as_string = row.at("uid");
    auto const uid_exp = tryTo<int64_t>(uid_as_string, 10);
    if (uid_exp.isError()) {
      LOG(ERROR) << "Invalid uid field returned: " << uid_as_string;
      continue;
    }

    const auto& path = row.at("directory");

    UserInformation user_info = {};
    user_info.uid = uid_exp.get();
    user_info.path = path;

    user_info_list.push_back(std::move(user_info));
  }

  return user_info_list;
}

/// A profile is written by its user, so any file or folder in it can be a
/// symlink to another machine. Resolve a path in it before it is looked up.
std::optional<std::string> resolveLocalFile(const fs::path& path) {
  auto local_path = resolveLocalPath(path.string());
  if (!local_path) {
    VLOG(1) << "Not reading " << path.string()
            << ": the path is not on a local file system";
  }
  return local_path;
}

/// The same for a folder, in the canonical form that profile and extension
/// paths are compared in.
std::optional<fs::path> resolveLocalFolder(const fs::path& path) {
  auto local_path = resolveLocalFile(path);
  if (!local_path) {
    return std::nullopt;
  }

  fs::path folder = *local_path;

#ifdef WIN32
  // resolveLocalPath only checks the text on Windows, so canonicalize here.
  boost::system::error_code error_code;
  auto canonical_path = fs::canonical(folder, error_code);
  if (!error_code) {
    folder = canonical_path;
  }
#endif

  folder.make_preferred();
  return folder;
}

/// Lists the folders in a folder of a profile, each resolved. Reading the
/// folder's entries does not follow them, so an entry that is a symlink to
/// another machine is skipped before anything looks it up.
std::vector<std::string> listLocalSubfolders(const fs::path& path) {
  std::vector<std::string> subfolders;

  auto folder = resolveLocalFolder(path);
  if (!folder) {
    return subfolders;
  }

  boost::system::error_code error_code;
  fs::directory_iterator it(*folder, error_code);
  const fs::directory_iterator end;
  for (; !error_code && it != end; it.increment(error_code)) {
#ifndef WIN32
    // The glob this replaces did not match hidden entries.
    if (it->path().filename().string().front() == '.') {
      continue;
    }
#endif

    auto subfolder = resolveLocalFolder(it->path());
    if (!subfolder) {
      continue;
    }

    boost::system::error_code type_error;
    if (fs::is_directory(*subfolder, type_error)) {
      subfolders.push_back(subfolder->string());
    }
  }

  std::sort(subfolders.begin(), subfolders.end());
  return subfolders;
}

/// Returns true if the given path contains either the Preferences
/// or the Secure Preferences file
bool isValidChromeProfile(const fs::path& path) {
  for (const auto& config_file_name_ref : kPossibleConfigFileNames) {
    auto preferences_file_path =
        resolveLocalFile(path / config_file_name_ref.get());
    if (!preferences_file_path) {
      continue;
    }

    auto status = isReadable(*preferences_file_path);
    if (status.ok()) {
      return true;
    }
  }

  return false;
}

/// Returns a list of chrome profiles matching the given contraints
ChromeProfilePathList getChromeProfilePathList(const QueryContext& context) {
  auto user_info_list = getUserInformationList(context);

  ChromeProfilePathList output;

  for (const auto& user_info : user_info_list) {
    ChromeProfilePath chrome_profile = {};
    chrome_profile.uid = user_info.uid;

    for (const auto& chrome_path_tuple : getChromePathSuffixMap()) {
      const auto& browser_type = std::get<0>(chrome_path_tuple);
      const auto& path_suffix = std::get<1>(chrome_path_tuple);

      chrome_profile.type = browser_type;

      // The user owns everything below the home directory, so the browser
      // folder and the profiles in it are resolved before they are read.
      auto absolute_chrome_path =
          resolveLocalFolder(fs::path(user_info.path) / path_suffix);
      if (!absolute_chrome_path) {
        continue;
      }

      // Attempt to use the folder as a profile first
      if (isValidChromeProfile(*absolute_chrome_path)) {
        chrome_profile.value = absolute_chrome_path->string();
        output.push_back(chrome_profile);

        continue;
      }

      // Attempt to find profiles inside the subdirectories
      for (const auto& subfolder : listLocalSubfolders(*absolute_chrome_path)) {
        if (isValidChromeProfile(subfolder)) {
          chrome_profile.value = subfolder;
          output.push_back(chrome_profile);

          continue;
        }
      }
    }
  }

  return output;
}

/// Retrieves the list of referenced extensions from the
/// given profile preferences
bool getExtensionPathListFromPreferences(std::vector<std::string>& path_list,
                                         const std::string& profile_path,
                                         const std::string& preferences) {
  path_list = {};

  pt::iptree tree;
  if (!parseJsonString(tree, preferences)) {
    return false;
  }

  const auto& opt_extensions_node = tree.get_child_optional("extensions");

  if (!opt_extensions_node) {
    return true;
  }

  const auto& extensions_node = opt_extensions_node.get();

  auto opt_settings_node = extensions_node.get_child_optional("settings");
  if (!opt_settings_node) {
    opt_settings_node = extensions_node.get_child_optional("opsettings");
  }

  if (!opt_settings_node) {
    return true;
  }

  const auto& settings_node = opt_settings_node.get();

  for (const auto& p : settings_node) {
    const auto& entry_node = p.second;

    const auto& opt_path = entry_node.get_optional<std::string>("path");
    if (!opt_path) {
      continue;
    }

    auto extension_path =
        getExtensionPathFromPreferences(profile_path, opt_path.get());
    if (!extension_path) {
      continue;
    }

    path_list.push_back(std::move(*extension_path));
  }

  return true;
}

/// Captures a Chrome profile from the given path
bool captureProfileSnapshotSettingsFromPath(
    ChromeProfileSnapshot& snapshot, const ChromeProfilePath& profile_path) {
  // Save path and type, so we can add all the chrome-based
  // extensions in the same table
  snapshot.type = profile_path.type;
  snapshot.path = profile_path.value;
  snapshot.uid = profile_path.uid;

  // Save the contents of the configuration files
  auto preferences_file_path =
      fs::path(profile_path.value) / kProfilePreferencesFile;

  auto secure_prefs_file_path =
      fs::path(profile_path.value) / kSecureProfilePreferencesFile;

  auto local_preferences = resolveLocalFile(preferences_file_path);
  auto local_secure_prefs = resolveLocalFile(secure_prefs_file_path);
  if (!local_preferences || !local_secure_prefs) {
    return false;
  }

  auto status = readFile(*local_preferences, snapshot.preferences, 0);

  if (!status.ok()) {
    return false;
  }

  status = readFile(*local_secure_prefs, snapshot.secure_preferences, 0);

  if (!status.ok()) {
    return false;
  }

  if (snapshot.preferences.empty() && snapshot.secure_preferences.empty()) {
    LOG(ERROR) << "Failed to read the Preferences file for the following "
                  "profile snapshot " +
                      preferences_file_path.string();

    return false;
  }

  return true;
}

/// Returns the base extension path
std::string getBaseExtensionManifestPath(const fs::path& absolute_ext_path) {
  auto parent_folder_name = absolute_ext_path.parent_path().filename();
  auto extension_folder_name = absolute_ext_path.filename();

  auto relative_manifest_path = fs::path(parent_folder_name) /
                                extension_folder_name / kExtensionManifestName;

  return relative_manifest_path.string();
}

/// Returns true if this extension is built-in
bool isBuiltInChromeExtension(const fs::path& absolute_ext_path) {
  auto base_ext_path = getBaseExtensionManifestPath(absolute_ext_path);

#ifdef WIN32
  boost::replace_all(base_ext_path, "\\", "/");
#endif

  std::transform(base_ext_path.begin(),
                 base_ext_path.end(),
                 base_ext_path.begin(),
                 [](char c) { return static_cast<char>(::tolower(c)); });

  auto base_path_it = std::find(
      kBuiltInExtPathList.begin(), kBuiltInExtPathList.end(), base_ext_path);

  return base_path_it != kBuiltInExtPathList.end();
}

/// Captures a Chrome profile from the given path
bool captureProfileSnapshotExtensionsFromPath(
    ChromeProfileSnapshot& snapshot, const ChromeProfilePath& profile_path) {
  // Enumerate all the extensions that are present inside this
  // profile. Note that they may not be present in the config
  // file. For now, let's store them all as unreferenced
  auto extensions_folder_path =
      fs::path(profile_path.value) / kExtensionsFolderName;

  // Extensions/<identifier>/<version>: both levels are resolved as they are
  // listed, so neither can lead to another machine.
  std::vector<std::string> extension_path_list = {};

  for (const auto& base_path : listLocalSubfolders(extensions_folder_path)) {
    auto new_path_list = listLocalSubfolders(base_path);

    extension_path_list.insert(extension_path_list.end(),
                               std::make_move_iterator(new_path_list.begin()),
                               std::make_move_iterator(new_path_list.end()));
  }

  for (const auto& extension_path : extension_path_list) {
    ChromeProfileSnapshot::Extension extension = {};
    extension.path = extension_path;

    auto manifest_path = fs::path(extension_path) / kExtensionManifestName;
    auto local_manifest = resolveLocalFile(manifest_path);
    if (!local_manifest) {
      continue;
    }
    auto status = readFile(*local_manifest, extension.manifest, 0);

    if (!status.ok()) {
      if (!isBuiltInChromeExtension(extension_path)) {
        VLOG(1) << "Failed to read the following manifest.json file: "
                << manifest_path.string()
                << ". The extension was referenced by the following profile: "
                << profile_path.value;
      }

      continue;
    }

    snapshot.unreferenced_extensions.insert(
        {extension_path, std::move(extension)});
  }

  // Now get a list of all the extensions referenced by the Preferences file.
  std::vector<std::string> referenced_ext_path_list;

  if (!getExtensionPathListFromPreferences(
          referenced_ext_path_list, profile_path.value, snapshot.preferences)) {
    // Assume this profile is broken and skip it
    LOG(ERROR) << "Failed to parse the following profile: "
               << profile_path.value;

    return false;
  }

  {
    std::vector<std::string> additional_ref_ext_path_list;
    if (!getExtensionPathListFromPreferences(additional_ref_ext_path_list,
                                             profile_path.value,
                                             snapshot.secure_preferences)) {
      // Assume this profile is broken and skip it
      LOG(ERROR) << "Failed to parse the following profile: "
                 << profile_path.value;

      return false;
    }

    referenced_ext_path_list.insert(
        referenced_ext_path_list.end(),
        std::make_move_iterator(additional_ref_ext_path_list.begin()),
        std::make_move_iterator(additional_ref_ext_path_list.end()));
  }

  for (const auto& referenced_ext_path : referenced_ext_path_list) {
    auto extension_it =
        snapshot.unreferenced_extensions.find(referenced_ext_path);

    if (extension_it != snapshot.unreferenced_extensions.end()) {
      // Move this extension to the referenced group
      auto& extension = extension_it->second;

      snapshot.referenced_extensions.insert(
          {referenced_ext_path, std::move(extension)});

      snapshot.unreferenced_extensions.erase(extension_it);

    } else {
      // This extension is outside the profile, so create a new
      // entry
      ChromeProfileSnapshot::Extension extension = {};
      extension.path = referenced_ext_path;

      auto manifest_path =
          fs::path(referenced_ext_path) / kExtensionManifestName;
      auto local_manifest = resolveLocalFile(manifest_path);
      if (!local_manifest) {
        continue;
      }

      auto status = readFile(*local_manifest, extension.manifest, 0);

      if (!status.ok()) {
        if (!isBuiltInChromeExtension(referenced_ext_path)) {
          VLOG(1) << "Failed to read the following manifest.json file: "
                  << manifest_path.string()
                  << ". The extension was referenced by the following profile: "
                  << profile_path.value;
        }

        continue;
      }

      snapshot.referenced_extensions.insert(
          {referenced_ext_path, std::move(extension)});
    }
  }

  return true;
}

} // namespace

bool captureProfileSnapshot(ChromeProfileSnapshot& snapshot,
                            ChromeBrowserType type,
                            const std::string& path,
                            std::int64_t uid) {
  ChromeProfilePath profile_path = {};
  profile_path.type = type;
  profile_path.value = path;
  profile_path.uid = uid;

  // Save path and type, so we can add all the chrome-based
  // extensions in the same table
  snapshot = {};
  return captureProfileSnapshotSettingsFromPath(snapshot, profile_path) &&
         captureProfileSnapshotExtensionsFromPath(snapshot, profile_path);
}

namespace {

/// Retrieves a list of profiles and extensions with as few parsing
/// as possible
ChromeProfileSnapshotList getChromeProfileSnapshotList(
    const QueryContext& context) {
  ChromeProfileSnapshotList output;

  // Go through each profile we have found thanks to the constraints
  for (const auto& profile_path : getChromeProfilePathList(context)) {
    ChromeProfileSnapshot snapshot = {};
    if (!captureProfileSnapshot(snapshot,
                                profile_path.type,
                                profile_path.value,
                                profile_path.uid)) {
      continue;
    }

    output.push_back(std::move(snapshot));
  }

  return output;
}

Status getLocalizationData(pt::iptree& parsed_localization,
                           const std::string& extension_path,
                           const std::string& locale) {
  parsed_localization = {};

  auto messages_file_path =
      fs::path(extension_path) / "_locales" / locale / "messages.json";

  auto local_messages = resolveLocalFile(messages_file_path);
  if (!local_messages) {
    return Status::failure(
        "Failed to read the localization data for the following locale: " +
        locale);
  }

  std::string messages_json;
  auto status = readFile(*local_messages, messages_json, 0);

  if (!status.ok()) {
    return Status::failure(
        "Failed to read the localization data for the following locale: " +
        locale);
  }

  pt::iptree output;
  if (!parseJsonString(output, messages_json)) {
    return Status::failure(
        "Failed to parse the localization data for the following locale: " +
        locale);
  }

  parsed_localization = std::move(output);
  return Status::success();
}

Status localizeExtensionProperties(ChromeProfile::Extension& extension) {
  std::string locale;

  auto locale_it = extension.properties.find("default_locale");
  if (locale_it == extension.properties.end()) {
    locale_it = extension.properties.find("current_locale");
  }

  if (locale_it == extension.properties.end()) {
    locale = "en";
  } else {
    locale = locale_it->second;
  }

  auto it = std::find_if(
      extension.properties.begin(),
      extension.properties.end(),

      [](const std::pair<std::string, std::string>& entry) -> bool {
        const auto& property_value = entry.second;

        if (property_value.find(kLocalizedMessagePrefix) == 0U) {
          return true;
        }

        return false;
      });

  auto localization_needed = it != extension.properties.end();
  if (!localization_needed) {
    return Status::success();
  }

  pt::iptree parsed_localization;
  auto status =
      getLocalizationData(parsed_localization, extension.path, locale);
  if (!status.ok()) {
    return status;
  }

  for (auto& p : extension.properties) {
    auto& property_value = p.second;

    if (property_value.find(kLocalizedMessagePrefix) != 0U) {
      continue;
    }

    std::string localized_property_value;
    status = getStringLocalization(
        localized_property_value, parsed_localization, property_value);

    if (!status.ok()) {
      LOG(ERROR) << "Failed to localize string '" << property_value
                 << "' in the following extension: " << extension.path;

    } else {
      property_value = std::move(localized_property_value);
    }
  }

  return Status::success();
}

bool getProperty(std::string& value,
                 const ChromeProfile::Extension::Properties& properties,
                 const std::string& property_name) {
  value = {};

  auto property_it = properties.find(property_name);
  if (property_it == properties.end()) {
    return false;
  }

  value = property_it->second;
  return true;
}

} // namespace

const std::string& getChromeBrowserName(const ChromeBrowserType& type) {
  auto name_it = kChromeBrowserTypeToString.find(type);
  if (name_it == kChromeBrowserTypeToString.end()) {
    static const std::string kNullString{};
    return kNullString;
  }

  const auto& name = name_it->second;
  return name;
}

ChromeProfileList getChromeProfilesFromSnapshotList(
    const ChromeProfileSnapshotList& snapshot_list) {
  ChromeProfileList profile_list;

  for (const auto& snapshot : snapshot_list) {
    ChromeProfile profile = {};
    profile.type = snapshot.type;
    profile.path = snapshot.path;
    profile.uid = snapshot.uid;

    // Parse both configuration files
    pt::iptree parsed_preferences;
    JSON parsed_preferences_json;
    if (!snapshot.preferences.empty() &&
        (!parseJsonString(parsed_preferences, snapshot.preferences) ||
         !parsed_preferences_json.fromString(snapshot.preferences).ok())) {
      LOG(ERROR)
          << "Failed to parse the Preferences file of the following profile: "
          << profile.path;

      continue;
    }

    pt::iptree parsed_secure_preferences;
    JSON parsed_secure_preferences_json;
    if (!snapshot.secure_preferences.empty() &&
        !parseJsonString(parsed_secure_preferences,
                         snapshot.secure_preferences)) {
      LOG(ERROR) << "Failed to parse the Secure Preferences file of the "
                    "following profile: "
                 << profile.path;

      continue;
    }

    if (!snapshot.secure_preferences.empty() &&
        !parsed_secure_preferences_json.fromString(snapshot.secure_preferences)
             .ok()) {
      LOG(ERROR) << "Failed to parse the Secure Preferences file of the "
                    "following profile: "
                 << profile.path;

      continue;
    }

    // Try to get the profile name; the Opera browser does not have it
    auto status =
        getProfileNameFromPreferences(profile.name, parsed_preferences);

    if (!status.ok()) {
      status = getProfileNameFromPreferences(profile.name,
                                             parsed_secure_preferences);
    }

    if (!status.ok() && profile.type != ChromeBrowserType::Opera) {
      LOG(ERROR) << "Failed to acquire the name of the following profile: "
                 << profile.path;

      continue;
    }

    // Extract the default search engine settings, if any have been
    // configured for this profile
    const auto& opt_search_engine_node = parsed_preferences.get_child_optional(
        "default_search_provider_data.template_url_data");

    if (opt_search_engine_node) {
      const auto& search_engine_node = opt_search_engine_node.get();

      profile.search_engine_name =
          search_engine_node.get_optional<std::string>("short_name");
      profile.search_engine_keyword =
          search_engine_node.get_optional<std::string>("keyword");
      profile.search_engine_url =
          search_engine_node.get_optional<std::string>("url");
    }

    // Parse all the extensions that are inside the profile folder but are
    // not referenced by the Preferences file
    for (const auto& ext_p : snapshot.unreferenced_extensions) {
      const auto& ext_snapshot = ext_p.second;

      ChromeProfile::Extension extension = {};
      auto status = getExtensionFromSnapshot(extension, ext_snapshot);
      if (!status.ok()) {
        LOG(ERROR) << "Failed to process the following extension: "
                   << ext_snapshot.path;

        continue;
      }

      profile.extension_list.push_back(std::move(extension));
    }

    // Parse the extensions referenced by the Preferences file
    for (const auto& ext_p : snapshot.referenced_extensions) {
      const auto& ext_snapshot = ext_p.second;

      ChromeProfile::Extension extension = {};
      auto status = getExtensionFromSnapshot(extension, ext_snapshot);
      if (!status.ok()) {
        LOG(ERROR) << "Failed to process the following extension: "
                   << ext_snapshot.path;

        continue;
      }

      status = getExtensionProfileSettings(extension.profile_settings,
                                           parsed_preferences,
                                           ext_snapshot.path,
                                           profile.path);

      const auto primary_profile_settings_found = status.ok();
      if (!status.ok()) {
        ChromeProfile::Extension::Properties secure_profile_settings;
        auto secure_status =
            getExtensionProfileSettings(secure_profile_settings,
                                        parsed_secure_preferences,
                                        ext_snapshot.path,
                                        profile.path);

        if (secure_status.ok()) {
          extension.profile_settings = std::move(secure_profile_settings);
          status = secure_status;
        }
      }

      const auto extension_id_it =
          extension.profile_settings.find("referenced_identifier");
      if (extension_id_it != extension.profile_settings.end()) {
        boost::optional<ExtensionState> primary_state;
        if (primary_profile_settings_found) {
          primary_state = getExtensionState(parsed_preferences_json.doc(),
                                            extension_id_it->second);
        }

        boost::optional<ExtensionState> secure_state;
        if (!snapshot.secure_preferences.empty()) {
          secure_state = getExtensionState(parsed_secure_preferences_json.doc(),
                                           extension_id_it->second);
        }

        const auto resolved_state =
            resolveExtensionState(primary_state, secure_state);
        if (resolved_state) {
          extension.profile_settings["state"] = resolved_state.get();
        } else {
          extension.profile_settings.erase("state");
        }
      }

      if (!status.ok()) {
        LOG(ERROR) << "Failed to parse the profile settings for the following "
                      "extension: "
                   << extension.path << ". Error: " << status.getMessage();
      }

      extension.referenced = true;
      profile.extension_list.push_back(std::move(extension));
    }

    profile_list.push_back(std::move(profile));
  }

  return profile_list;
}

std::optional<std::string> getExtensionPathFromPreferences(
    const std::string& profile_path, const std::string& path_value) {
  auto path = fs::path(path_value);
  if (!path.is_absolute()) {
    path = fs::path(profile_path) / kExtensionsFolderName / path;
  }

  // Refuse what the profile's user could point at another machine (a UNC or
  // WebDAV path on Windows, a name inside an automount point elsewhere)
  // before anything looks the path up.
  auto local_path = resolveLocalPath(path.string());
  if (!local_path) {
    VLOG(1) << "Not reading the extension at " << path_value
            << ", referenced by the profile " << profile_path
            << ": the path is not on a local file system";
    return std::nullopt;
  }

  path = *local_path;

#ifdef WIN32
  // resolveLocalPath only checks the text on Windows, so canonicalize here,
  // as before, to match the folders found in the Extensions folder.
  boost::system::error_code error_code;
  auto canonical_path = fs::canonical(path, error_code);
  if (!error_code) {
    path = canonical_path;
  }
#endif

  path.make_preferred();
  return path.string();
}

Status getExtensionProfileSettings(
    ChromeProfile::Extension::Properties& profile_settings,
    const pt::iptree& parsed_preferences,
    const std::string& extension_path,
    const std::string& profile_path) {
  profile_settings = {};

  auto opt_ext_settings =
      parsed_preferences.get_child_optional("extensions.settings");

  if (!opt_ext_settings) {
    opt_ext_settings =
        parsed_preferences.get_child_optional("extensions.opsettings");
  }

  if (!opt_ext_settings) {
    return Status::failure("Failed to locate the extensions.settings node");
  }

  const auto& ext_settings = opt_ext_settings.get();

  std::string extension_id;
  pt::iptree extension_obj;

  for (const auto& p : ext_settings) {
    const auto& key_name = p.first;
    const auto& obj = p.second;

    const auto& opt_ext_path = obj.get_optional<std::string>("path");
    if (!opt_ext_path) {
      continue;
    }

    auto candidate_path =
        getExtensionPathFromPreferences(profile_path, opt_ext_path.get());
    if (candidate_path &&
        fs::path(extension_path) == fs::path(*candidate_path)) {
      extension_id = key_name;
      extension_obj = obj;

      break;
    }
  }

  if (extension_id.empty()) {
    return Status::failure(
        "Failed to locate the following extension in the preferences: " +
        extension_path);
  }

  profile_settings["referenced_identifier"] = extension_id;

  for (const auto& property_name : kExtensionProfileSettingsList) {
    const auto& opt_property = extension_obj.get_child_optional(property_name);
    if (!opt_property) {
      continue;
    }

    const auto& property = opt_property.get();

    auto opt_value = property.get_value_optional<std::string>();
    if (!opt_value) {
      continue;
    }

    const auto& value = opt_value.get();
    profile_settings[property_name] = value;
  }

  return Status::success();
}

ExpectedUnixTimestamp webkitTimeToUnixTimestamp(const std::string& timestamp) {
  auto int_time_exp = tryTo<std::int64_t>(timestamp);
  if (int_time_exp.isError()) {
    return int_time_exp.takeError();
  }

  // This value is expressed as microseconds since 01/01/1601 00:00:00
  auto unix_timestamp = (int_time_exp.take() / 1000000LL) - 11644473600LL;
  if (unix_timestamp < 0) {
    return ExpectedUnixTimestamp::failure(
        ConversionError::InvalidArgument,
        "The webkit to unix timestamp conversion returned a negative number");
  }

  return ExpectedUnixTimestamp::success(unix_timestamp);
}

Status getExtensionFromSnapshot(
    ChromeProfile::Extension& extension,
    const ChromeProfileSnapshot::Extension& snapshot) {
  extension = {};

  ChromeProfile::Extension output;
  output.path = snapshot.path;

  output.manifest_hash = hashFromBuffer(
      HASH_TYPE_SHA256, snapshot.manifest.c_str(), snapshot.manifest.size());

  pt::iptree parsed_manifest;
  if (!parseJsonString(parsed_manifest, snapshot.manifest)) {
    return Status::failure(
        "Failed to parse the Manifest file for the following extension: " +
        snapshot.path);
  }

  auto status = getExtensionProperties(output.properties, parsed_manifest);
  if (!status.ok()) {
    return status;
  }

  status = localizeExtensionProperties(output);
  if (!status.ok()) {
    LOG(ERROR) << "Failed to process the localization settings for the "
                  "following extension: "
               << output.path;
  }

  output.content_scripts_matches =
      getExtensionContentScriptsMatches(parsed_manifest);

  // Re-render the manifest file to json, this time without
  // unnecessary whitespace
  std::stringstream stream;
  pt::write_json(stream, parsed_manifest, false);
  output.manifest_json = stream.str();

  // Attempt to compute the real extension identifier
  auto identifier_exp = computeExtensionIdentifier(output);
  if (identifier_exp.isError()) {
    LOG(ERROR) << identifier_exp.getError().getMessage();

  } else {
    output.opt_computed_identifier = identifier_exp.take();
  }

  extension = std::move(output);
  return Status::success();
}

Status getProfileNameFromPreferences(std::string& name,
                                     const pt::iptree& parsed_preferences) {
  name = {};

  const auto& opt_profile_node =
      parsed_preferences.get_child_optional("profile");

  if (!opt_profile_node) {
    return Status::failure("The 'profile' object was not found");
  }

  const auto& profile_node = opt_profile_node.get();

  auto output = profile_node.get<std::string>("name", "");
  if (output.empty()) {
    return Status::failure("The 'name' value was not found");
  }

  name = std::move(output);
  return Status::success();
}

Status getExtensionProperties(ChromeProfile::Extension::Properties& properties,
                              const pt::iptree& parsed_manifest) {
  properties = {};

  for (const auto& property : kExtensionPropertyList) {
    const auto& opt_node = parsed_manifest.get_child_optional(property.path);
    if (!opt_node) {
      continue;
    }

    const auto& node = opt_node.get();

    if (property.type == ExtensionProperty::Type::String) {
      auto opt_property_value = node.get_value_optional<std::string>();
      if (!opt_property_value) {
        continue;
      }

      const auto& property_value = opt_property_value.get();
      properties.insert({property.name, property_value});

    } else if (property.type == ExtensionProperty::Type::StringArray) {
      std::string list_value;

      for (const auto& p : node) {
        const auto& child_node = p.second;

        auto opt_child_node_value =
            child_node.get_value_optional<std::string>();

        if (!opt_child_node_value) {
          continue;
        }

        auto child_node_value = opt_child_node_value.get();

        if (!list_value.empty()) {
          list_value += ", ";
        }

        list_value += child_node_value;
      }

      properties.insert({property.name, list_value});

      // Also provide the json-encoded value
      std::stringstream stream;
      pt::write_json(stream, node, false);

      list_value = stream.str();
      properties.insert({property.name + "_json", std::move(list_value)});

    } else {
      LOG(ERROR) << "Invalid property type specified: "
                 << static_cast<int>(property.type);
      continue;
    }
  }

  return Status::success();
}

ChromeProfileList getChromeProfiles(const QueryContext& context) {
  auto snapshot_list = getChromeProfileSnapshotList(context);
  return getChromeProfilesFromSnapshotList(snapshot_list);
}

Status getStringLocalization(std::string& localized_string,
                             const pt::iptree& parsed_localization,
                             const std::string string) {
  localized_string = string;

  if (string.find(kLocalizedMessagePrefix) != 0U) {
    localized_string = string;
    return Status::success();
  }

  auto string_name_start = kLocalizedMessagePrefix.size();
  auto string_name_end = string.size() - string_name_start - 2U;
  auto string_name = string.substr(string_name_start, string_name_end);

  auto string_node_path = std::string(string_name) + ".message";

  auto opt_string_node =
      parsed_localization.get_child_optional(string_node_path);

  if (!opt_string_node) {
    return Status::failure("No localization found for the following key: " +
                           string);
  }

  const auto& string_node = opt_string_node.get();

  const auto& opt_string = string_node.get_value_optional<std::string>();
  if (!opt_string) {
    return Status::failure(
        "Invalid localization found for the following key: " + string);
  }

  localized_string = opt_string.get();
  return Status::success();
}

ContentScriptsEntryList getExtensionContentScriptsMatches(
    const pt::iptree& parsed_manifest) {
  const auto& opt_content_scripts_node =
      parsed_manifest.get_child_optional("content_scripts");

  if (!opt_content_scripts_node) {
    return {};
  }

  const auto& content_scripts_node = opt_content_scripts_node.get();
  ContentScriptsEntryList entry_list;

  for (const auto& content_scripts_entry : content_scripts_node) {
    const auto& entry_node = content_scripts_entry.second;

    const auto& opt_matches_node = entry_node.get_child_optional("matches");
    if (!opt_matches_node) {
      continue;
    }

    const auto& matches_node = opt_matches_node.get();

    const auto& opt_js_node = entry_node.get_child_optional("js");
    if (!opt_js_node) {
      continue;
    }

    const auto& js_node = opt_js_node.get();

    for (const auto& match_entry : matches_node) {
      const auto& match_value_node = match_entry.second;

      auto opt_match_value = match_value_node.get_value_optional<std::string>();
      if (!opt_match_value) {
        continue;
      }

      const auto& match_value = opt_match_value.get();

      ContentScriptsEntry entry = {};
      entry.match = match_value;

      for (const auto& js_entry : js_node) {
        const auto& js_value_node = js_entry.second;

        auto opt_js_value = js_value_node.get_value_optional<std::string>();
        if (!opt_js_value) {
          continue;
        }

        const auto& js_value = opt_js_value.get();
        entry.script = js_value;

        entry_list.push_back(entry);
      }
    }
  }

  return entry_list;
}

std::string getExtensionProperty(const ChromeProfile::Extension& extension,
                                 const std::string& property_name,
                                 bool optional,
                                 const std::string& default_value) {
  std::string value;
  if (!getProperty(value, extension.properties, property_name)) {
    if (!optional) {
      LOG(ERROR) << "The following extension is missing the '" << property_name
                 << "' property: " << extension.path;
    }

    value = default_value;
  }

  return value;
}

std::string getExtensionProfileSettingsValue(
    const ChromeProfile::Extension& extension,
    const std::string& property_name) {
  std::string value;
  auto succeeded =
      getProperty(value, extension.profile_settings, property_name);

  static_cast<void>(succeeded);
  return value;
}

ExpectedExtensionKey computeExtensionIdentifier(
    const ChromeProfile::Extension& extension) {
  auto extension_key_it = extension.properties.find("key");
  if (extension_key_it == extension.properties.end()) {
    return ExpectedExtensionKey::failure(
        ExtensionKeyError::MissingProperty,
        "The 'key' property is missing from the extension manifest");
  }

  const auto& encoded_key = extension_key_it->second;

  auto decoded_key = base64::decode(encoded_key);
  if (decoded_key.empty()) {
    return ExpectedExtensionKey::failure(
        ExtensionKeyError::InvalidValue,
        "The 'key' property of the extension manifest could not be properly "
        "base64 decoded");
  }

  auto decoded_key_hash =
      hashFromBuffer(HASH_TYPE_SHA256, decoded_key.data(), decoded_key.size());
  if (decoded_key_hash.size() != 64) {
    return ExpectedExtensionKey::failure(
        ExtensionKeyError::HashingError,
        "The 'key' property of the extension manifest could not be properly "
        "sha256 hashed");
  }

  auto hash_prefix = decoded_key_hash.substr(0, 32U);

  std::string identifier;
  identifier.reserve(hash_prefix.size());

  std::string buffer(1, '\x00');

  for (auto c : hash_prefix) {
    buffer[0] = c;

    auto as_int_exp = tryTo<int>(buffer, 16);
    if (as_int_exp.isError()) {
      return ExpectedExtensionKey::failure(
          ExtensionKeyError::TransformationError,
          "Failed to transform the 'key' property of the extension manifest");
    }

    auto as_int = as_int_exp.take();

    auto ascii = 'a' + as_int;
    if (ascii < 0x61 || ascii > 0x122) {
      return ExpectedExtensionKey::failure(
          ExtensionKeyError::TransformationError,
          "Failed to transform the 'key' property of the extension manifest");
    }

    identifier.push_back(static_cast<char>(ascii));
  }

  return ExpectedExtensionKey::success(identifier);
}

} // namespace tables

} // namespace osquery
