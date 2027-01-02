/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#ifdef GTEST_HAS_TR1_TUPLE
#undef GTEST_HAS_TR1_TUPLE
#define GTEST_HAS_TR1_TUPLE 0
#endif

#include <stdexcept>

#include <gtest/gtest.h>

#include <osquery/extensions/extensions.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/registry/registry_factory.h>

#include <osquery/utils/info/platform_type.h>

#include <osquery/core/shutdown.h>
#include <osquery/database/database.h>
#include <osquery/extensions/interface.h>
#include <osquery/filesystem/fileops.h>
#include <osquery/process/process.h>
#include <osquery/utils/scope_guard.h>

#include <boost/filesystem.hpp>

#ifndef WIN32
#include <grp.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include <vector>

namespace fs = boost::filesystem;

namespace osquery {

DECLARE_string(extensions_require);
DECLARE_string(extensions_socket_group);

const int kDelay = 20;
const int kTimeout = 3000;

#ifndef WIN32
namespace {

boost::optional<std::pair<gid_t, std::string>> findTestableGroup() {
  int count = ::getgroups(0, nullptr);
  if (count > 0) {
    std::vector<gid_t> groups(count);
    if (::getgroups(static_cast<int>(groups.size()), groups.data()) > 0) {
      for (auto gid : groups) {
        if (gid == ::getegid() || gid == static_cast<gid_t>(-1)) {
          continue;
        }
        auto* group = ::getgrgid(gid);
        if (group != nullptr && group->gr_name != nullptr) {
          return std::make_pair(gid, std::string(group->gr_name));
        }
      }
    }
  }

  if (::geteuid() == 0) {
    ::setgrent();
    while (auto* group = ::getgrent()) {
      if (group->gr_gid != ::getegid() &&
          group->gr_gid != static_cast<gid_t>(-1) &&
          group->gr_name != nullptr) {
        auto found = std::make_pair(group->gr_gid, std::string(group->gr_name));
        ::endgrent();
        return found;
      }
    }
    ::endgrent();
  }
  return boost::none;
}

} // namespace
#endif

class ExtensionsTest : public testing::Test {
 protected:
  void SetUp() override {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();

    if (!isPlatform(PlatformType::TYPE_WINDOWS)) {
      socket_dir = fs::temp_directory_path() /
                   fs::unique_path("osquery.extensions_test.%%%%-%%%%");
      auto status = platformCreatePrivateDir(socket_dir);
      if (!status.ok()) {
        throw std::domain_error(status.getMessage());
      }
      socket_path = (socket_dir / "testextmgr.em").string();
    } else {
      socket_path =
          "\\\\.\\pipe\\" +
          fs::unique_path("osquery.extensions_test.testextmgr.%%%%.%%%%")
              .string();
    }
  }

  void TearDown() override {
    resetDispatcher();
    resetShutdown();

    FLAGS_extensions_socket_group = "";

    if (!isPlatform(PlatformType::TYPE_WINDOWS)) {
      fs::remove_all(socket_dir);
    }
  }

  void resetDispatcher() {
    auto& dispatcher = Dispatcher::instance();
    dispatcher.stopServices();
    dispatcher.joinServices();
    dispatcher.resetStopping();
  }

  void resetExtensionManager(const std::string& path = "") {
    resetDispatcher();
    resetShutdown();
    fs::remove(path.empty() ? fs::path(socket_path) : fs::path(path));
  }

  bool ping(const std::string& path, int attempts = 3) {
    for (int i = 0; i < attempts; ++i) {
      try {
        ExtensionManagerClient client(path);
        return client.ping().getCode() == (int)ExtensionCode::EXT_SUCCESS;
      } catch (const std::exception& /* e */) {
        sleepFor(kDelay);
      }
    }
    return false;
  }

  bool ping(int attempts = 3) {
    return ping(socket_path, attempts);
  }

  QueryData query(const std::string& sql, int attempts = 3) {
    // Calling open will except if the socket does not exist.
    QueryData qd;
    for (int i = 0; i < attempts; ++i) {
      try {
        ExtensionManagerClient client(socket_path);

        client.query(sql, qd);
      } catch (const std::exception& /* e */) {
        sleepFor(kDelay);
      }
    }

    return qd;
  }

  ExtensionList registeredExtensions(int attempts = 3) {
    ExtensionList extensions;
    for (int i = 0; i < attempts; ++i) {
      if (getExtensions(socket_path, extensions).ok()) {
        break;
      }
    }

    return extensions;
  }

  bool socketExistsLocal(const std::string& check_path) {
    // Wait until the runnable/thread created the socket.
    int delay = 0;
    while (delay < kTimeout) {
      if (osquery::socketExists(check_path).ok()) {
        return true;
      }
      sleepFor(kDelay);
      delay += kDelay;
    }
    return false;
  }

 public:
  fs::path socket_dir;
  std::string socket_path;
};

TEST_F(ExtensionsTest, test_manager_runnable) {
  // Start a testing extension manager.
  auto status = startExtensionManager(socket_path);
  ASSERT_TRUE(status.ok()) << " error " << status.what();
  // Call success if the Unix socket was created.
  EXPECT_TRUE(socketExistsLocal(socket_path));
}

#ifndef WIN32
TEST_F(ExtensionsTest, test_manager_socket_is_owner_only) {
  auto old_mask = ::umask(0);
  auto restore_mask = scope_guard::create([old_mask] { ::umask(old_mask); });
  auto status = startExtensionManager(socket_path);
  ASSERT_TRUE(status.ok());
  ASSERT_TRUE(ping(150));

  struct stat socket_stat {};
  ASSERT_EQ(::lstat(socket_path.c_str(), &socket_stat), 0);
  EXPECT_TRUE(S_ISSOCK(socket_stat.st_mode));
  EXPECT_EQ(socket_stat.st_mode & 07777, S_IRUSR | S_IWUSR);
}
#endif

TEST_F(ExtensionsTest, test_manager_bad_socket) {
  auto status = startExtensionManager("/this/doesnt/exist");
  EXPECT_FALSE(status.ok());
}

TEST_F(ExtensionsTest, test_manager_bad_require_extension) {
  FLAGS_extensions_require = "this_extension_doesnt_exist";
  auto status = startExtensionManager(socket_path);
  ASSERT_FALSE(status.ok());
  EXPECT_TRUE(status.getMessage().find("Required extension not found") !=
              std::string::npos);
  FLAGS_extensions_require = "";
}

TEST_F(ExtensionsTest, test_extension_runnable) {
  auto status = startExtensionManager(socket_path);
  EXPECT_TRUE(status.ok()) << " error " << status.what();
  // Wait for the extension manager to start.
  EXPECT_TRUE(socketExistsLocal(socket_path));

  // Test the extension manager API 'ping' call.
  EXPECT_TRUE(ping());
}

#ifndef WIN32
TEST_F(ExtensionsTest, test_manager_socket_group) {
  auto target = findTestableGroup();
  if (!target) {
    GTEST_SKIP() << "No secondary group available that differs from egid";
  }

  FLAGS_extensions_socket_group = target->second;
  auto status = startExtensionManager(socket_path);
  ASSERT_TRUE(status.ok()) << " error " << status.what();
  ASSERT_TRUE(ping(150));

  struct stat sb {};
  ASSERT_EQ(::lstat(socket_path.c_str(), &sb), 0);
  EXPECT_TRUE(S_ISSOCK(sb.st_mode));
  EXPECT_EQ(sb.st_mode & 07777, 0660u);
  EXPECT_EQ(sb.st_gid, target->first);

  resetExtensionManager();

  FLAGS_extensions_socket_group = std::to_string(target->first);
  status = startExtensionManager(socket_path);
  ASSERT_TRUE(status.ok()) << " error " << status.what();
  ASSERT_TRUE(ping(150));
  ASSERT_EQ(::lstat(socket_path.c_str(), &sb), 0);
  EXPECT_EQ(sb.st_mode & 07777, 0660u);
  EXPECT_EQ(sb.st_gid, target->first);
}

TEST_F(ExtensionsTest, test_manager_socket_group_unresolvable) {
  for (const auto* invalid_group :
       {"osquery_nonexistent_group_zzz", "0osquery_nonexistent_zzz", "-1"}) {
    resetExtensionManager();
    FLAGS_extensions_socket_group = invalid_group;
    ASSERT_TRUE(startExtensionManager(socket_path).ok());
    ASSERT_TRUE(waitTimeoutOrShutdown(std::chrono::milliseconds(kTimeout)));
    EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);
    EXPECT_FALSE(pathExists(socket_path).ok());
    EXPECT_FALSE(ping(1));
  }
}

TEST_F(ExtensionsTest, test_manager_socket_group_requires_safe_directory) {
  auto target = findTestableGroup();
  if (!target) {
    GTEST_SKIP() << "No secondary group available that differs from egid";
  }

  auto directory = fs::temp_directory_path() /
                   fs::unique_path("osquery.socket_group_dir.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directories(directory));
  auto cleanup =
      scope_guard::create([directory] { fs::remove_all(directory); });
  auto directory_socket = (directory / "osquery.em").string();

  FLAGS_extensions_socket_group = target->second;

  auto unsafe_parent = directory / "unsafe_parent";
  auto safe_target = directory / "safe_target";
  ASSERT_TRUE(fs::create_directories(unsafe_parent));
  ASSERT_TRUE(fs::create_directories(safe_target));
  ASSERT_EQ(::chmod(unsafe_parent.c_str(), 0770), 0);
  auto lexical_link = unsafe_parent / "link";
  fs::create_directory_symlink(safe_target, lexical_link);
  auto lexical_socket = (lexical_link / "osquery.em").string();
  ASSERT_TRUE(startExtensionManager(lexical_socket).ok());
  ASSERT_TRUE(waitTimeoutOrShutdown(std::chrono::milliseconds(kTimeout)));
  EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);
  EXPECT_FALSE(pathExists(lexical_socket).ok());

  resetExtensionManager(lexical_socket);
  auto safe_parent = directory / "safe_parent";
  auto unsafe_target = directory / "unsafe_target";
  ASSERT_TRUE(fs::create_directories(safe_parent));
  ASSERT_TRUE(fs::create_directories(unsafe_target));
  ASSERT_EQ(::chmod(safe_parent.c_str(), 01770), 0);
  ASSERT_EQ(::chmod(unsafe_target.c_str(), 0770), 0);
  auto canonical_link = safe_parent / "link";
  fs::create_directory_symlink(unsafe_target, canonical_link);
  auto canonical_socket = (canonical_link / "osquery.em").string();
  ASSERT_TRUE(startExtensionManager(canonical_socket).ok());
  ASSERT_TRUE(waitTimeoutOrShutdown(std::chrono::milliseconds(kTimeout)));
  EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);
  EXPECT_FALSE(pathExists(canonical_socket).ok());

  resetExtensionManager(canonical_socket);
  auto unsafe_hop_parent = directory / "unsafe_hop_parent";
  ASSERT_TRUE(fs::create_directory(unsafe_hop_parent));
  ASSERT_EQ(::chmod(unsafe_hop_parent.c_str(), 0770), 0);
  auto hop = unsafe_hop_parent / "hop";
  fs::create_directory_symlink(safe_target, hop);
  auto two_hop_link = safe_parent / "two_hop_link";
  fs::create_directory_symlink(hop, two_hop_link);
  auto two_hop_socket = (two_hop_link / "osquery.em").string();
  ASSERT_TRUE(startExtensionManager(two_hop_socket).ok());
  ASSERT_TRUE(waitTimeoutOrShutdown(std::chrono::milliseconds(kTimeout)));
  EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);
  EXPECT_FALSE(pathExists(two_hop_socket).ok());

  resetExtensionManager(two_hop_socket);
  // A ".." after a symlink must be resolved against the symlink's target:
  // l -> safe_parent/h/../actual, with h pointing into the unsafe directory,
  // binds in unsafe_hop_parent/actual. Short names keep the path within
  // sun_path, so bind() cannot fail for an unrelated reason.
  ASSERT_TRUE(fs::create_directory(safe_parent / "actual"));
  ASSERT_TRUE(fs::create_directory(unsafe_hop_parent / "child"));
  ASSERT_TRUE(fs::create_directory(unsafe_hop_parent / "actual"));
  fs::create_directory_symlink(unsafe_hop_parent / "child", safe_parent / "h");
  auto dotdot_link = safe_parent / "l";
  fs::create_directory_symlink(safe_parent / "h" / ".." / "actual",
                               dotdot_link);
  auto dotdot_socket = (dotdot_link / "s").string();
  ASSERT_LT(dotdot_socket.size(), sizeof(sockaddr_un::sun_path));
  ASSERT_TRUE(startExtensionManager(dotdot_socket).ok());
  ASSERT_TRUE(waitTimeoutOrShutdown(std::chrono::milliseconds(kTimeout)));
  EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);
  EXPECT_FALSE(pathExists(unsafe_hop_parent / "actual" / "s").ok());

  resetExtensionManager(dotdot_socket);
  ASSERT_EQ(::chmod(directory.c_str(), 01777), 0);
  ASSERT_TRUE(startExtensionManager(directory_socket).ok());
  ASSERT_TRUE(waitTimeoutOrShutdown(std::chrono::milliseconds(kTimeout)));
  EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);
  EXPECT_FALSE(pathExists(directory_socket).ok());

  resetExtensionManager(directory_socket);
  ASSERT_EQ(::chmod(directory.c_str(), 01770), 0);
  ASSERT_TRUE(startExtensionManager(directory_socket).ok());
  ASSERT_TRUE(ping(directory_socket, 150));

  struct stat sb {};
  ASSERT_EQ(::lstat(directory_socket.c_str(), &sb), 0);
  EXPECT_EQ(sb.st_mode & 07777, 0660u);
  EXPECT_EQ(sb.st_gid, target->first);

  resetDispatcher();
  resetShutdown();
}

TEST_F(ExtensionsTest, test_manager_socket_group_startup_failure_is_fatal) {
  auto target = findTestableGroup();
  if (!target) {
    GTEST_SKIP() << "No secondary group available that differs from egid";
  }
  FLAGS_extensions_socket_group = target->second;

  auto directory = fs::temp_directory_path() /
                   fs::unique_path("osquery.socket_is_dir.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directories(directory));
  auto cleanup =
      scope_guard::create([directory] { fs::remove_all(directory); });

  EXPECT_FALSE(startExtensionManager(directory.string()).ok());
  EXPECT_TRUE(shutdownRequested());
  EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);

  resetExtensionManager();
  auto overlong_socket = (directory / std::string(140, 's')).string();
  ASSERT_TRUE(startExtensionManager(overlong_socket).ok());
  ASSERT_TRUE(waitTimeoutOrShutdown(std::chrono::milliseconds(kTimeout)));
  EXPECT_EQ(getShutdownExitCode(), EXIT_CATASTROPHIC);
}
#endif

TEST_F(ExtensionsTest, test_extension_start) {
  auto status = startExtensionManager(socket_path);
  EXPECT_TRUE(status.ok());
  EXPECT_TRUE(socketExistsLocal(socket_path));

  auto& rf = RegistryFactory::get();
  // Now allow duplicates (for testing, since EM/E are the same).
  rf.allowDuplicates(true);
  status = startExtension(socket_path, "test", "0.1", "0.0.0", "9.9.9");
  // This will not be false since we are allowing duplicate items.
  // Otherwise, starting an extension and extensionManager would fatal.
  ASSERT_NE(status.getCode(), (int)ExtensionCode::EXT_FAILED) << status.what();

  // Checks for version comparisons (also used by packs).
  ASSERT_FALSE(versionAtLeast("1.1.1", "0.0.1"));
  ASSERT_TRUE(versionAtLeast("1.1.1", "1.1.1"));
  ASSERT_TRUE(versionAtLeast("1.1.1", "1.1.2"));

  // The `startExtension` internal call (exposed for testing) returns the
  // uuid of the extension in the success status.
  RouteUUID uuid = (RouteUUID)stoi(status.getMessage(), nullptr, 0);

  // We can test-wait for the extensions's socket to open.
  EXPECT_TRUE(socketExistsLocal(socket_path + "." + std::to_string(uuid)));

  // Then clean up the registry modifications.
  rf.removeBroadcast(uuid);
  rf.allowDuplicates(false);
}

class ExtensionPlugin : public Plugin {
 public:
  Status call(const PluginRequest& request, PluginResponse& response) {
    for (const auto& request_item : request) {
      response.push_back({{request_item.first, request_item.second}});
    }
    return Status::success();
  }
};

class TestExtensionPlugin : public ExtensionPlugin {};

CREATE_REGISTRY(ExtensionPlugin, "extension_test");

TEST_F(ExtensionsTest, test_extension_broadcast) {
  auto status = startExtensionManager(socket_path);
  EXPECT_TRUE(status.ok());
  EXPECT_TRUE(socketExistsLocal(socket_path));

  auto& rf = RegistryFactory::get();
  // This time we're going to add a plugin to the extension_test registry.
  rf.registry("extension_test")
      ->add("test_item", std::make_shared<TestExtensionPlugin>());

  // Now we create a registry alias that will be broadcasted but NOT used for
  // internal call lookups. Aliasing was introduced for testing such that an
  // EM/E could exist in the same process (the same registry) without having
  // duplicate registry items in the internal registry list AND extension
  // registry route table.
  rf.addAlias("extension_test", "test_item", "test_alias");
  rf.allowDuplicates(true);

  // Before registering the extension there is NO route to "test_alias" since
  // alias resolutions are performed by the EM.
  EXPECT_TRUE(rf.exists("extension_test", "test_item"));
  EXPECT_FALSE(rf.exists("extension_test", "test_alias"));

  status = startExtension(socket_path, "test", "0.1", "0.0.0", "0.0.0");
  EXPECT_TRUE(status.ok());

  RouteUUID uuid;
  try {
    uuid = (RouteUUID)stoi(status.getMessage(), nullptr, 0);
  } catch (const std::exception& /* e */) {
    EXPECT_TRUE(false);
    return;
  }

  auto ext_socket = socket_path + "." + std::to_string(uuid);
  EXPECT_TRUE(socketExistsLocal(ext_socket));

  // Make sure the EM registered the extension (called in start extension).
  auto extensions = registeredExtensions();
  // Expect two, since `getExtensions` includes the core.
  ASSERT_EQ(extensions.size(), 2U);
  EXPECT_EQ(extensions.count(uuid), 1U);
  EXPECT_EQ(extensions.at(uuid).name, "test");
  EXPECT_EQ(extensions.at(uuid).version, "0.1");
  EXPECT_EQ(extensions.at(uuid).sdk_version, "0.0.0");

  // We are broadcasting to our own registry in the test, which internally has
  // a "test_item" aliased to "test_alias", "test_item" is internally callable
  // but "test_alias" can only be resolved by an EM call.
  EXPECT_TRUE(rf.exists("extension_test", "test_item"));
  // Now "test_alias" exists since it is in the extensions route table.
  EXPECT_TRUE(rf.exists("extension_test", "test_alias"));

  PluginResponse response;
  // This registry call will fail, since "test_alias" cannot be resolved using
  // a local registry call.
  status = Registry::call("extension_test", "test_alias", {{}}, response);
  EXPECT_FALSE(status.ok());

  // The following will be the result of a:
  //   Registry::call("extension_test", "test_alias", {{}}, response);
  status = callExtension(ext_socket,
                         "extension_test",
                         "test_alias",
                         {{"test_key", "test_value"}},
                         response);
  EXPECT_TRUE(status.ok());
  EXPECT_EQ(response.size(), 1U);
  EXPECT_EQ(response[0]["test_key"], "test_value");

  rf.removeBroadcast(uuid);
  rf.allowDuplicates(false);
}

} // namespace osquery
