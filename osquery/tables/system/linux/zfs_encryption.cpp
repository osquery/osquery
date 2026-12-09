/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <dlfcn.h>
#include <mntent.h>
#include <unistd.h>

#include <cstddef>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <osquery/logger/logger.h>
#include <osquery/tables/system/linux/zfs_encryption.h>
#include <osquery/tables/system/posix/disk_encryption.h>

namespace osquery {
namespace tables {

namespace {

// The same source as the mounts table, so the dataset names match its devices.
const std::string kMountsFile = "/proc/mounts";

// The ZFS control device. libzfs_init waits for it to appear when the ZFS
// kernel module is loaded but the device is not visible, as in containers.
const std::string kZfsDevice = "/dev/zfs";

// libzfs is CDDL licensed, so it is never linked into osquery nor are its
// headers used. Instead the few functions needed are resolved at runtime from
// the library installed alongside the ZFS kernel module, if any. Each OpenZFS
// release that broke the libzfs ABI bumped the soname; the functions below
// have kept the same signature across all of them.
const std::vector<std::string> kLibzfsLibraryNames{
    "libzfs.so.7", // OpenZFS 2.4
    "libzfs.so.6", // OpenZFS 2.2 and 2.3
    "libzfs.so.4", // OpenZFS 2.0 and 2.1
    "libzfs.so.2", // ZFS on Linux 0.8
};

// zfs_type_t value from sys/fs/zfs.h, unchanged since the type was added.
const int kZfsTypeFilesystem = 1 << 0;

// zfs_name_to_prop returns ZPROP_INVAL for unknown properties.
const int kZpropInval = -1;

// The size of the property buffers used by the zfs command, ZFS_MAXPROPLEN.
const std::size_t kZfsMaxPropLen = 8192;

extern "C" {
// libzfs_handle_t and zfs_handle_t are opaque, zfs_prop_t is an enum and
// boolean_t an enum of B_FALSE and B_TRUE, all of them passed as int.
typedef void* (*LibzfsInitFn)();
typedef void (*LibzfsFiniFn)(void* libzfs);
typedef void* (*ZfsOpenFn)(void* libzfs, const char* name, int types);
typedef void (*ZfsCloseFn)(void* dataset);
typedef int (*ZfsNameToPropFn)(const char* name);
typedef int (*ZfsPropGetFn)(void* dataset,
                            int prop,
                            char* value,
                            std::size_t value_len,
                            int* source,
                            char* source_name,
                            std::size_t source_name_len,
                            int literal);
}

struct LibzfsApi {
  LibzfsInitFn init{nullptr};
  LibzfsFiniFn fini{nullptr};
  ZfsOpenFn open{nullptr};
  ZfsCloseFn close{nullptr};
  ZfsNameToPropFn name_to_prop{nullptr};
  ZfsPropGetFn prop_get{nullptr};
};

// Loads libzfs once and keeps it loaded for the lifetime of the process:
// libzfs and its dependencies register thread-local and atexit state when
// they are loaded, which makes unloading them unsafe. This includes a library
// that lacks the required symbols. Returns nullptr when libzfs is not
// available.
const LibzfsApi* getLibzfsApi() {
  static LibzfsApi api;
  static bool loaded = false;
  static std::once_flag once;

  std::call_once(once, []() {
    for (const auto& library_name : kLibzfsLibraryNames) {
      auto library = dlopen(library_name.c_str(), RTLD_NOW | RTLD_LOCAL);
      if (library == nullptr) {
        VLOG(1) << "Cannot load " << library_name << " " << dlerror();
        continue;
      }

      api.init = reinterpret_cast<LibzfsInitFn>(dlsym(library, "libzfs_init"));
      api.fini = reinterpret_cast<LibzfsFiniFn>(dlsym(library, "libzfs_fini"));
      api.open = reinterpret_cast<ZfsOpenFn>(dlsym(library, "zfs_open"));
      api.close = reinterpret_cast<ZfsCloseFn>(dlsym(library, "zfs_close"));
      api.name_to_prop =
          reinterpret_cast<ZfsNameToPropFn>(dlsym(library, "zfs_name_to_prop"));
      api.prop_get =
          reinterpret_cast<ZfsPropGetFn>(dlsym(library, "zfs_prop_get"));

      if (api.init == nullptr || api.fini == nullptr || api.open == nullptr ||
          api.close == nullptr || api.name_to_prop == nullptr ||
          api.prop_get == nullptr) {
        VLOG(1) << "The ZFS library " << library_name
                << " is missing required symbols";
        api = LibzfsApi{};
        continue;
      }

      loaded = true;
      return;
    }
  });

  return loaded ? &api : nullptr;
}

// Reads a property of a dataset as zfs get would display it. Returns an
// empty string if the dataset or the property cannot be read.
std::string getZfsDatasetProperty(const LibzfsApi& api,
                                  void* libzfs,
                                  const std::string& dataset,
                                  int prop) {
  auto handle = api.open(libzfs, dataset.c_str(), kZfsTypeFilesystem);
  if (handle == nullptr) {
    VLOG(1) << "Cannot open the ZFS dataset " << dataset;
    return {};
  }

  std::vector<char> value(kZfsMaxPropLen, '\0');
  auto result = api.prop_get(
      handle, prop, value.data(), value.size(), nullptr, nullptr, 0, 0);
  api.close(handle);

  if (result != 0) {
    VLOG(1) << "Cannot read a property of the ZFS dataset " << dataset;
    return {};
  }

  return std::string(value.data(), strnlen(value.data(), value.size()));
}

} // namespace

std::set<std::string> getMountedZfsDatasets(
    std::FILE* mounts, const std::set<std::string>& names) {
  std::set<std::string> datasets;
  std::vector<char> buffer(4096);

  for (;;) {
    mntent entry = {};
    if (getmntent_r(mounts, &entry, buffer.data(), buffer.size()) == nullptr) {
      break;
    }

    if (std::strcmp(entry.mnt_type, "zfs") != 0) {
      continue;
    }

    // Snapshots are automounted under .zfs/snapshot when accessed and
    // unmounted when idle. They share the encryption of their dataset, so
    // reporting them would only add rows that come and go.
    std::string dataset = entry.mnt_fsname;
    if (dataset.find('@') != std::string::npos) {
      continue;
    }

    if (!names.empty() && names.count(dataset) == 0) {
      continue;
    }

    datasets.insert(std::move(dataset));
  }

  return datasets;
}

Row genZfsDatasetEncryptionRow(const std::string& dataset,
                               const std::string& encryption) {
  Row r;
  r["name"] = dataset;
  r["uuid"] = "";

  if (encryption.empty()) {
    r["encrypted"] = "0";
    r["encryption_status"] = kEncryptionStatusUndefined;
    r["type"] = "";
  } else if (encryption == "off") {
    // This only covers ZFS native encryption: a pool on encrypted block
    // devices, such as LUKS, has unencrypted datasets on encrypted disks.
    r["encrypted"] = "0";
    r["encryption_status"] = kEncryptionStatusNotEncrypted;
    r["type"] = "";
  } else {
    // The encryption of a dataset is set when it is created and cannot be
    // changed, so it reflects how the data is stored on disk whether or not
    // its key is currently loaded.
    r["encrypted"] = "1";
    r["encryption_status"] = kEncryptionStatusEncrypted;
    r["type"] = "zfs-" + encryption;
  }

  return r;
}

QueryData genZfsEncryptionStatus(const std::set<std::string>& names) {
  std::unique_ptr<std::FILE, decltype(&endmntent)> mounts(
      setmntent(kMountsFile.c_str(), "r"), &endmntent);
  if (mounts == nullptr) {
    VLOG(1) << "Cannot open " << kMountsFile;
    return {};
  }

  auto datasets = getMountedZfsDatasets(mounts.get(), names);
  if (datasets.empty()) {
    return {};
  }

  if (access(kZfsDevice.c_str(), F_OK) != 0) {
    VLOG(1) << "ZFS datasets are mounted but " << kZfsDevice
            << " is not available";
    return {};
  }

  auto api = getLibzfsApi();
  if (api == nullptr) {
    return {};
  }

  // libzfs initializes process wide state in libzfs_init, so queries running
  // concurrently must not use it at the same time.
  static std::mutex libzfs_mutex;
  std::lock_guard<std::mutex> lock(libzfs_mutex);

  std::unique_ptr<void, LibzfsFiniFn> libzfs(api->init(), api->fini);
  if (libzfs == nullptr) {
    VLOG(1) << "Cannot initialize libzfs";
    return {};
  }

  // The property table is set up by libzfs_init.
  auto encryption_prop = api->name_to_prop("encryption");
  if (encryption_prop == kZpropInval) {
    VLOG(1) << "This ZFS version does not support native encryption";
    return {};
  }

  QueryData results;
  for (const auto& dataset : datasets) {
    auto encryption =
        getZfsDatasetProperty(*api, libzfs.get(), dataset, encryption_prop);
    results.push_back(genZfsDatasetEncryptionRow(dataset, encryption));
  }

  return results;
}

} // namespace tables
} // namespace osquery
