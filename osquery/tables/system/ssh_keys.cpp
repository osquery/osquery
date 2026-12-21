/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <set>
#include <string>
#include <vector>

#ifndef WIN32
#include <sys/stat.h>
#endif

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/filesystem/fileops.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/utils/scope_guard.h>
#include <osquery/utils/system/system.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>

#include <boost/algorithm/string.hpp>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

namespace osquery {
namespace tables {

extern const std::string kSSHUserKeysDir = ".ssh";

const std::string kOpenSshHeader = "-----BEGIN OPENSSH PRIVATE KEY-----";
const std::string kOpenSshFooter = "-----END OPENSSH PRIVATE KEY-----";

// The first bytes of an OpenSSH key are |key type|length of cipher name|cipher
// name| so all unencrypted ed25519 keys should start with the value below
// (encoded in base64) This magic string is (hex-ified):
//  6f 70 65 6e 73 73 68 2d 6b 65 79 2d 76 31 00 00 00 00 04 6e 6f 6e 65
// |--------------------------------------------|-----------|----------|
// | o  p  e  n  s  s  h  -  k  e  y  -  v  1 \0|          4| n  o  n e|
const std::string kOpenSshUnencryptedPrefix = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU";

// openssl can't currently parse the new openssh keys
bool isOpenSSHKey(const std::string& keys_content) {
  return boost::starts_with(keys_content, kOpenSshHeader);
}

// `true` if key material sits between the openssh header and footer. A file
// that stops at the header, or that holds only the two markers, carries
// nothing to classify, and one with no footer isn't a whole key either.
bool hasOpenSSHKeyBody(const std::string& keys_content) {
  const auto footer_start =
      keys_content.find(kOpenSshFooter, kOpenSshHeader.size());
  if (footer_start == std::string::npos) {
    return false;
  }
  const auto body_start =
      keys_content.find_first_not_of("\r\n", kOpenSshHeader.size());
  return body_start != std::string::npos && body_start < footer_start;
}

// `true` if the openssh key is encrypted, `false` otherwise. Only call this
// for content hasOpenSSHKeyBody accepted; without a body there are fewer bytes
// than the prefix offset and substr throws.
bool isOpenSSHKeyEncrypted(const std::string& keys_content) {
  const std::string prefix = keys_content.substr(
      kOpenSshHeader.size() + 1, kOpenSshUnencryptedPrefix.size());
  return prefix != kOpenSshUnencryptedPrefix;
}

// parsePrivateKey returns true iff the key is valid.
// Tries to parse the .PEM using openssl. If that fails, it checks
// if it's an openssh key.
bool parsePrivateKey(const std::string& keys_content,
                     int& key_type,
                     std::string& key_group_name,
                     int& key_length,
                     int& key_security_bits,
                     bool& is_encrypted) {
  BIO* bio_stream = BIO_new(BIO_s_mem());
  auto const bio_stream_guard =
      scope_guard::create([bio_stream]() { BIO_free(bio_stream); });
  BIO_write(bio_stream, keys_content.c_str(), keys_content.size());
  if (bio_stream == nullptr) {
    return false;
  }

  // PEM_read_bio_PrivateKey calls passwordCallback
  // if the private key is encrypted. We don't care what the key is;
  // only whether or not it's encrypted.
  auto passwordCallback = [](char*, int, int, void* u) {
    bool* encrypted_ptr = reinterpret_cast<bool*>(u);
    *encrypted_ptr = true;
    return -1; // let openssl know that the passwordCallback failed
  };

  bool encrypted = false;
  auto pkey = PEM_read_bio_PrivateKey(bio_stream,
                                      nullptr,
                                      passwordCallback,
                                      reinterpret_cast<void*>(&encrypted));
  is_encrypted = encrypted;
  auto const pkey_guard =
      scope_guard::create([pkey]() { EVP_PKEY_free(pkey); });

  if (pkey == nullptr) {
    if (encrypted) {
      key_type = EVP_PKEY_NONE;
      return true;
    }
    // A later version of OpenSSL may add support for openssh keys. If so,
    // we can delete this conditional.
    if (isOpenSSHKey(keys_content)) {
      if (!hasOpenSSHKeyBody(keys_content)) {
        // Markers with no key material between them aren't a key, so don't
        // report it.
        return false;
      }
      key_type = EVP_PKEY_NONE;
      is_encrypted = isOpenSSHKeyEncrypted(keys_content);
      return true;
    }
    // if openssl can't parse the key and it doesn't start with the openssh
    // header, it's proabably not a valid key.
    return false;
  }
  key_type = EVP_PKEY_base_id(pkey);
  key_length = EVP_PKEY_bits(pkey);
  key_security_bits = EVP_PKEY_security_bits(pkey);
  // openssl group names are all under 24 chars today, leave some extra room
  char groupname[32];
  size_t gname_len;
  int status;
  status =
      EVP_PKEY_get_group_name(pkey, groupname, sizeof(groupname), &gname_len);
  if (status) {
    key_group_name.assign(groupname, gname_len);
  }
  return true;
}

std::string keyTypeAsString(int key_type) {
  switch (key_type) {
  case EVP_PKEY_RSA:
  case EVP_PKEY_RSA2:
    return "rsa";
  case EVP_PKEY_DSA:
  case EVP_PKEY_DSA1:
  case EVP_PKEY_DSA2:
  case EVP_PKEY_DSA3:
  case EVP_PKEY_DSA4:
    return "dsa";
  case EVP_PKEY_DH:
  case EVP_PKEY_DHX:
    return "dh";
  case EVP_PKEY_EC:
    return "ec";
  case EVP_PKEY_HMAC:
    return "hmac";
  case EVP_PKEY_CMAC:
    return "cmac";
  default:
    return "";
  }
}

void genSSHkeyForFile(const std::string& uid,
                      const std::string& path,
                      QueryData& results,
                      Logger& logger) {
  std::string keys_content;
  auto s = readFile(path, keys_content);
  if (!s.ok()) {
    // Cannot read a specific keys file.
    logger.log(google::GLOG_WARNING, s.getMessage());
    return;
  }
  int key_type;
  std::string key_group_name;
  int key_length = -1;
  int key_security_bits = -1;
  bool encrypted;
  bool parsed = parsePrivateKey(keys_content,
                                key_type,
                                key_group_name,
                                key_length,
                                key_security_bits,
                                encrypted);
  if (parsed) {
    Row r;
    r["pid_with_namespace"] = "0";
    r["uid"] = uid;
    r["path"] = path;
    r["encrypted"] = encrypted ? "1" : "0";
    r["key_type"] = keyTypeAsString(key_type);
    r["key_group_name"] = key_group_name;
    r["key_length"] = INTEGER(key_length);
    r["key_security_bits"] = INTEGER(key_security_bits);
    results.push_back(r);
  }
}

// ssh searches subdirectories of ~/.ssh, following symlinked directories.
// Keep the walk bounded: a directory is descended into only once, by its
// canonical path, and the depth is capped.
const size_t kMaxSshDirDepth = 64;

Status listSshKeyFiles(const boost::filesystem::path& dir,
                       size_t depth,
                       std::set<std::string>& visited,
                       std::vector<std::string>& files) {
  auto status = listFilesInDirectory(dir, files, false);
  if (!status.ok() || depth >= kMaxSshDirDepth) {
    return status;
  }

  std::vector<std::string> subdirs;
  if (!listDirectoriesInDirectory(dir, subdirs, false).ok()) {
    return status;
  }

  for (const auto& subdir : subdirs) {
    boost::system::error_code ec;
    auto canonical = boost::filesystem::canonical(subdir, ec);
    // A link that cannot be resolved, and a directory already reached
    // (directly or through another link), is not descended into again.
    if (ec || !visited.insert(canonical.string()).second) {
      continue;
    }
    listSshKeyFiles(canonical, depth + 1, visited, files);
  }
  return status;
}

void genSSHkeyForHosts(const std::string& uid,
                       const std::string& gid,
                       const std::string& directory,
                       QueryData& results,
                       Logger& logger) {
  // Get list of files in directory
  boost::filesystem::path keys_dir = directory;
  keys_dir /= kSSHUserKeysDir;
  std::vector<std::string> files_list;
  std::set<std::string> visited;
  boost::system::error_code ec;
  auto canonical = boost::filesystem::canonical(keys_dir, ec);
  if (!ec) {
    visited.insert(canonical.string());
  }
  auto status = listSshKeyFiles(keys_dir, 0, visited, files_list);
  if (!status.ok()) {
    return;
  }

  // Go through each file
  for (const auto& kfile : files_list) {
    genSSHkeyForFile(uid, kfile, results, logger);
  }
}

namespace {

// The uid of the owner of a file, or the empty string if it can't be read.
std::string fileOwnerUid(const std::string& path) {
#ifdef WIN32
  WINDOWS_STAT file_stat;
  if (!platformStat(path, &file_stat).ok()) {
    return "";
  }
  return BIGINT(file_stat.uid);
#else
  struct stat file_stat;
  if (::stat(path.c_str(), &file_stat) != 0) {
    return "";
  }
  return BIGINT(file_stat.st_uid);
#endif
}

// The files named by `path = ...` and `path LIKE ...` constraints.
std::set<std::string> keyPathsFromConstraints(const QueryContext& context) {
  auto paths = context.constraints.at("path").getAll(EQUALS);
  context.expandConstraints(
      "path",
      LIKE,
      paths,
      ([](const std::string& pattern, std::set<std::string>& out) {
        std::vector<std::string> patterns;
        auto status =
            resolveFilePattern(pattern, patterns, GLOB_FILES | GLOB_NO_CANON);
        if (status.ok()) {
          out.insert(patterns.begin(), patterns.end());
        }
        return status;
      }));
  return paths;
}

} // namespace

void genSSHkeysForPaths(const std::set<std::string>& paths,
                        QueryData& results,
                        Logger& logger) {
  for (const auto& path : paths) {
    boost::system::error_code ec;
    if (!boost::filesystem::is_regular_file(path, ec)) {
      continue;
    }
    // The path is reported as requested, so that SQLite's re-check of the
    // path constraint matches, and uid is the owner of the key file.
    genSSHkeyForFile(fileOwnerUid(path), path, results, logger);
  }
}

QueryData getUserSshKeysImpl(QueryContext& context, Logger& logger) {
  QueryData results;

  // A path constraint reads those files instead of users' ~/.ssh, so that
  // keys stored elsewhere (e.g. a service's key under /etc or /opt) can be
  // inventoried. Without one, the ~/.ssh of each user from usersFromContext is
  // searched: the users named by a uid constraint, or else only the current
  // user.
  if (context.hasConstraint("path", EQUALS) ||
      context.hasConstraint("path", LIKE)) {
    genSSHkeysForPaths(keyPathsFromConstraints(context), results, logger);
    return results;
  }

  // Iterate over each user
  auto users = usersFromContext(context);
  for (const auto& row : users) {
    auto uid = row.find("uid");
    auto gid = row.find("gid");
    auto directory = row.find("directory");
    if (uid != row.end() && gid != row.end() && directory != row.end()) {
      genSSHkeyForHosts(
          uid->second, gid->second, directory->second, results, logger);
    }
  }

  return results;
}

QueryData getUserSshKeys(QueryContext& context) {
  if (hasNamespaceConstraint(context)) {
    return generateInNamespace(context, "user_ssh_keys", getUserSshKeysImpl);
  } else {
    GLOGLogger logger;
    return getUserSshKeysImpl(context, logger);
  }
}
} // namespace tables
} // namespace osquery
