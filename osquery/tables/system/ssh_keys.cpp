/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#ifndef WIN32
#include <sys/stat.h>
#endif

#include <osquery/core/core.h>
#include <osquery/core/flags.h>
#include <osquery/core/tables.h>
#include <osquery/filesystem/fileops.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/utils/base64.h>
#include <osquery/utils/scope_guard.h>
#include <osquery/utils/system/system.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>
#include <osquery/worker/logging/glog/glog_logger.h>

#include <boost/algorithm/string.hpp>
#include <boost/filesystem.hpp>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

namespace osquery {

DECLARE_uint64(glob_max_files);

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

namespace {

const std::string kOpenSshMagic{"openssh-key-v1\0", 15};

// Reads the uint32 and string fields of the SSH wire format (RFC 4251,
// section 5), never past the end of the data.
class SshWireReader {
 public:
  explicit SshWireReader(std::string_view data) : data_(data) {}

  bool readUint32(std::uint32_t& value) {
    if (data_.size() < 4) {
      return false;
    }
    value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      value = (value << 8) | static_cast<unsigned char>(data_[i]);
    }
    data_.remove_prefix(4);
    return true;
  }

  bool readString(std::string_view& value) {
    std::uint32_t length = 0;
    if (!readUint32(length) || length > data_.size()) {
      return false;
    }
    value = data_.substr(0, length);
    data_.remove_prefix(length);
    return true;
  }

 private:
  std::string_view data_;
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BignumPtr = std::unique_ptr<BIGNUM, decltype(&BN_free)>;

EvpPkeyPtr noKey() {
  return EvpPkeyPtr(nullptr, EVP_PKEY_free);
}

// A key component stored as an SSH mpint. Key components are positive, so an
// mpint with the sign bit set is rejected.
BignumPtr bignumFromMpint(std::string_view mpint) {
  if (mpint.empty() || (static_cast<unsigned char>(mpint[0]) & 0x80) != 0) {
    return BignumPtr(nullptr, BN_free);
  }
  return BignumPtr(
      BN_bin2bn(reinterpret_cast<const unsigned char*>(mpint.data()),
                static_cast<int>(mpint.size()),
                nullptr),
      BN_free);
}

// Builds a public key of an OpenSSL algorithm from the parameters that
// add_params pushes. OpenSSL rejects parameters it can't import, such as an EC
// point that isn't on the curve, but like the PEM path it doesn't check that
// RSA or DSA parameters make a usable key.
template <typename AddParams>
EvpPkeyPtr publicKeyFromParams(const char* algorithm, AddParams add_params) {
  std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> builder(
      OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
  if (builder == nullptr || !add_params(builder.get())) {
    return noKey();
  }
  std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(
      OSSL_PARAM_BLD_to_param(builder.get()), OSSL_PARAM_free);
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
      EVP_PKEY_CTX_new_from_name(nullptr, algorithm, nullptr),
      EVP_PKEY_CTX_free);
  if (params == nullptr || ctx == nullptr ||
      EVP_PKEY_fromdata_init(ctx.get()) != 1) {
    return noKey();
  }
  EVP_PKEY* pkey = nullptr;
  if (EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params.get()) !=
      1) {
    return noKey();
  }
  return EvpPkeyPtr(pkey, EVP_PKEY_free);
}

// The OpenSSL group of an OpenSSH ECDSA curve identifier (RFC 5656).
const char* ecGroupForCurve(std::string_view curve) {
  if (curve == "nistp256") {
    return "prime256v1";
  }
  if (curve == "nistp384") {
    return "secp384r1";
  }
  if (curve == "nistp521") {
    return "secp521r1";
  }
  return nullptr;
}

// Converts an OpenSSH public key blob (RFC 4253, RFC 5656, RFC 8709 and
// OpenSSH PROTOCOL.u2f) into an OpenSSL public key, or nullptr for key types
// OpenSSL can't represent or a malformed blob. Security key (sk-) types carry
// the same key material as the plain types, followed by fields only the
// authenticator uses.
EvpPkeyPtr publicKeyFromSshBlob(std::string_view blob) {
  SshWireReader reader(blob);
  std::string_view type;
  if (!reader.readString(type)) {
    return noKey();
  }

  if (type == "ssh-rsa") {
    std::string_view e, n;
    if (!reader.readString(e) || !reader.readString(n)) {
      return noKey();
    }
    auto bn_e = bignumFromMpint(e);
    auto bn_n = bignumFromMpint(n);
    if (bn_e == nullptr || bn_n == nullptr) {
      return noKey();
    }
    return publicKeyFromParams("RSA", [&](OSSL_PARAM_BLD* builder) {
      return OSSL_PARAM_BLD_push_BN(
                 builder, OSSL_PKEY_PARAM_RSA_N, bn_n.get()) == 1 &&
             OSSL_PARAM_BLD_push_BN(
                 builder, OSSL_PKEY_PARAM_RSA_E, bn_e.get()) == 1;
    });
  }

  if (type == "ssh-dss") {
    std::string_view p, q, g, y;
    if (!reader.readString(p) || !reader.readString(q) ||
        !reader.readString(g) || !reader.readString(y)) {
      return noKey();
    }
    auto bn_p = bignumFromMpint(p);
    auto bn_q = bignumFromMpint(q);
    auto bn_g = bignumFromMpint(g);
    auto bn_y = bignumFromMpint(y);
    if (bn_p == nullptr || bn_q == nullptr || bn_g == nullptr ||
        bn_y == nullptr) {
      return noKey();
    }
    return publicKeyFromParams("DSA", [&](OSSL_PARAM_BLD* builder) {
      return OSSL_PARAM_BLD_push_BN(
                 builder, OSSL_PKEY_PARAM_FFC_P, bn_p.get()) == 1 &&
             OSSL_PARAM_BLD_push_BN(
                 builder, OSSL_PKEY_PARAM_FFC_Q, bn_q.get()) == 1 &&
             OSSL_PARAM_BLD_push_BN(
                 builder, OSSL_PKEY_PARAM_FFC_G, bn_g.get()) == 1 &&
             OSSL_PARAM_BLD_push_BN(
                 builder, OSSL_PKEY_PARAM_PUB_KEY, bn_y.get()) == 1;
    });
  }

  if (boost::starts_with(type, "ecdsa-sha2-") ||
      boost::starts_with(type, "sk-ecdsa-sha2-")) {
    std::string_view curve, point;
    if (!reader.readString(curve) || !reader.readString(point)) {
      return noKey();
    }
    // The curve is named both in the type and in its own field, and OpenSSH
    // rejects a key where they differ.
    const std::string curve_name(curve);
    if (type != "ecdsa-sha2-" + curve_name &&
        type != "sk-ecdsa-sha2-" + curve_name + "@openssh.com") {
      return noKey();
    }
    auto group = ecGroupForCurve(curve);
    if (group == nullptr) {
      return noKey();
    }
    return publicKeyFromParams("EC", [&](OSSL_PARAM_BLD* builder) {
      return OSSL_PARAM_BLD_push_utf8_string(
                 builder, OSSL_PKEY_PARAM_GROUP_NAME, group, 0) == 1 &&
             OSSL_PARAM_BLD_push_octet_string(builder,
                                              OSSL_PKEY_PARAM_PUB_KEY,
                                              point.data(),
                                              point.size()) == 1;
    });
  }

  if (type == "ssh-ed25519" || type == "sk-ssh-ed25519@openssh.com") {
    std::string_view public_key;
    if (!reader.readString(public_key)) {
      return noKey();
    }
    return EvpPkeyPtr(
        EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519,
            nullptr,
            reinterpret_cast<const unsigned char*>(public_key.data()),
            public_key.size()),
        EVP_PKEY_free);
  }

  return noKey();
}

// The base64 characters decoded from an openssh key. The fields read come
// first and are a few kilobytes even for a 16384-bit RSA key, so the rest of
// the private key isn't decoded.
constexpr std::size_t kOpenSshMaxBase64 = 16384;

bool isBase64Char(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '+' || c == '/' ||
         c == '=';
}

// Reads the unencrypted part of an openssh-key-v1 key (OpenSSH PROTOCOL.key):
// the cipher name, which is "none" for an unencrypted key, and the first
// public key. The public keys are never encrypted, so this works for
// encrypted keys too. False if the content isn't a well-formed key.
bool readOpenSSHPublicKey(const std::string& keys_content,
                          bool& is_encrypted,
                          std::string& public_key) {
  const auto footer_start =
      keys_content.find(kOpenSshFooter, kOpenSshHeader.size());
  if (footer_start == std::string::npos) {
    return false;
  }
  std::string body;
  for (auto i = kOpenSshHeader.size();
       i < footer_start && body.size() < kOpenSshMaxBase64;
       ++i) {
    const auto c = keys_content[i];
    if (std::isspace(static_cast<unsigned char>(c))) {
      continue;
    }
    // Checked here so that a damaged key isn't passed to base64::decode,
    // which logs every string it can't decode.
    if (!isBase64Char(c)) {
      return false;
    }
    body.push_back(c);
  }
  // A cut-off body decodes whole groups of four characters only.
  body.resize(body.size() - body.size() % 4);
  const auto decoded = base64::decode(body);
  std::string_view data(decoded);
  if (data.substr(0, kOpenSshMagic.size()) != kOpenSshMagic) {
    return false;
  }
  data.remove_prefix(kOpenSshMagic.size());

  SshWireReader reader(data);
  std::string_view cipher_name, kdf_name, kdf_options, first_key;
  std::uint32_t key_count = 0;
  if (!reader.readString(cipher_name) || !reader.readString(kdf_name) ||
      !reader.readString(kdf_options) || !reader.readUint32(key_count) ||
      key_count == 0 || !reader.readString(first_key)) {
    return false;
  }
  is_encrypted = cipher_name != "none";
  public_key.assign(first_key);
  return true;
}

// The type, group, size and security bits of a key, as OpenSSL reports them.
void describeKey(EVP_PKEY* pkey,
                 int& key_type,
                 std::string& key_group_name,
                 int& key_length,
                 int& key_security_bits) {
  key_type = EVP_PKEY_base_id(pkey);
  key_length = EVP_PKEY_bits(pkey);
  key_security_bits = EVP_PKEY_security_bits(pkey);
  // openssl group names are all under 24 chars today, leave some extra room
  char groupname[32];
  size_t gname_len;
  if (EVP_PKEY_get_group_name(pkey, groupname, sizeof(groupname), &gname_len)) {
    key_group_name.assign(groupname, gname_len);
  }
}

} // namespace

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
    // OpenSSL doesn't read the openssh key format, so parse it here.
    if (isOpenSSHKey(keys_content)) {
      if (!hasOpenSSHKeyBody(keys_content)) {
        // Markers with no key material between them aren't a key, so don't
        // report it.
        return false;
      }
      key_type = EVP_PKEY_NONE;
      // Only a fallback for keys that can't be read below, which take
      // whether they're encrypted from the cipher name instead.
      is_encrypted = isOpenSSHKeyEncrypted(keys_content);
      // The type and size come from the public key, which is stored
      // unencrypted. A key that can't be read is still reported, without
      // them.
      bool container_encrypted = false;
      std::string public_key;
      if (readOpenSSHPublicKey(keys_content, container_encrypted, public_key)) {
        is_encrypted = container_encrypted;
        auto public_pkey = publicKeyFromSshBlob(public_key);
        if (public_pkey != nullptr) {
          describeKey(public_pkey.get(),
                      key_type,
                      key_group_name,
                      key_length,
                      key_security_bits);
        }
      }
      return true;
    }
    // if openssl can't parse the key and it doesn't start with the openssh
    // header, it's proabably not a valid key.
    return false;
  }
  describeKey(pkey, key_type, key_group_name, key_length, key_security_bits);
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
  case EVP_PKEY_ED25519:
    return "ed25519";
  case EVP_PKEY_ED448:
    return "ed448";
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

namespace {

// ssh follows symlinked directories under ~/.ssh, so this walk does too. It
// stays bounded: a directory is descended into only once, however many links
// lead to it, the depth is capped, and --glob_max_files limits the number of
// entries read, as it does for a recursive glob. An entry counts when it is
// read, so the limit also bounds the memory the walk uses and the number of
// directories it opens.
const size_t kMaxSshDirDepth = 64;

struct SshKeyWalk {
  // Canonical paths of the directories already descended into.
  std::set<std::string> visited;

  // Everything found that is not a directory.
  std::vector<std::string> files;

  // Files and directories read so far, for --glob_max_files.
  size_t entries{0};
  bool truncated{false};

  // Whether another entry may be read.
  bool canRead() {
    if (FLAGS_glob_max_files > 0 && entries >= FLAGS_glob_max_files) {
      truncated = true;
    }
    return !truncated;
  }
};

void listSshKeyFiles(const boost::filesystem::path& dir,
                     size_t depth,
                     SshKeyWalk& walk) {
  // Read the directory's own entries: a name is a name here, never a glob
  // pattern, and hidden entries are listed like any other.
  std::vector<boost::filesystem::path> entries;
  boost::system::error_code ec;
  const boost::filesystem::directory_iterator end;
  for (boost::filesystem::directory_iterator it(dir, ec); !ec && it != end;
       it.increment(ec)) {
#ifndef WIN32
    // Directly in ~/.ssh, hidden entries have never been listed: that level
    // used to be a glob, which does not match them.
    if (depth == 0 && it->path().filename().string().front() == '.') {
      continue;
    }
#endif

    if (!walk.canRead()) {
      break;
    }
    ++walk.entries;
    entries.push_back(it->path());
  }

  // Sorted, so that the rows come in the same order every time. When the limit
  // was reached, which entries were read depends on the directory's order.
  std::sort(entries.begin(), entries.end());

  for (const auto& entry : entries) {
    // A path whose type cannot be read is not descended into.
    boost::system::error_code entry_ec;
    if (!boost::filesystem::is_directory(entry, entry_ec)) {
      walk.files.push_back(entry.string());
      continue;
    }

    if (depth >= kMaxSshDirDepth) {
      continue;
    }

    // The canonical path only identifies the directory. The walk goes on
    // through the entry as it is named, so a key behind a symlinked directory
    // is reported under ~/.ssh, where ssh finds it.
    auto canonical = boost::filesystem::canonical(entry, entry_ec);
    if (entry_ec || !walk.visited.insert(canonical.string()).second) {
      continue;
    }

    // Don't open another directory once the limit is reached. The rest of
    // this directory's entries have been read, so they are still reported.
    if (walk.canRead()) {
      listSshKeyFiles(entry, depth + 1, walk);
    }
  }
}

} // namespace

void genSSHkeyForHosts(const std::string& uid,
                       const std::string& gid,
                       const std::string& directory,
                       QueryData& results,
                       Logger& logger) {
  // Get list of files in directory
  boost::system::error_code ec;
  auto keys_dir = boost::filesystem::canonical(
      boost::filesystem::path(directory) / kSSHUserKeysDir, ec);
  if (ec) {
    return;
  }

  SshKeyWalk walk;
  walk.visited.insert(keys_dir.string());
  listSshKeyFiles(keys_dir, 0, walk);

  if (walk.truncated) {
    LOG(WARNING) << "Listing " << keys_dir.string()
                 << " reached the glob_max_files limit of "
                 << FLAGS_glob_max_files << " entries";
  }

  // Go through each file
  for (const auto& kfile : walk.files) {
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
