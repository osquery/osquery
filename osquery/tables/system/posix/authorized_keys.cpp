/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <vector>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>

#include <osquery/tables/system/posix/authorized_keys.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/utils/conversions/join.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/system/system.h>
#include <osquery/worker/ipc/platform_table_container_ipc.h>

namespace osquery {
namespace tables {

const std::vector<std::string> kSSHAuthorizedkeys = {".ssh/authorized_keys",
                                                     ".ssh/authorized_keys2"};
const std::string kKeyRingLabelOptionPrefix = "zos-key-ring-label=";
const std::vector<std::string> kSSHKeyTypes = {
    "ssh-rsa",
    "ssh-dss",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "ssh-xmss@openssh.com"};
const std::string kWhitespace{"\t "};

/**
 * @brief Offsets of the fields on a key line that can name the key type.
 *
 * A line holds either "<key type> <key> [comment]" or "<options> <key type>
 * <key> [comment]", so only its first field and the field after it can name
 * the key type. An option value may be double quoted and contain whitespace,
 * so the end of the options field is not simply the first space on the line.
 * The scan follows sshd's own, in sshkey_advance_past_options(): a backslash
 * escapes a double quote and nothing else, so "\\" is a literal backslash
 * rather than an escape for the quote that may follow it.
 */
std::vector<size_t> KeyTypeOffsets(const std::string& line) {
  std::vector<size_t> offsets{0};

  bool quoted = false;
  size_t offset = 0;
  for (; offset < line.size(); ++offset) {
    if (line[offset] == '\\' && offset + 1 < line.size() &&
        line[offset + 1] == '"') {
      // An escaped double quote does not open or close a quoted value.
      ++offset;
    } else if (line[offset] == '"') {
      quoted = !quoted;
    } else if (!quoted && kWhitespace.find(line[offset]) != std::string::npos) {
      break;
    }
  }

  auto key_type_offset = line.find_first_not_of(kWhitespace, offset);
  if (key_type_offset != std::string::npos) {
    offsets.push_back(key_type_offset);
  }

  return offsets;
}

bool KeyRingLabelOptExists(const std::string& line) {
  for (const auto& option : split(line, ",")) {
    if (option.compare(0,
                       kKeyRingLabelOptionPrefix.size(),
                       kKeyRingLabelOptionPrefix) == 0) {
      return true;
    }
  }

  return false;
}

void GenerateKeyRow(const std::string& line,
                    const std::string& key_type,
                    const std::string& uid,
                    const std::string& keys_file,
                    size_t key_type_pos,
                    QueryData& results) {
  Row r;

  // Check if current line has options before the actual key.
  if (key_type_pos > 0) {
    std::string options = line.substr(0, key_type_pos);
    r["options"] = line.substr(0, options.find_last_not_of(kWhitespace) + 1);
  }

  // Find where the actual key starts.
  size_t key_start_pos =
      line.find_first_not_of(kWhitespace, key_type_pos + key_type.length());
  if (key_start_pos == std::string::npos) {
    return;
  }

  // Extract the key comment.
  size_t key_end_pos = line.find_first_of(kWhitespace, key_start_pos);
  if (key_end_pos != std::string::npos) {
    size_t comment_start_pos = line.find_first_not_of(kWhitespace, key_end_pos);
    if (key_end_pos != std::string::npos) {
      r["comment"] = line.substr(comment_start_pos);
      r["key"] = line.substr(key_start_pos, key_end_pos - key_start_pos);
    }
  } else {
    r["key"] = line.substr(key_start_pos);
  }

  r["algorithm"] = key_type;
  r["key_file"] = keys_file;
  r["uid"] = uid;
  r["pid_with_namespace"] = "0";
  results.push_back(r);
}

void genSSHkeysForUser(const std::string& uid,
                       const std::string& gid,
                       const std::string& directory,
                       QueryData& results,
                       Logger& logger) {
  for (const auto& kfile : kSSHAuthorizedkeys) {
    boost::filesystem::path keys_file = directory;
    keys_file /= kfile;

    std::string keys_content;

    if (!pathExists(keys_file).ok()) {
      // no authorized key file present, keep going
      continue;
    }

    auto file = openUserFile(uid, gid, directory, keys_file);
    auto s = file == nullptr
                 ? Status::failure("Cannot open file for reading: " +
                                   keys_file.string())
                 : readFile(*file, keys_content);
    if (!s.ok()) {
      // Cannot read a specific keys file, sshd goes on with the next one too.
      logger.log(google::GLOG_ERROR, s.getMessage());
      continue;
    }

    // Protocol 1 public key consist of: options, bits, exponent, modulus,
    // comment; Protocol 2 public key consist of: options, keytype,
    // base64-encoded key, comment.
    for (const auto& line : split(keys_content, "\n")) {
      if (!line.empty() && line[0] != '#') {
        bool key_type_found = false;
        for (const auto& key_type_start_pos : KeyTypeOffsets(line)) {
          // Iterate over known key types.
          for (const auto& key_type : kSSHKeyTypes) {
            if (line.compare(key_type_start_pos, key_type.length(), key_type) !=
                0) {
              continue;
            }

            auto key_type_end_pos = key_type_start_pos + key_type.length();
            // Make sure key type is fully matched.
            if (line[key_type_end_pos] != ' ' &&
                line[key_type_end_pos] != '\t') {
              continue;
            }

            GenerateKeyRow(line,
                           key_type,
                           uid,
                           keys_file.string(),
                           key_type_start_pos,
                           results);

            key_type_found = true;
            break;
          }

          if (key_type_found) {
            break;
          }
        }

        // If key type can't be found and options are supplied,
        // Check the existence of the 'zos-key-ring-label' parameter in the
        // options section. If so, only options should be set in current row.
        if (!key_type_found && KeyRingLabelOptExists(line)) {
          Row r = {{"uid", uid},
                   {"options", line},
                   {"key_file", keys_file.string()},
                   {"pid_with_namespace", "0"}};
          results.push_back(r);
        }
      }
    }
  }
}

QueryData getAuthorizedKeysImpl(QueryContext& context, Logger& logger) {
  QueryData results;

  // Iterate over each user
  QueryData users = usersFromContext(context);
  for (const auto& row : users) {
    auto uid = row.find("uid");
    auto gid = row.find("gid");
    auto directory = row.find("directory");
    if (uid != row.end() && gid != row.end() && directory != row.end()) {
      genSSHkeysForUser(
          uid->second, gid->second, directory->second, results, logger);
    }
  }

  return results;
}

QueryData getAuthorizedKeys(QueryContext& context) {
  if (hasNamespaceConstraint(context)) {
    return generateInNamespace(
        context, "authorized_keys", getAuthorizedKeysImpl);
  } else {
    GLOGLogger logger;
    return getAuthorizedKeysImpl(context, logger);
  }
}
} // namespace tables
} // namespace osquery
