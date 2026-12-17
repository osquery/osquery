/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>

#include <openssl/evp.h>

#include <osquery/filesystem/filesystem.h>
#include <osquery/hashing/hashing.h>
#include <osquery/logger/logger.h>
#include <osquery/utils/base64.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/utils/status/status.h>

namespace osquery {

namespace {

const EVP_MD* digestAlgorithm(HashType algorithm) {
  switch (algorithm) {
  case HASH_TYPE_MD5:
    return EVP_md5();
  case HASH_TYPE_SHA1:
    return EVP_sha1();
  case HASH_TYPE_SHA256:
    return EVP_sha256();
  }
  return nullptr;
}

EVP_MD_CTX* digestContext(void* ctx) {
  return static_cast<EVP_MD_CTX*>(ctx);
}

} // namespace

Hash::~Hash() {
  EVP_MD_CTX_free(digestContext(ctx_));
}

Hash::Hash(HashType algorithm)
    : Hash::Hash(algorithm, HASH_ENCODING_TYPE_HEX) {}

Hash::Hash(HashType algorithm, HashEncodingType encoding)
    : algorithm_(algorithm), encoding_(encoding) {
  const auto* md = digestAlgorithm(algorithm_);
  if (md == nullptr) {
    throw std::domain_error("Unknown hash function");
  }

  auto* ctx = EVP_MD_CTX_new();
  if (ctx == nullptr || EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
    EVP_MD_CTX_free(ctx);
    throw std::runtime_error("Failed to initialize hash context");
  }

  ctx_ = ctx;
  length_ = static_cast<size_t>(EVP_MD_get_size(md));
}

Hash::Hash(Hash&& other) noexcept
    : algorithm_(other.algorithm_),
      encoding_(other.encoding_),
      ctx_(std::exchange(other.ctx_, nullptr)),
      length_(other.length_) {}

Hash& Hash::operator=(Hash&& other) noexcept {
  if (this != &other) {
    EVP_MD_CTX_free(digestContext(ctx_));
    algorithm_ = other.algorithm_;
    encoding_ = other.encoding_;
    ctx_ = std::exchange(other.ctx_, nullptr);
    length_ = other.length_;
  }

  return *this;
}

void Hash::update(const void* buffer, size_t size) {
  EVP_DigestUpdate(digestContext(ctx_), buffer, size);
}

std::string Hash::digest() {
  std::vector<unsigned char> hash;
  hash.assign(length_, '\0');

  unsigned int digest_length = 0;
  if (EVP_DigestFinal_ex(digestContext(ctx_), hash.data(), &digest_length) !=
      1) {
    throw std::runtime_error("Failed to finalize hash");
  }

  if (encoding_ == HASH_ENCODING_TYPE_HEX) {
    std::stringstream digest;
    for (size_t i = 0; i < length_; i++) {
      digest << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    }
    return digest.str();
  } else if (encoding_ == HASH_ENCODING_TYPE_BASE64) {
    std::stringstream digest;
    for (size_t i = 0; i < length_; i++) {
      digest << hash[i];
    }
    return base64::encode(digest.str());
  }

  return "";
}

std::string hashFromBuffer(HashType hash_type,
                           const void* buffer,
                           size_t size) {
  Hash hash(hash_type);
  hash.update(buffer, size);
  return hash.digest();
}

MultiHashes hashMultiFromFile(int mask, const std::string& path) {
  // Construct only the digests the caller asked for: an algorithm missing
  // from the provider must not break the others.
  std::map<HashType, Hash> hashes;
  for (auto hash_type : {HASH_TYPE_MD5, HASH_TYPE_SHA1, HASH_TYPE_SHA256}) {
    if (mask & hash_type) {
      hashes.emplace(hash_type, Hash{hash_type});
    }
  }

  auto status = readFile(path,
                         ([&hashes](std::string_view buffer) {
                           for (auto& hash : hashes) {
                             hash.second.update(buffer.data(), buffer.size());
                           }
                         }),
                         false);

  if (!status.ok()) {
    VLOG(1) << "Failed to hash " << path << ": " << status.getMessage();
    return {};
  }

  MultiHashes mh = {};

  mh.mask = mask;
  if (mask & HASH_TYPE_MD5) {
    mh.md5 = hashes.at(HASH_TYPE_MD5).digest();
  }
  if (mask & HASH_TYPE_SHA1) {
    mh.sha1 = hashes.at(HASH_TYPE_SHA1).digest();
  }
  if (mask & HASH_TYPE_SHA256) {
    mh.sha256 = hashes.at(HASH_TYPE_SHA256).digest();
  }
  return mh;
}

std::string hashFromFile(HashType hash_type, const std::string& path) {
  auto hashes = hashMultiFromFile(hash_type, path);
  if (hash_type == HASH_TYPE_MD5) {
    return hashes.md5;
  } else if (hash_type == HASH_TYPE_SHA1) {
    return hashes.sha1;
  } else {
    return hashes.sha256;
  }
}
} // namespace osquery
