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

  length_ = static_cast<size_t>(EVP_MD_get_size(md));

  // A provider can refuse an algorithm, such as MD5 when only a FIPS provider
  // is allowed. That leaves this hash without a context, so it produces an
  // empty digest, rather than throwing into callers that run under SQLite or
  // an event publisher thread and don't catch.
  auto* ctx = EVP_MD_CTX_new();
  if (ctx == nullptr || EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
    VLOG(1) << "Failed to initialize a hash context for "
            << EVP_MD_get0_name(md);
    EVP_MD_CTX_free(ctx);
    ctx = nullptr;
  }

  ctx_ = ctx;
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
  if (ctx_ == nullptr) {
    return;
  }

  // A digest of only part of the input would look valid, so a failed update
  // drops the context and the digest comes out empty instead.
  if (EVP_DigestUpdate(digestContext(ctx_), buffer, size) != 1) {
    VLOG(1) << "Failed to update a hash";
    EVP_MD_CTX_free(digestContext(ctx_));
    ctx_ = nullptr;
  }
}

std::string Hash::digest() {
  std::vector<unsigned char> hash;
  hash.assign(length_, '\0');

  // An empty digest means the hash failed: no digest is ever empty.
  if (ctx_ == nullptr) {
    return "";
  }

  unsigned int digest_length = 0;
  if (EVP_DigestFinal_ex(digestContext(ctx_), hash.data(), &digest_length) !=
      1) {
    VLOG(1) << "Failed to finalize a hash";
    EVP_MD_CTX_free(digestContext(ctx_));
    ctx_ = nullptr;
    return "";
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
  // Construct only the digests the caller asked for.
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

  if (mask & HASH_TYPE_MD5) {
    mh.md5 = hashes.at(HASH_TYPE_MD5).digest();
  }
  if (mask & HASH_TYPE_SHA1) {
    mh.sha1 = hashes.at(HASH_TYPE_SHA1).digest();
  }
  if (mask & HASH_TYPE_SHA256) {
    mh.sha256 = hashes.at(HASH_TYPE_SHA256).digest();
  }

  // The mask names the digests that were produced. One the provider refused is
  // left empty and out of the mask, and the others are still reported.
  mh.mask = (mh.md5.empty() ? 0 : HASH_TYPE_MD5) |
            (mh.sha1.empty() ? 0 : HASH_TYPE_SHA1) |
            (mh.sha256.empty() ? 0 : HASH_TYPE_SHA256);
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
