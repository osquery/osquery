/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>
#include <vector>

#include <gtest/gtest.h>

#include <boost/filesystem.hpp>

#include <openssl/evp.h>

#include <osquery/filesystem/filesystem.h>
#include <osquery/hashing/hashing.h>
#include <osquery/utils/scope_guard.h>

namespace fs = boost::filesystem;

namespace osquery {

namespace {
const std::string kHelloString("HELLO");
const std::string kHelloMD5Digest("eb61eead90e3b899c6bcbe27ac581660");
const std::string kHelloSHA1Digest("c65f99f8c5376adadddc46d5cbcf5762f9e55eb7");
const std::string kHelloSHA256Digest(
    "3733cd977ff8eb18b987357e22ced99f46097f31ecb239e878ae63760e83e4d5");

const std::string kBigFileMD5Digest("084501528afd809d30a8f07a691f056e");
const std::string kBigFileSHA1Digest(
    "44a193df97af0838df8daeba544603ea0cde0ea3");
const std::string kBigFileSHA256Digest(
    "75a37fc9d92b7ba8db16d63732f5a6d805d6d11c6f935f1a90400120a9cee09e");
} // namespace

class HashingFilesystemTests : public testing::Test {
 protected:
  fs::path test_working_dir_;

  void SetUp() override {
    initializeFilesystemAPILocale();

    test_working_dir_ = fs::temp_directory_path() /
                        fs::unique_path("osquery.test_working_dir.%%%%.%%%%");
    fs::create_directories(test_working_dir_);
  }

  void TearDown() override {
    fs::remove_all(test_working_dir_);
  }
};

TEST_F(HashingFilesystemTests, test_multi_hashing_file_small) {
  auto file_path = test_working_dir_ / "hashing_file.txt";

  std::ofstream test_file(file_path.string());

  test_file.write(kHelloString.c_str(), kHelloString.length());
  test_file.close();

  const auto mask = HASH_TYPE_MD5 | HASH_TYPE_SHA1 | HASH_TYPE_SHA256;
  const auto hashes = hashMultiFromFile(mask, file_path.string());

  EXPECT_EQ(hashes.md5, kHelloMD5Digest);
  EXPECT_EQ(hashes.sha1, kHelloSHA1Digest);
  EXPECT_EQ(hashes.sha256, kHelloSHA256Digest);

  EXPECT_EQ(hashFromFile(HASH_TYPE_MD5, file_path.string()), kHelloMD5Digest);
  EXPECT_EQ(hashFromFile(HASH_TYPE_SHA1, file_path.string()), kHelloSHA1Digest);
  EXPECT_EQ(hashFromFile(HASH_TYPE_SHA256, file_path.string()),
            kHelloSHA256Digest);
}

TEST_F(HashingFilesystemTests, test_multi_hashing_file_big) {
  auto file_path = test_working_dir_ / "hashing_file.bin";

  std::ofstream test_file(file_path.string(), std::ofstream::binary);

  // Prepare a 4KB block to use to create a 10MB file with known content
  std::vector<int> values(1024);
  std::fill(values.begin(), values.end(), 0xDEADBEEF);

  for (int i = 0; i < 2560; ++i) {
    test_file.write(reinterpret_cast<const char*>(values.data()),
                    values.size() * sizeof(int));
  }

  test_file.close();

  const auto mask = HASH_TYPE_MD5 | HASH_TYPE_SHA1 | HASH_TYPE_SHA256;
  const auto hashes = hashMultiFromFile(mask, file_path.string());

  EXPECT_EQ(hashes.md5, kBigFileMD5Digest);
  EXPECT_EQ(hashes.sha1, kBigFileSHA1Digest);
  EXPECT_EQ(hashes.sha256, kBigFileSHA256Digest);

  EXPECT_EQ(hashFromFile(HASH_TYPE_MD5, file_path.string()), kBigFileMD5Digest);
  EXPECT_EQ(hashFromFile(HASH_TYPE_SHA1, file_path.string()),
            kBigFileSHA1Digest);
  EXPECT_EQ(hashFromFile(HASH_TYPE_SHA256, file_path.string()),
            kBigFileSHA256Digest);
}

TEST(HashingTests, test_hashing_md5) {
  Hash hash(HASH_TYPE_MD5);
  hash.update(kHelloString.c_str(), kHelloString.length());

  auto digest = hash.digest();
  EXPECT_EQ(digest, kHelloMD5Digest);

  digest = hashFromBuffer(
      HASH_TYPE_MD5, kHelloString.c_str(), kHelloString.length());
  EXPECT_EQ(digest, kHelloMD5Digest);
}

TEST(HashingTests, test_hashing_sha1) {
  Hash hash(HASH_TYPE_SHA1);
  hash.update(kHelloString.c_str(), kHelloString.length());

  auto digest = hash.digest();
  EXPECT_EQ(digest, kHelloSHA1Digest);

  digest = hashFromBuffer(
      HASH_TYPE_SHA1, kHelloString.c_str(), kHelloString.length());
  EXPECT_EQ(digest, kHelloSHA1Digest);
}

TEST(HashingTests, test_hashing_sha256) {
  Hash hash(HASH_TYPE_SHA256);
  hash.update(kHelloString.c_str(), kHelloString.length());

  auto digest = hash.digest();
  EXPECT_EQ(digest, kHelloSHA256Digest);

  digest = hashFromBuffer(
      HASH_TYPE_SHA256, kHelloString.c_str(), kHelloString.length());
  EXPECT_EQ(digest, kHelloSHA256Digest);
}

// OpenSSL refuses an update after the digest is finalized, which is a real
// update failure: the hash must then come out empty, not as a digest of part of
// the input.
TEST(HashingTests, test_failed_update_gives_empty_digest) {
  Hash hash(HASH_TYPE_SHA256);
  hash.update(kHelloString.c_str(), kHelloString.length());
  EXPECT_EQ(hash.digest(), kHelloSHA256Digest);

  hash.update(kHelloString.c_str(), kHelloString.length());
  EXPECT_TRUE(hash.digest().empty());
}

// With the FIPS property required and no FIPS provider loaded, OpenSSL refuses
// every algorithm, as a FIPS-only policy refuses MD5. Hashing then fails
// without throwing, and reports no digests.
TEST_F(HashingFilesystemTests, test_unavailable_algorithms) {
  auto file_path = test_working_dir_ / "hashing_file.txt";
  {
    std::ofstream test_file(file_path.string());
    test_file.write(kHelloString.c_str(), kHelloString.length());
  }

  ASSERT_EQ(EVP_default_properties_enable_fips(nullptr, 1), 1);
  {
    const auto restore = scope_guard::create(
        []() { EVP_default_properties_enable_fips(nullptr, 0); });

    std::string digest;
    EXPECT_NO_THROW(digest = hashFromBuffer(HASH_TYPE_MD5,
                                            kHelloString.c_str(),
                                            kHelloString.length()));
    EXPECT_TRUE(digest.empty());

    const int all = HASH_TYPE_MD5 | HASH_TYPE_SHA1 | HASH_TYPE_SHA256;
    MultiHashes hashes;
    EXPECT_NO_THROW(hashes = hashMultiFromFile(all, file_path.string()));
    EXPECT_EQ(hashes.mask, 0);
    EXPECT_TRUE(hashes.md5.empty());
    EXPECT_TRUE(hashes.sha1.empty());
    EXPECT_TRUE(hashes.sha256.empty());
  }

  // Once the property is cleared, the algorithms are available again.
  EXPECT_EQ(hashFromFile(HASH_TYPE_SHA256, file_path.string()),
            kHelloSHA256Digest);
}

} // namespace osquery
