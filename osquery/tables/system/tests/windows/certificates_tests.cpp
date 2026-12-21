/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/core/flags.h>
#include <osquery/core/system.h>
#include <osquery/core/tables.h>
#include <osquery/database/database.h>
#include <osquery/registry/registry.h>

#include <osquery/tables/system/windows/certificates.h>
#include <osquery/utils/scope_guard.h>

#include <vector>

namespace osquery {

namespace tables {

namespace {

/// The same certificate as kSubjectAltNamesCertificate in
/// tests/posix/openssl_utils_tests.cpp, whose subject alternative names cover
/// each type the table formats. CryptoAPI must give the same string that
/// OpenSSL's GENERAL_NAME_print does there.
const char kSubjectAltNamesCertificate[] = R"(-----BEGIN CERTIFICATE-----
MIICQzCCAeigAwIBAgIUNSj76YTPwRZCnqlsphGIyycEZbcwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQb3NxdWVyeSBTQU4gdGVzdDAgFw0yNjEyMjEwMDQ1MjBaGA8y
MTI2MTEyNzAwNDUyMFowGzEZMBcGA1UEAwwQb3NxdWVyeSBTQU4gdGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABO2+qSBHqe/UPuOZXbRu/mI8qFbR1D/4L5ER
ERMHcET+0zMDJpjhtuOLnpDLYJ4Jw4dwsFj8BG+AmILW43xmRaOjggEGMIIBAjCB
4AYDVR0RBIHYMIHVggtleGFtcGxlLmNvbYINKi5leGFtcGxlLm9yZ4ERYWRtaW5A
ZXhhbXBsZS5jb22GGGh0dHBzOi8vZXhhbXBsZS5jb20vcGF0aIcECgAAB4cQIAEN
uAAAAAAAAAAAAAAAAaQ5MDcxCzAJBgNVBAYTAlVTMRYwFAYDVQQKDA1FeGFtcGxl
LCBJbmMuMRAwDgYDVQQDDAdvc3F1ZXJ5iAMqAwSgIAYKKwYBBAGCNxQCA6ASDBB1
c2VyQGV4YW1wbGUuY29toBAGAyoDBaAJDAd1bmtub3duMB0GA1UdDgQWBBQYcr4y
2NeiRmszVfaqgZAL6uAKPjAKBggqhkjOPQQDAgNJADBGAiEA4vRrh+93OjFHZSzH
NKxT7ff05ND1ZU+s3CMFBvr8ZJMCIQD3TkVaeLxk3SNwTFZqxkLapiAQSM/owlcV
bFjfyl4Glw==
-----END CERTIFICATE-----
)";

const std::string kSubjectAltNamesCertificateNames =
    "DNS:example.com, "
    "DNS:*.example.org, "
    "email:admin@example.com, "
    "URI:https://example.com/path, "
    "IP Address:10.0.0.7, "
    "IP Address:2001:DB8:0:0:0:0:0:1, "
    "DirName:C = US, "
    "O = \"Example, "
    "Inc.\", "
    "CN = osquery, "
    "Registered ID:1.2.3.4, "
    "othername:UPN:user@example.com, "
    "othername:<unsupported>";

} // namespace

class CertificatesTablesTest : public testing::Test {
 protected:
  void SetUp() override {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();
  }
};

TEST_F(CertificatesTablesTest, test_only_store_non_special_case) {
  LPCWSTR input = L"My";
  std::string storeLocation = "CurrentService";
  std::string serviceNameOrUserId, sid, storeName;
  ServiceNameMap cache;

  parseSystemStoreString(
      input, storeLocation, cache, serviceNameOrUserId, sid, storeName);

  EXPECT_EQ(serviceNameOrUserId, "");
  EXPECT_EQ(sid, "");
  EXPECT_EQ(storeName, "Personal");
}

TEST_F(CertificatesTablesTest, test_service) {
  LPCWSTR input = L"RpcSs\\My"; // This service should always exist
  std::string storeLocation = "Services";
  std::string serviceNameOrUserId, sid, storeName;
  ServiceNameMap cache;

  parseSystemStoreString(
      input, storeLocation, cache, serviceNameOrUserId, sid, storeName);

  EXPECT_EQ(serviceNameOrUserId, "RpcSs");
  EXPECT_EQ(sid, kNetworkService);
  EXPECT_EQ(storeName, "Personal");
}

TEST_F(CertificatesTablesTest, test_user_default) {
  LPCWSTR input = L".DEFAULT\\My";
  std::string storeLocation = "Users";
  std::string serviceNameOrUserId, sid, storeName;
  ServiceNameMap cache;

  parseSystemStoreString(
      input, storeLocation, cache, serviceNameOrUserId, sid, storeName);

  EXPECT_EQ(serviceNameOrUserId, ".DEFAULT");
  EXPECT_EQ(sid, kLocalSystem);
  EXPECT_EQ(storeName, "Personal");
}

TEST_F(CertificatesTablesTest, test_user_sid) {
  LPCWSTR input = L"S-1-5-18\\Root";
  std::string storeLocation = "Users";
  std::string serviceNameOrUserId, sid, storeName;
  ServiceNameMap cache;

  parseSystemStoreString(
      input, storeLocation, cache, serviceNameOrUserId, sid, storeName);

  EXPECT_EQ(serviceNameOrUserId, "S-1-5-18");
  EXPECT_EQ(sid, kLocalSystem);
  EXPECT_EQ(storeName, "Trusted Root Certification Authorities");
}

TEST_F(CertificatesTablesTest, test_user_classes) {
  LPCWSTR input =
      L"S-1-5-21-2821152761-3909955410-1545212275-1001_Classes\\Root";
  std::string storeLocation = "Users";
  std::string serviceNameOrUserId, sid, storeName;
  ServiceNameMap cache;

  parseSystemStoreString(
      input, storeLocation, cache, serviceNameOrUserId, sid, storeName);

  EXPECT_EQ(serviceNameOrUserId,
            "S-1-5-21-2821152761-3909955410-1545212275-1001_Classes");
  EXPECT_EQ(sid, "S-1-5-21-2821152761-3909955410-1545212275-1001");
  EXPECT_EQ(storeName, "Trusted Root Certification Authorities");
}

TEST_F(CertificatesTablesTest, test_subject_alt_names) {
  DWORD size = 0;
  ASSERT_TRUE(CryptStringToBinaryA(kSubjectAltNamesCertificate,
                                   0,
                                   CRYPT_STRING_BASE64HEADER,
                                   nullptr,
                                   &size,
                                   nullptr,
                                   nullptr));
  std::vector<BYTE> der(size);
  ASSERT_TRUE(CryptStringToBinaryA(kSubjectAltNamesCertificate,
                                   0,
                                   CRYPT_STRING_BASE64HEADER,
                                   der.data(),
                                   &size,
                                   nullptr,
                                   nullptr));

  auto context =
      CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), size);
  ASSERT_NE(context, nullptr);
  auto const free_context =
      scope_guard::create([context]() { CertFreeCertificateContext(context); });

  EXPECT_EQ(getSubjectAltNames(context->pCertInfo),
            kSubjectAltNamesCertificateNames);
}

} // namespace tables
} // namespace osquery
