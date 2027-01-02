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
MIICbTCCAhOgAwIBAgIUbL/KpwUde4V2EYXhLeiR9Wj3afowCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQb3NxdWVyeSBTQU4gdGVzdDAgFw0yNjEyMjEwMTI3MDNaGA8y
MTI2MTEyNzAxMjcwM1owGzEZMBcGA1UEAwwQb3NxdWVyeSBTQU4gdGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABM8Y1IAROrlJE3PyzlrDrfVpcuY/eFoWPHeQ
0CsaJLBBsESjVD/fgAITbpBbZcqoi6X2kkbdgK+/HQ6Sev2PpdejggExMIIBLTCC
AQoGA1UdEQSCAQEwgf6CC2V4YW1wbGUuY29tgg0qLmV4YW1wbGUub3JngRFhZG1p
bkBleGFtcGxlLmNvbYYYaHR0cHM6Ly9leGFtcGxlLmNvbS9wYXRohwQKAAAHhxAg
AQ24AAAAAAAAAAAAAAABpGIwYDELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUV4YW1w
bGUsIEluYy4xEDAOBgNVBAMMB29zcXVlcnkxETAPBgNVBA0MCFNBTiB0ZXN0MRQw
EgYDVQQUDAsrMSA1NTUgMDEwMIgDKgMEoCAGCisGAQQBgjcUAgOgEgwQdXNlckBl
eGFtcGxlLmNvbaAQBgMqAwWgCQwHdW5rbm93bjAdBgNVHQ4EFgQUE34dvOexFyli
Oe5LVzjXJeCytC4wCgYIKoZIzj0EAwIDSAAwRQIhAKpgR4WFh9riv0cE+YVBvpWe
KpUTNsuiML/L+80nUBTxAiBoocmgdT/76j1w5QJ86JPywiM74CVbozS6SnrGX67F
ew==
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
    "description = SAN test, "
    "telephoneNumber = \"+1 555 0100\", "
    "Registered ID:1.2.3.4, "
    "othername:UPN:user@example.com, "
    "othername:<unsupported>";

/// A certificate whose only subject alternative name, DNS:legacy.example.com,
/// is under the obsolete OID 2.5.29.7 rather than 2.5.29.17.
const char kLegacySubjectAltNamesCertificate[] = R"(-----BEGIN CERTIFICATE-----
MIIBiDCCAS6gAwIBAgIUXl26vYIlWaktGMtycoQ2eKRJS/YwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXb3NxdWVyeSBsZWdhY3kgU0FOIHRlc3QwIBcNMjYxMjIxMDEy
NzAzWhgPMjEyNjExMjcwMTI3MDNaMCIxIDAeBgNVBAMMF29zcXVlcnkgbGVnYWN5
IFNBTiB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEu2ZJq5Br3978hGE8
I/tLdauBf3Ujx5t+nsxaoYFzoiAQPGPajchGt02qc4JAimMdAKAtJTeUV5lkRh52
eN3K86NAMD4wHQYDVR0HBBYwFIISbGVnYWN5LmV4YW1wbGUuY29tMB0GA1UdDgQW
BBQKarsKV3Tt5/sRuQYNNLPFuJ5j7zAKBggqhkjOPQQDAgNIADBFAiAlIxQoccFI
xxQ4T7fa1YDQEOVOQT6VDEfcecJdb+W/iAIhAL/SxMOj99wimtBha+6wapxRdoK8
vJvNYc5oxYFHgYj8
-----END CERTIFICATE-----
)";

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

/// The subject alternative names of a PEM certificate, through CryptoAPI.
static std::string subjectAltNamesOf(const char* pem) {
  DWORD size = 0;
  if (!CryptStringToBinaryA(pem,
                            0,
                            CRYPT_STRING_BASE64HEADER,
                            nullptr,
                            &size,
                            nullptr,
                            nullptr)) {
    return "<cannot decode PEM>";
  }
  std::vector<BYTE> der(size);
  if (!CryptStringToBinaryA(pem,
                            0,
                            CRYPT_STRING_BASE64HEADER,
                            der.data(),
                            &size,
                            nullptr,
                            nullptr)) {
    return "<cannot decode PEM>";
  }

  auto context =
      CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), size);
  if (context == nullptr) {
    return "<cannot parse certificate>";
  }
  auto const free_context =
      scope_guard::create([context]() { CertFreeCertificateContext(context); });
  return getSubjectAltNames(context->pCertInfo);
}

TEST_F(CertificatesTablesTest, test_subject_alt_names) {
  EXPECT_EQ(subjectAltNamesOf(kSubjectAltNamesCertificate),
            kSubjectAltNamesCertificateNames);
}

TEST_F(CertificatesTablesTest, test_legacy_subject_alt_names) {
  EXPECT_EQ(subjectAltNamesOf(kLegacySubjectAltNamesCertificate),
            "DNS:legacy.example.com");
}

TEST_F(CertificatesTablesTest, test_certificate_authority) {
  // DER values of the basic constraints and key usage extensions
  using Der = std::vector<BYTE>;
  const Der kAbsent;
  const Der kMalformed = {0x30, 0x03, 0x01};
  const Der kCa = {0x30, 0x03, 0x01, 0x01, 0xFF};
  const Der kNotCa = {0x30, 0x00};
  const Der kCertSign = {0x03, 0x02, 0x02, 0x04};
  const Der kDigitalSignature = {0x03, 0x02, 0x07, 0x80};

  // OpenSSL's X509_check_ca gives the same answers.
  struct {
    const char* description;
    DWORD version;
    bool selfSigned;
    Der basicConstraints;
    Der keyUsage;
    bool expected;
  } cases[] = {
      {"usual CA", CERT_V3, false, kCa, kCertSign, true},
      {"CA without key usage", CERT_V3, false, kCa, kAbsent, true},
      {"key usage forbids", CERT_V3, false, kCa, kDigitalSignature, false},
      {"malformed key usage", CERT_V3, false, kCa, kMalformed, false},
      {"constraints forbid", CERT_V3, false, kNotCa, kCertSign, false},
      {"malformed constraints", CERT_V3, false, kMalformed, kCertSign, false},
      {"key usage only", CERT_V3, false, kAbsent, kCertSign, true},
      {"v3 with neither", CERT_V3, true, kAbsent, kAbsent, false},
      {"v1 root", CERT_V1, true, kAbsent, kAbsent, true},
      {"v1 not self-signed", CERT_V1, false, kAbsent, kAbsent, false},
  };

  for (auto& item : cases) {
    std::vector<CERT_EXTENSION> extensions;
    auto addExtension = [&extensions](const char* oid, Der& der) {
      if (!der.empty()) {
        extensions.push_back({const_cast<LPSTR>(oid),
                              TRUE,
                              {static_cast<DWORD>(der.size()), der.data()}});
      }
    };
    addExtension(szOID_BASIC_CONSTRAINTS2, item.basicConstraints);
    addExtension(szOID_KEY_USAGE, item.keyUsage);

    BYTE name[] = {0x30, 0x00};
    CERT_INFO certInfo{};
    certInfo.dwVersion = item.version;
    certInfo.Subject = {sizeof(name), name};
    if (item.selfSigned) {
      certInfo.Issuer = certInfo.Subject;
    }
    certInfo.cExtension = static_cast<DWORD>(extensions.size());
    certInfo.rgExtension = extensions.data();
    EXPECT_EQ(isCertificateAuthority(&certInfo), item.expected)
        << item.description;
  }
}

} // namespace tables
} // namespace osquery
