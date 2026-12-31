/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <osquery/tables/system/posix/openssl_utils.h>

#include "../certificate_authority_cases.h"

#include <cstdlib>
#include <ctime>
#include <memory>
#include <string>

namespace osquery {
namespace tables {

namespace {

// These are POSIX TZ strings rather than zoneinfo names on purpose: a name
// like Asia/Kolkata silently falls back to UTC on a host without tzdata,
// which would leave these cases passing without testing anything.
const std::string kZoneUtc{"UTC0"};

/// Asia/Kolkata, UTC+5:30, no daylight saving
const std::string kZoneIndia{"IST-5:30"};

/// America/Los_Angeles, UTC-8 with the current US daylight saving rules
const std::string kZoneLosAngeles{"PST8PDT,M3.2.0,M11.1.0"};

/// Pacific/Kiritimati, UTC+14, the largest offset in use
const std::string kZoneKiritimati{"<+14>-14"};

/// Sets the process time zone for one test case and puts it back after
class ScopedTimeZone final {
 public:
  explicit ScopedTimeZone(const std::string& zone) {
    auto current = getenv("TZ");
    if (current != nullptr) {
      had_previous_ = true;
      previous_ = current;
    }

    setenv("TZ", zone.c_str(), 1);
    tzset();
  }

  ~ScopedTimeZone() {
    if (had_previous_) {
      setenv("TZ", previous_.c_str(), 1);
    } else {
      unsetenv("TZ");
    }

    tzset();
  }

 private:
  std::string previous_;
  bool had_previous_{false};
};

using UniqueX509 = std::unique_ptr<X509, decltype(&X509_free)>;

/// A certificate carrying nothing but the two validity fields, given as
/// ASN.1 UTCTime or GeneralizedTime strings
UniqueX509 certificateWithValidity(const std::string& not_before,
                                   const std::string& not_after) {
  UniqueX509 cert(X509_new(), X509_free);
  if (cert == nullptr) {
    return cert;
  }

  auto not_before_field = X509_getm_notBefore(cert.get());
  auto not_after_field = X509_getm_notAfter(cert.get());
  if (not_before_field == nullptr || not_after_field == nullptr) {
    return UniqueX509(nullptr, X509_free);
  }

  if (ASN1_TIME_set_string(not_before_field, not_before.c_str()) != 1 ||
      ASN1_TIME_set_string(not_after_field, not_after.c_str()) != 1) {
    return UniqueX509(nullptr, X509_free);
  }

  return cert;
}

/// A certificate whose subject alternative names cover each type the
/// certificates table formats: two DNS names, an email address, a URI, IPv4 and
/// IPv6 addresses, a directory name with description and
/// telephoneNumber attributes and values that need quoting, a registered ID, a
/// UPN and an otherName OpenSSL doesn't decode.
/// tests/windows/certificates_tests.cpp uses the same certificate and expects
/// the same string from CryptoAPI.
const std::string kSubjectAltNamesCertificate = R"(-----BEGIN CERTIFICATE-----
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
const std::string kLegacySubjectAltNamesCertificate =
    R"(-----BEGIN CERTIFICATE-----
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

class OpensslUtilsTests : public testing::Test {};

// 2030-01-01T00:00:00Z and 2030-07-01T00:00:00Z
TEST_F(OpensslUtilsTests, certificate_validity_is_utc) {
  const std::string kZoneList[] = {
      kZoneUtc, kZoneIndia, kZoneLosAngeles, kZoneKiritimati};

  for (const auto& zone : kZoneList) {
    ScopedTimeZone scoped_time_zone(zone);

    auto cert = certificateWithValidity("300101000000Z", "300701000000Z");
    ASSERT_NE(cert, nullptr);

    auto opt_not_valid_before = getCertificateNotValidBefore(cert.get());
    ASSERT_TRUE(opt_not_valid_before.has_value()) << "zone: " << zone;
    EXPECT_EQ(opt_not_valid_before.value(), 1893456000) << "zone: " << zone;

    auto opt_not_valid_after = getCertificateNotValidAfter(cert.get());
    ASSERT_TRUE(opt_not_valid_after.has_value()) << "zone: " << zone;
    EXPECT_EQ(opt_not_valid_after.value(), 1909094400) << "zone: " << zone;
  }
}

// 2030-11-03T09:30:00Z falls in the local hour that America/Los_Angeles
// repeats when daylight saving ends, so reading it as local time is
// ambiguous
TEST_F(OpensslUtilsTests, certificate_validity_across_a_dst_transition) {
  ScopedTimeZone scoped_time_zone(kZoneLosAngeles);

  auto cert = certificateWithValidity("301103083000Z", "301103093000Z");
  ASSERT_NE(cert, nullptr);

  auto opt_not_valid_before = getCertificateNotValidBefore(cert.get());
  ASSERT_TRUE(opt_not_valid_before.has_value());
  EXPECT_EQ(opt_not_valid_before.value(), 1919925000);

  auto opt_not_valid_after = getCertificateNotValidAfter(cert.get());
  ASSERT_TRUE(opt_not_valid_after.has_value());
  EXPECT_EQ(opt_not_valid_after.value(), 1919928600);
}

// UTCTime carries a two-digit year that pivots at 50, so 49 is 2049 and 50
// is 1950. This pair pins that boundary down and checks that a value before
// the epoch stays negative.
TEST_F(OpensslUtilsTests, certificate_validity_utctime_year_pivot) {
  ScopedTimeZone scoped_time_zone(kZoneIndia);

  auto cert = certificateWithValidity("491231235959Z", "500101000000Z");
  ASSERT_NE(cert, nullptr);

  // 2049-12-31T23:59:59Z, one second below the GeneralizedTime case below
  auto opt_not_valid_before = getCertificateNotValidBefore(cert.get());
  ASSERT_TRUE(opt_not_valid_before.has_value());
  EXPECT_EQ(opt_not_valid_before.value(), 2524607999);

  // 1950-01-01T00:00:00Z
  auto opt_not_valid_after = getCertificateNotValidAfter(cert.get());
  ASSERT_TRUE(opt_not_valid_after.has_value());
  EXPECT_EQ(opt_not_valid_after.value(), -631152000);
}

// GeneralizedTime, which certificates use from 2050 on
TEST_F(OpensslUtilsTests, certificate_validity_generalized_time) {
  ScopedTimeZone scoped_time_zone(kZoneIndia);

  auto cert = certificateWithValidity("20500101000000Z", "20600101000000Z");
  ASSERT_NE(cert, nullptr);

  auto opt_not_valid_before = getCertificateNotValidBefore(cert.get());
  ASSERT_TRUE(opt_not_valid_before.has_value());
  EXPECT_EQ(opt_not_valid_before.value(), 2524608000);

  auto opt_not_valid_after = getCertificateNotValidAfter(cert.get());
  ASSERT_TRUE(opt_not_valid_after.has_value());
  EXPECT_EQ(opt_not_valid_after.value(), 2840140800);
}

TEST_F(OpensslUtilsTests, certificate_subject_alt_names) {
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(
      BIO_new_mem_buf(kSubjectAltNamesCertificate.data(),
                      static_cast<int>(kSubjectAltNamesCertificate.size())),
      BIO_free);
  ASSERT_NE(bio, nullptr);
  UniqueX509 cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr),
                  X509_free);
  ASSERT_NE(cert, nullptr);

  EXPECT_EQ(getCertificateSubjectAltNames(cert.get()).value_or(""),
            kSubjectAltNamesCertificateNames);
}

TEST_F(OpensslUtilsTests, certificate_legacy_subject_alt_names) {
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(
      BIO_new_mem_buf(
          kLegacySubjectAltNamesCertificate.data(),
          static_cast<int>(kLegacySubjectAltNamesCertificate.size())),
      BIO_free);
  ASSERT_NE(bio, nullptr);
  UniqueX509 cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr),
                  X509_free);
  ASSERT_NE(cert, nullptr);

  EXPECT_EQ(getCertificateSubjectAltNames(cert.get()).value_or(""),
            "DNS:legacy.example.com");
}

TEST_F(OpensslUtilsTests, certificate_authority) {
  for (const auto& item : kCertificateAuthorityCases) {
    SCOPED_TRACE(item.description);
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(item.pem, -1),
                                                  BIO_free);
    ASSERT_NE(bio, nullptr);
    UniqueX509 cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr),
                    X509_free);
    ASSERT_NE(cert, nullptr);

    bool is_ca{};
    bool is_self_signed{};
    getCertificateAttributes(cert.get(), is_ca, is_self_signed);
    EXPECT_EQ(is_ca, item.is_ca);
  }
}

TEST_F(OpensslUtilsTests, certificate_without_subject_alt_names) {
  auto cert = certificateWithValidity("300101000000Z", "300701000000Z");
  ASSERT_NE(cert, nullptr);
  EXPECT_FALSE(getCertificateSubjectAltNames(cert.get()).has_value());
}

} // namespace tables
} // namespace osquery
