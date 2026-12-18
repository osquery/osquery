/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <gtest/gtest_prod.h>

// clang-format off
// Keep it on top of all other includes to fix double include WinSock.h header file
// which is windows specific boost build problem
#include <osquery/remote/http_client.h>
// clang-format on

#include <osquery/core/flags.h>
#include <osquery/remote/requests.h>

namespace osquery {

const std::string kAuthorizationHeader = "Authorization";
const std::string kNodeKeyAuthScheme = "NodeKey";

#if !defined(OSQUERY_USER_AGENT_PREFIX)
#error The build must define OSQUERY_USER_AGENT_PREFIX.
#endif

/// Run-time overridable prefix of the User-Agent used for TLS requests.
DECLARE_string(tls_user_agent);

/**
 * @brief TLS 1.2 cipher suites, in OpenSSL cipher list syntax.
 *
 * ECDHE key exchange with AES-GCM or AES-CCM only. TLS 1.3 cipher suites are
 * configured separately by OpenSSL and are not affected by this list.
 */
const std::string kTLSCiphers =
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-CCM:ECDHE-ECDSA-AES256-CCM8:"
    "ECDHE-ECDSA-AES128-CCM:ECDHE-ECDSA-AES128-CCM8";

/// Path to optional TLS client secret key, used for enrollment/requests.
DECLARE_string(tls_client_key);

/// Path to optional TLS client certificate (PEM), used for
/// enrollment/requests.
DECLARE_string(tls_client_cert);

/// TLS server hostname.
DECLARE_string(tls_hostname);

/**
 * @brief Default TLS key-exchange groups, in OpenSSL groups list syntax.
 *
 * This is OpenSSL's built-in default list without the finite-field (FFDHE)
 * groups. The tuple structure ('/') and key-share markers ('*') are kept, so
 * the hybrid post-quantum group X25519MLKEM768 stays the most preferred and a
 * classical X25519 key share is still sent. The '?' prefix skips a group that
 * the linked OpenSSL does not implement instead of failing.
 */
const std::string kTLSGroups =
    "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1";

/// TLS key-exchange groups offered by the TLS client.
DECLARE_string(tls_groups);

/**
 * @brief HTTP verb selections.
 */
enum HTTPVerb {
  HTTP_POST = 0,
  HTTP_PUT,
};

/**
 * @brief HTTPS (TLS) transport.
 */
class TLSTransport : public Transport {
 public:
  /**
   * @brief Send a simple request to the destination with no parameters
   *
   * @return A status indicating socket, network, or transport success/error.
   * Return code (1) for general connectivity problems, return code (2) for TLS
   * specific errors.
   */
  Status sendRequest() override;

  /**
   * @brief Send a simple request to the destination with parameters
   *
   * @param params A string representing the serialized parameters
   *
   * @return A status indicating socket, network, or transport success/error.
   * Return code (1) for general connectivity problems, return code (2) for TLS
   * specific errors.
   */
  Status sendRequest(const std::string& params, bool compress = false) override;

  /**
   * @brief Class destructor
   */
  virtual ~TLSTransport() = default;

 public:
  TLSTransport();

  /**
   * This returns the restrictive (best practice) set of options.
   * They include a limited cipher suite as well as the potential client
   * certificates.
   *
   * Use these options with a TLS client communicating with osquery-related
   * infrastructure.
   */
  http::Client::Options getInternalOptions();

  /**
   * This returns basic/generial options.
   *
   * Use these options if you are communicating with AWS or generic Internet
   * infrastructure.
   */
  http::Client::Options getOptions();

 private:
  /**
   * @brief Build client options including destination-specific connection
   * state so repeated requests to the same endpoint compare equal.
   */
  http::Client::Options getInternalOptionsForRequest(http::Request& request);

  /// Testing-only, disable peer verification.
  void disableVerifyPeer() {
    verify_peer_ = false;
  }

  /// Set TLS-client authentication options.
  void setClientCertificate(const std::string& certificate_file,
                            const std::string& private_key_file) {
    client_certificate_file_ = certificate_file;
    client_private_key_file_ = private_key_file;
  }

  /// Set TLS server/ca pinning options.
  void setPeerCertificate(const std::string& server_certificate_file) {
    server_certificate_file_ = server_certificate_file;
  }

 private:
  /// Optional TLS client-auth client certificate filename.
  std::string client_certificate_file_;

  /// Optional TLS client-auth client private key filename.
  std::string client_private_key_file_;

  /// Optional TLS server-pinning server certificate/bundle filename.
  std::string server_certificate_file_;

  /// Testing-only, disable peer verification.
  bool verify_peer_{true};

 protected:
  /**
   * @brief Modify a request object with base modifications
   *
   * @param The request object, to be modified
   */
  void decorateRequest(http::Request& r);

 protected:
  /// Storage for the HTTP response object
  http::Response response_;

 private:
  FRIEND_TEST(TLSTransportsTests, test_call);
  FRIEND_TEST(TLSTransportsTests, test_connection_reuse);
  FRIEND_TEST(TLSTransportsTests, test_call_with_params);
  FRIEND_TEST(TLSTransportsTests, test_call_verify_peer);
  FRIEND_TEST(TLSTransportsTests, test_call_server_cert_pinning);
  FRIEND_TEST(TLSTransportsTests, test_call_client_auth);
  FRIEND_TEST(TLSTransportsTests, test_wrong_hostname);
  FRIEND_TEST(TLSTransportsTests, test_gzip_compression_enabled);
  FRIEND_TEST(TLSTransportsTests, test_gzip_compression_disabled);
  FRIEND_TEST(TLSTransportsTests, test_gzip_with_params);
  FRIEND_TEST(TLSTransportsTests, test_node_key_header_set);
  FRIEND_TEST(TLSTransportsTests, test_node_key_header_not_set);

  friend class TLSTransportsTests;
  friend class TestDistributedPlugin;
};
} // namespace osquery
