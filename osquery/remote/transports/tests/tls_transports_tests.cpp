/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// clang-format off
// Keep it on top of all other includes to fix double include WinSock.h header file
// which is windows specific boost build problem
#include "osquery/remote/transports/tls.h"
// clang-format on

#include <thread>

#include <gtest/gtest.h>

#include <osquery/core/system.h>
#include <osquery/logger/logger.h>
#include <osquery/registry/registry_factory.h>
#include <osquery/utils/info/platform_type.h>

#include "osquery/remote/requests.h"
#include "osquery/remote/serializers/json.h"

#include "osquery/config/tests/test_utils.h"
#include "osquery/remote/tests/test_utils.h"
#include "osquery/tests/test_util.h"

namespace osquery {

DECLARE_string(tls_server_certs);
DECLARE_bool(tls_accept_gzip);
DECLARE_bool(tls_session_reuse);
DECLARE_bool(tls_allow_cross_origin_redirects);
DECLARE_bool(tls_follow_redirects);

class TLSTransportsTests : public testing::Test {
 public:
  std::string getTLSError(const Status& status) {
    auto error = "Could not complete TLSRequest (" +
                 std::to_string(status.getCode()) + "): " + status.what();
    return error;
  }

  bool nameError(const Status& status) {
    std::string name_error =
        "Request error: The format of the specified network name is invalid.";
    if (status.getMessage() == name_error) {
      return true;
    }

    return false;
  }

  void SetUp() override {
    platformSetup();
    registryAndPluginInit();
    initDatabasePluginForTesting();
  }

  void startServer(const std::string& server_cert = {},
                   bool verify_client_cert = false,
                   bool require_gzip = false) {
    ASSERT_TRUE(
        TLSServerRunner::start(server_cert, verify_client_cert, require_gzip));
    port_ = TLSServerRunner::port();

    certs_ = FLAGS_tls_server_certs;
    FLAGS_tls_server_certs = "";
  }

  void TearDown() override {
    TLSServerRunner::stop();
    FLAGS_tls_server_certs = certs_;
  }

  /// POST a JSON body to a path on the test server.
  Status postToServer(const std::string& path) {
    auto t = std::make_shared<TLSTransport>();
    t->disableVerifyPeer();
    Request<TLSTransport, JSONSerializer> r("https://localhost:" + port_ + path,
                                            t);
    JSON params;
    params.addCopy("foo", "bar");
    return r.call(params);
  }

  /// GET a path on the test server.
  Status getFromServer(const std::string& path) {
    auto t = std::make_shared<TLSTransport>();
    t->disableVerifyPeer();
    Request<TLSTransport, JSONSerializer> r("https://localhost:" + port_ + path,
                                            t);
    return r.call();
  }

  /// Count the requests the test server recorded for a command.
  size_t countServerRequests(const std::string& command) {
    auto t = std::make_shared<TLSTransport>();
    t->disableVerifyPeer();
    Request<TLSTransport, JSONSerializer> r(
        "https://localhost:" + port_ + "/test_read_requests", t);

    JSON requests;
    auto status = r.call(JSON());
    if (status.ok()) {
      status = r.getResponse(requests);
    }
    EXPECT_TRUE(status.ok()) << getTLSError(status);
    if (!status.ok() || !requests.doc().IsArray()) {
      return 0;
    }

    size_t count = 0;
    for (const auto& request : requests.doc().GetArray()) {
      if (request.HasMember("command") && request["command"].IsString() &&
          command == request["command"].GetString()) {
        ++count;
      }
    }
    return count;
  }

 protected:
  std::string port_;
  std::string certs_;
};

TEST_F(TLSTransportsTests, test_server_startup_failure_and_retry) {
  ASSERT_FALSE(TLSServerRunner::start(
      (getTestConfigDirectory() / "missing-server-certificate.pem").string()));
  EXPECT_TRUE(TLSServerRunner::port().empty());

  ASSERT_TRUE(TLSServerRunner::start());
  auto port = TLSServerRunner::port();
  ASSERT_FALSE(port.empty());
  EXPECT_GT(std::stoul(port), 0U);
  EXPECT_LE(std::stoul(port), 65535U);
  ASSERT_TRUE(TLSServerRunner::start());
  EXPECT_EQ(TLSServerRunner::port(), port);

  TLSServerRunner::stop();
  EXPECT_TRUE(TLSServerRunner::port().empty());
  TLSServerRunner::stop();
}

TEST_F(TLSTransportsTests, test_call) {
  startServer();

  // Create a transport and use a testing-only 'disableVerifyPeer' call.
  // This allows our client to complete TLS without verifying the fake
  // commonName or fake CA used by the testing server.
  auto t = std::make_shared<TLSTransport>();
  t->disableVerifyPeer();

  // Create a request using a TLSTransport and JSONSerializer.
  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r(url, t);

  // Use the 'call' method on the request without any input parameters.
  // This will use a GET for the URI given in the Request constructor.
  Status status;
  ASSERT_NO_THROW(status = r.call());
  ASSERT_TRUE(status.ok()) << getTLSError(status);

  JSON recv;
  status = r.getResponse(recv);
  EXPECT_TRUE(status.ok());
}

TEST_F(TLSTransportsTests, test_connection_reuse) {
  startServer();

  auto original_session_reuse = FLAGS_tls_session_reuse;
  FLAGS_tls_session_reuse = true;

  auto transport = std::make_shared<TLSTransport>();
  transport->disableVerifyPeer();

  auto url = "https://localhost:" + port_ + "/test_connection_id";

  JSON first_response;
  {
    Request<TLSTransport, JSONSerializer> request(url, transport);
    Status status;
    ASSERT_NO_THROW(status = request.call());
    ASSERT_TRUE(status.ok()) << getTLSError(status);
    ASSERT_TRUE(request.getResponse(first_response).ok());
  }

  JSON second_response;
  {
    Request<TLSTransport, JSONSerializer> request(url, transport);
    Status status;
    ASSERT_NO_THROW(status = request.call());
    ASSERT_TRUE(status.ok()) << getTLSError(status);
    ASSERT_TRUE(request.getResponse(second_response).ok());
  }

  ASSERT_TRUE(first_response.doc().HasMember("client_port"));
  ASSERT_TRUE(second_response.doc().HasMember("client_port"));
  EXPECT_EQ(first_response.doc()["client_port"].GetInt(),
            second_response.doc()["client_port"].GetInt());

  FLAGS_tls_session_reuse = original_session_reuse;
}

TEST_F(TLSTransportsTests, test_call_with_params) {
  startServer();

  // Again, use a fake server/CA/commonName certificate.
  auto t = std::make_shared<TLSTransport>();
  t->disableVerifyPeer();

  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r(url, t);

  // This time we'll construct a request parameter.
  JSON params;
  params.addCopy("foo", "bar");

  // The call with a set of a params will push this "JSONSerializer"-serialized
  // data into the body of the request and issue a POST to the URI.
  Status status;
  ASSERT_NO_THROW(status = r.call(params));
  ASSERT_TRUE(status.ok()) << getTLSError(status);

  JSON recv;
  status = r.getResponse(recv);
  ASSERT_TRUE(status.ok());

  std::string json_expected, json_received;
  params.toString(json_expected);
  recv.toString(json_received);
  EXPECT_EQ(params.doc(), recv.doc())
      << "Expected: " << json_expected << "\nReceived: " << json_received;
}

TEST_F(TLSTransportsTests, test_call_verify_peer) {
  startServer();

  // Create a default request without a transport that accepts invalid peers.
  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r(url);

  // The status/call will fail TLS negotiation because our client is trying
  // to verify the fake server, CA, commonName.
  Status status;
  ASSERT_NO_THROW(status = r.call());
  ASSERT_FALSE(status.ok());

  if (isPlatform(PlatformType::TYPE_WINDOWS)) {
    if (!nameError(status)) {
      EXPECT_EQ(status.getMessage(),
                "Request error: certificate verify failed");
    }
  } else {
    EXPECT_EQ(status.getMessage(), "Request error: certificate verify failed");
  }
}

TEST_F(TLSTransportsTests, test_tls12_cipher_suites) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  ASSERT_NE(ctx, nullptr);
  ASSERT_EQ(SSL_CTX_set_cipher_list(ctx, kTLSCiphers.c_str()), 1);

  std::vector<std::string> tls12_suites;
  auto* ciphers = SSL_CTX_get_ciphers(ctx);
  for (int i = 0; i < sk_SSL_CIPHER_num(ciphers); ++i) {
    const auto* cipher = sk_SSL_CIPHER_value(ciphers, i);
    // TLS 1.3 suites are configured separately and always present.
    if (std::string(SSL_CIPHER_get_version(cipher)) != "TLSv1.3") {
      tls12_suites.push_back(SSL_CIPHER_standard_name(cipher));
    }
  }
  SSL_CTX_free(ctx);

  // ECDHE key exchange with AES-GCM or AES-CCM only.
  std::vector<std::string> expected_suites = {
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
      "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
      "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
      "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
      "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
  };
  EXPECT_EQ(tls12_suites, expected_suites);
}

TEST_F(TLSTransportsTests, test_invalid_cipher_list_fails) {
  startServer();

  // TLSTransport always passes kTLSCiphers, so drive http::Client directly:
  // a cipher list with no matching suite must fail the request with a clear
  // error, instead of silently connecting with TLS 1.3 only.
  http::Client::Options options;
  options.remote_hostname("localhost");
  options.remote_port(port_);
  options.ssl_connection(true);
  options.openssl_ciphers("NO-SUCH-CIPHER");
  // Bound the test if the local server stops answering: production uses 16s.
  options.timeout(16);

  http::Client client(options);
  http::Request request("https://localhost:" + port_);
  try {
    client.get(request);
    FAIL() << "Expected an invalid cipher list to fail the request";
  } catch (const std::exception& e) {
    EXPECT_NE(std::string(e.what()).find("Invalid TLS cipher list"),
              std::string::npos)
        << e.what();
  }
}

TEST_F(TLSTransportsTests, test_call_server_cert_pinning) {
  startServer();

  // Require verification but include the server's certificate that includes
  // an unknown signing CA and wrong commonName.
  auto t = std::make_shared<TLSTransport>();
  t->setPeerCertificate(
      (getTestConfigDirectory() / "test_server_ca.pem").string());

  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r1(url, t);

  Status status;
  ASSERT_NO_THROW(status = r1.call());
  ASSERT_TRUE(status.ok()) << getTLSError(status);

  // Now try with a path that is not a filename.
  t = std::make_shared<TLSTransport>();
  t->setPeerCertificate(getTestConfigDirectory().string());
  Request<TLSTransport, JSONSerializer> r2(url, t);

  ASSERT_NO_THROW(status = r2.call());
  EXPECT_FALSE(status.ok());
}

TEST_F(TLSTransportsTests, test_call_client_auth) {
  startServer({}, true);

  auto t = std::make_shared<TLSTransport>();
  t->setPeerCertificate(
      (getTestConfigDirectory() / "test_server_ca.pem").string());
  t->setClientCertificate(
      (getTestConfigDirectory() / "test_client.pem").string(),
      (getTestConfigDirectory() / "test_client.key").string());

  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r(url, t);

  Status status;
  ASSERT_NO_THROW(status = r.call());
  EXPECT_TRUE(status.ok()) << getTLSError(status);
}

TEST_F(TLSTransportsTests, test_wrong_hostname) {
  startServer(
      (getTestConfigDirectory() / "test_server_wrong_hostname.pem").string(),
      true);

  auto t = std::make_shared<TLSTransport>();
  t->setPeerCertificate(
      (getTestConfigDirectory() / "test_server_ca.pem").string());
  t->setClientCertificate(
      (getTestConfigDirectory() / "test_client.pem").string(),
      (getTestConfigDirectory() / "test_client.key").string());

  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r(url, t);

  Status status;
  ASSERT_NO_THROW(status = r.call());
  EXPECT_FALSE(status.ok());
}

TEST_F(TLSTransportsTests, test_gzip_compression_enabled) {
  // Start server with gzip required to verify client actually sends the header
  startServer({}, false, true);

  // Save original flag value
  bool original_gzip_flag = FLAGS_tls_accept_gzip;
  FLAGS_tls_accept_gzip = true;

  auto t = std::make_shared<TLSTransport>();
  t->disableVerifyPeer();

  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r(url, t);

  // Make a GET request - the server should compress the response
  Status status;
  ASSERT_NO_THROW(status = r.call());
  ASSERT_TRUE(status.ok()) << getTLSError(status);

  // Verify the response was received and properly decompressed
  JSON recv;
  status = r.getResponse(recv);
  ASSERT_TRUE(status.ok());

  // Verify we got valid JSON (would fail if decompression didn't work)
  std::string json_received;
  recv.toString(json_received);
  EXPECT_FALSE(json_received.empty());

  // Restore original flag value
  FLAGS_tls_accept_gzip = original_gzip_flag;
}

TEST_F(TLSTransportsTests, test_gzip_with_params) {
  // Start server with gzip required to verify client actually sends the header
  startServer({}, false, true);

  // Save original flag value
  bool original_gzip_flag = FLAGS_tls_accept_gzip;
  FLAGS_tls_accept_gzip = true;

  auto t = std::make_shared<TLSTransport>();
  t->disableVerifyPeer();

  auto url = "https://localhost:" + port_;
  Request<TLSTransport, JSONSerializer> r(url, t);

  JSON params;
  params.addCopy("test_key", "test_value");

  // Make a POST request with params - verify gzip works with POST too
  Status status;
  ASSERT_NO_THROW(status = r.call(params));
  ASSERT_TRUE(status.ok()) << getTLSError(status);

  JSON recv;
  status = r.getResponse(recv);
  ASSERT_TRUE(status.ok());

  // Verify we got valid JSON back
  std::string json_received;
  recv.toString(json_received);
  EXPECT_FALSE(json_received.empty());

  // Restore original flag value
  FLAGS_tls_accept_gzip = original_gzip_flag;
}

TEST_F(TLSTransportsTests, test_node_key_header_set) {
  auto t = std::make_shared<TLSTransport>();
  t->setSerializer(std::make_shared<JSONSerializer>());
  t->setOption("node_key", std::string("test_node_secret"));

  http::Request r("https://localhost");
  t->decorateRequest(r);

  EXPECT_EQ(std::string(r[kAuthorizationHeader]),
            kNodeKeyAuthScheme + " " + std::string("test_node_secret"));
}

TEST_F(TLSTransportsTests, test_node_key_header_not_set) {
  auto t = std::make_shared<TLSTransport>();
  t->setSerializer(std::make_shared<JSONSerializer>());

  http::Request r("https://localhost");
  t->decorateRequest(r);

  EXPECT_TRUE(std::string(r[kAuthorizationHeader]).empty());
}

TEST_F(TLSTransportsTests, test_redirect_same_origin_followed) {
  startServer();

  Status status = postToServer("/redirect_same_origin");
  EXPECT_TRUE(status.ok()) << getTLSError(status);
  EXPECT_EQ(countServerRequests("redirect_same_origin"), 1U);
}

TEST_F(TLSTransportsTests, test_redirect_cross_origin_refused) {
  startServer();

  // The redirect points at the same server via a different host name, which
  // is a different origin.
  Status status = postToServer("/redirect_cross_origin");
  ASSERT_FALSE(status.ok());
  EXPECT_NE(status.getMessage().find("cross-origin"), std::string::npos)
      << status.getMessage();

  // A refused redirect must not be retried, which would re-send the request.
  EXPECT_EQ(countServerRequests("redirect_cross_origin"), 1U);
}

TEST_F(TLSTransportsTests, test_redirect_cross_origin_allowed_by_flag) {
  startServer();

  auto original_flag = FLAGS_tls_allow_cross_origin_redirects;
  FLAGS_tls_allow_cross_origin_redirects = true;

  Status status = postToServer("/redirect_cross_origin");
  EXPECT_TRUE(status.ok()) << getTLSError(status);
  EXPECT_EQ(countServerRequests("redirect_cross_origin"), 1U);

  FLAGS_tls_allow_cross_origin_redirects = original_flag;
}

TEST_F(TLSTransportsTests, test_redirect_off_https_refused) {
  startServer();

  // Leaving HTTPS is refused even when cross-origin redirects are allowed.
  auto original_flag = FLAGS_tls_allow_cross_origin_redirects;
  FLAGS_tls_allow_cross_origin_redirects = true;

  for (const auto& path : {"/redirect_to_http", "/redirect_to_ftp"}) {
    Status status = postToServer(path);
    ASSERT_FALSE(status.ok()) << path;
    EXPECT_NE(status.getMessage().find("refusing to leave HTTPS"),
              std::string::npos)
        << status.getMessage();

    // A refused redirect must not be retried, which would re-send the request.
    EXPECT_EQ(countServerRequests(std::string(path).substr(1)), 1U) << path;
  }

  FLAGS_tls_allow_cross_origin_redirects = original_flag;
}

TEST_F(TLSTransportsTests, test_redirect_invalid_location_refused) {
  startServer();

  // The Location has a port too large to parse, which must be refused like
  // any other invalid Location rather than escaping as a parse exception.
  Status status = postToServer("/redirect_bad_port");
  ASSERT_FALSE(status.ok());
  EXPECT_NE(status.getMessage().find("Invalid redirect Location"),
            std::string::npos)
      << status.getMessage();

  // A refused redirect must not be retried, which would re-send the request.
  EXPECT_EQ(countServerRequests("redirect_bad_port"), 1U);
}

// With redirects disabled, the redirect response itself, whose body is empty,
// must not be taken as the server's response.
TEST_F(TLSTransportsTests, test_redirect_not_followed_fails) {
  startServer();
  const auto original_flag = FLAGS_tls_follow_redirects;
  FLAGS_tls_follow_redirects = false;

  Status status = postToServer("/redirect_same_origin");
  ASSERT_FALSE(status.ok());
  EXPECT_NE(status.getMessage().find("Redirect not followed"),
            std::string::npos)
      << status.getMessage();
  EXPECT_EQ(countServerRequests("redirect_same_origin"), 1U);

  status = getFromServer("/redirect_same_origin");
  ASSERT_FALSE(status.ok());
  EXPECT_NE(status.getMessage().find("Redirect not followed"),
            std::string::npos)
      << status.getMessage();

  FLAGS_tls_follow_redirects = original_flag;
}

} // namespace osquery
