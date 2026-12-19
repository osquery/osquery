/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <chrono>
#include <thread>

#include <osquery/tests/integration/tables/helper.h>

#ifdef __linux__
#include <arpa/inet.h>
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <osquery/utils/scope_guard.h>
#endif

namespace osquery {
namespace table_tests {

class curlCertificate : public testing::Test {
 protected:
  void SetUp() override {
    setUpEnvironment();
  }
};

#ifdef __linux__
TEST_F(curlCertificate, test_connect_timeout) {
  // Fill a loopback listener's accept queue without accepting connections.
  // Linux leaves further TCP connects pending instead of completing them.
  const auto listener = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(listener, 0);
  auto const listener_guard =
      scope_guard::create([listener]() { close(listener); });

  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_EQ(
      bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)),
      0);
  socklen_t length = sizeof(address);
  ASSERT_EQ(
      getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length),
      0);
  ASSERT_EQ(listen(listener, 0), 0);

  const auto filler = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(filler, 0);
  auto const filler_guard = scope_guard::create([filler]() { close(filler); });
  ASSERT_EQ(connect(filler, reinterpret_cast<sockaddr*>(&address), length),
            0);

  const auto probe = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  ASSERT_GE(probe, 0);
  auto const probe_guard = scope_guard::create([probe]() { close(probe); });
  const auto ret =
      connect(probe, reinterpret_cast<sockaddr*>(&address), length);
  if (ret == 0 || errno != EINPROGRESS) {
    GTEST_SKIP() << "Loopback accept queue does not leave connects pending";
  }
  pollfd descriptor{probe, POLLOUT, 0};
  if (poll(&descriptor, 1, 100) != 0) {
    GTEST_SKIP() << "Loopback accept queue does not leave connects pending";
  }

  const auto start = std::chrono::steady_clock::now();
  const auto rows = execute_query(
      "select * from curl_certificate where hostname = '127.0.0.1:" +
      std::to_string(ntohs(address.sin_port)) + "' and timeout = 1");
  const auto elapsed = std::chrono::steady_clock::now() - start;
  EXPECT_TRUE(rows.empty());
  // The margin accommodates loaded runners; an OS-default SYN timeout is
  // much longer than this. No externally routed address is involved.
  EXPECT_GE(elapsed, std::chrono::milliseconds(900));
  EXPECT_LT(elapsed, std::chrono::seconds(5));
}
#endif

TEST_F(curlCertificate, test_sanity) {
  // This test needs a live TLS handshake to www.github.com; retry with
  // backoff to absorb transient runner network failures rather than failing
  // the job (#9276).
  QueryData data;
  for (int attempt = 0; attempt < 3 && data.empty(); ++attempt) {
    if (attempt > 0) {
      std::this_thread::sleep_for(std::chrono::seconds(2 * attempt));
    }
    data = execute_query(
        "select * from curl_certificate where hostname = 'www.github.com'");
  }
  ASSERT_EQ(data.size(), 1ul);
  ValidationMap row_map = {{"hostname", NormalType},
                           {"common_name", NormalType},
                           {"organization", NormalType},
                           {"organization_unit", NormalType},
                           {"serial_number", NormalType},
                           {"issuer_common_name", NormalType},
                           {"issuer_organization", NormalType},
                           {"issuer_organization_unit", NormalType},
                           {"valid_from", NormalType},
                           {"valid_to", NormalType},
                           {"sha256_fingerprint", NormalType},
                           {"sha1_fingerprint", NormalType},
                           {"version", IntType},
                           {"signature_algorithm", NormalType},
                           {"signature", NormalType},
                           {"subject_key_identifier", NormalType},
                           {"authority_key_identifier", NormalType},
                           {"key_usage", NormalType},
                           {"extended_key_usage", NormalType},
                           {"policies", NormalType},
                           {"subject_alternative_names", NormalType},
                           {"issuer_alternative_names", NormalType},
                           {"info_access", NormalType},
                           {"subject_info_access", NormalType},
                           {"policy_mappings", NormalType},
                           {"has_expired", IntType},
                           {"basic_constraint", NormalType},
                           {"name_constraints", NormalType},
                           {"policy_constraints", NormalType},
                           {"pem", NormalType},
                           {"tls_version", NormalType},
                           {"cipher_suite", NormalType},
                           {"cipher_bits", IntType}};
  validate_rows(data, row_map);
}

} // namespace table_tests
} // namespace osquery
