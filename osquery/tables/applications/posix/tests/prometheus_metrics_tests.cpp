/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// clang-format off
// Keep it on top of all other includes, as prometheus_metrics.cpp does.
#include <osquery/remote/http_client.h>
#include <osquery/remote/transports/tls.h>
// clang-format on

#include <fstream>
#include <string>

#include <boost/filesystem.hpp>

#include <gflags/gflags.h>
#include <gtest/gtest.h>

#include <osquery/tables/applications/posix/prometheus_metrics.h>

namespace osquery {
namespace tables {

inline bool comparePMRow(Row& row1, Row& row2) {
  return (row1[kColTargetName] + row1[kColMetric]) <
         (row2[kColTargetName] + row2[kColMetric]);
}

void validate(std::map<std::string, PrometheusResponseData>& scrapeResults,
              QueryData& expected) {
  QueryData got;
  parseScrapeResults(scrapeResults, got);

  ASSERT_EQ(got.size(), expected.size());

  // sort rows
  std::sort(got.begin(), got.end(), comparePMRow);
  std::sort(expected.begin(), expected.end(), comparePMRow);

  for (size_t i = 0; i < got.size(); i++) {
    EXPECT_TRUE(expected[i][kColTargetName] == got[i][kColTargetName]);
    EXPECT_TRUE(expected[i][kColMetric] == got[i][kColMetric]);
    EXPECT_TRUE(expected[i][kColValue] == got[i][kColValue]);
    EXPECT_TRUE(expected[i][kColTimeStamp] == got[i][kColTimeStamp]);
  }
}

class PrometheusMetricsTest : public ::testing::Test {};

/// Restores the TLS transport flags that the scrape options tests change.
class PrometheusScrapeOptionsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    saved_proxy_hostname_ = FLAGS_proxy_hostname;
    saved_client_cert_ = FLAGS_tls_client_cert;
    saved_client_key_ = FLAGS_tls_client_key;

    FLAGS_proxy_hostname = "";
    FLAGS_tls_client_cert = "";
    FLAGS_tls_client_key = "";
  }

  void TearDown() override {
    FLAGS_proxy_hostname = saved_proxy_hostname_;
    FLAGS_tls_client_cert = saved_client_cert_;
    FLAGS_tls_client_key = saved_client_key_;
  }

 private:
  std::string saved_proxy_hostname_;
  std::string saved_client_cert_;
  std::string saved_client_key_;
};

TEST_F(PrometheusScrapeOptionsTest, proxy_hostname_is_not_used) {
  auto without_proxy = getScrapeOptions(1);

  // A scrape target such as http://localhost:9100/metrics cannot be reached
  // through the proxy that serves the fleet server, so the flag must not
  // change where scrape requests are sent.
  FLAGS_proxy_hostname = "proxy.example.com:3128";
  auto with_proxy = getScrapeOptions(1);

  EXPECT_TRUE(with_proxy == without_proxy);

  // The fleet transport's own options do carry the proxy.
  auto transport_options = TLSTransport().getInternalOptions();
  FLAGS_proxy_hostname = "";
  auto transport_options_without_proxy = TLSTransport().getInternalOptions();
  EXPECT_FALSE(transport_options == transport_options_without_proxy);
}

TEST_F(PrometheusScrapeOptionsTest, client_certificate_is_not_presented) {
  auto without_client_cert = getScrapeOptions(1);

  // The transport only uses a client certificate and key that it can read.
  auto directory = boost::filesystem::temp_directory_path() /
                   boost::filesystem::unique_path(
                       "osquery.prometheus_scrape_options.%%%%%%%%");
  ASSERT_TRUE(boost::filesystem::create_directories(directory));
  auto client_cert = (directory / "client.crt").string();
  auto client_key = (directory / "client.key").string();
  std::ofstream(client_cert) << "certificate";
  std::ofstream(client_key) << "key";

  FLAGS_tls_client_cert = client_cert;
  FLAGS_tls_client_key = client_key;
  auto with_client_cert = getScrapeOptions(1);

  // The fleet transport's own options do carry the client certificate.
  auto transport_options = TLSTransport().getInternalOptions();
  FLAGS_tls_client_cert = "";
  FLAGS_tls_client_key = "";
  auto transport_options_without_cert = TLSTransport().getInternalOptions();

  boost::filesystem::remove_all(directory);

  EXPECT_TRUE(with_client_cert == without_client_cert);
  EXPECT_FALSE(transport_options == transport_options_without_cert);
}

TEST_F(PrometheusScrapeOptionsTest, tls_hardening_matches_the_transport) {
  // With no proxy and no client certificate, the scrape options differ from
  // the fleet transport's only in the connection settings set here.
  auto expected = TLSTransport().getInternalOptions();
  expected.keep_alive(false).accept_gzip(false).timeout(5);

  auto scrape_options = getScrapeOptions(5);
  EXPECT_TRUE(scrape_options == expected);

  // They are not the bare client options used before the redirect hardening.
  http::Client::Options bare_options;
  bare_options.follow_redirects(true).timeout(5);
  EXPECT_FALSE(scrape_options == bare_options);
}

TEST_F(PrometheusScrapeOptionsTest, timeout_is_applied) {
  auto one_second = getScrapeOptions(1);
  auto ten_seconds = getScrapeOptions(10);
  EXPECT_FALSE(one_second == ten_seconds);
}

TEST_F(PrometheusMetricsTest, no_targets) {
  std::map<std::string, PrometheusResponseData> sr;

  QueryData expected;

  validate(sr, expected);
}

TEST_F(PrometheusMetricsTest, happy_path_0_metrics) {
  // Initialize stubbed scrape results.
  std::chrono::milliseconds now(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()));

  PrometheusResponseData r0 = PrometheusResponseData{"", now};
  std::map<std::string, PrometheusResponseData> sr = {{"example1.com", r0}};

  // Initialize expected output.
  QueryData expected;

  validate(sr, expected);
}

TEST_F(PrometheusMetricsTest, happy_path_1_metric) {
  // Initialize stubbed scrape results.
  std::chrono::milliseconds now(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()));
  PrometheusResponseData r0 = PrometheusResponseData{
      "# some comment\nprocess_virtual_memory_bytes 1.3934592e+07", now};
  std::map<std::string, PrometheusResponseData> sr = {{"example1.com", r0}};

  // Initialize expected output.
  QueryData expected = {
      {{kColTargetName, "example1.com"},
       {kColMetric, "process_virtual_memory_bytes"},
       {kColValue, "1.3934592e+07"},
       {kColTimeStamp, std::to_string(now.count())}},
  };

  validate(sr, expected);
}

TEST_F(PrometheusMetricsTest, happy_path_extra_spaces_lines) {
  // Initialize stubbed scrape results.
  std::chrono::milliseconds now(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()));
  PrometheusResponseData r0 = PrometheusResponseData{
      "# some comment\n\nprocess_virtual_memory_bytes   1.3934592e+07  ", now};
  std::map<std::string, PrometheusResponseData> sr = {{"example1.com", r0}};

  // Initialize expected output.
  QueryData expected = {
      {{kColTargetName, "example1.com"},
       {kColMetric, "process_virtual_memory_bytes"},
       {kColValue, "1.3934592e+07"},
       {kColTimeStamp, std::to_string(now.count())}},
  };

  validate(sr, expected);
}

TEST_F(PrometheusMetricsTest, happy_path_10_metrics_1_target) {
  // Initialize stubbed scrape results.
  std::chrono::milliseconds now(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()));
  std::string nowStr(std::to_string(now.count()));

  PrometheusResponseData r0 = PrometheusResponseData{
      "# HELP node_vmstat_unevictable_pgs_stranded /proc/vmstat information "
      "field unevictable_pgs_stranded.\n# TYPE "
      "node_vmstat_unevictable_pgs_stranded "
      "untyped\nnode_vmstat_unevictable_pgs_stranded 0\n# HELP "
      "node_vmstat_workingset_activate /proc/vmstat information field "
      "workingset_activate.\n# TYPE node_vmstat_workingset_activate "
      "untyped\nnode_vmstat_workingset_activate 0\n# HELP "
      "node_vmstat_workingset_nodereclaim /proc/vmstat information field "
      "workingset_nodereclaim.\n# TYPE node_vmstat_workingset_nodereclaim "
      "untyped\nnode_vmstat_workingset_nodereclaim 0\n# HELP "
      "node_vmstat_workingset_refault /proc/vmstat information field "
      "workingset_refault.\n# TYPE node_vmstat_workingset_refault "
      "untyped\nnode_vmstat_workingset_refault 0\n# HELP "
      "process_cpu_seconds_total Total user and system CPU time spent in "
      "seconds.\n# TYPE process_cpu_seconds_total "
      "counter\nprocess_cpu_seconds_total 0.25\n# HELP process_max_fds Maximum "
      "number of open file descriptors.\n# TYPE process_max_fds "
      "gauge\nprocess_max_fds 1.048576e+06\n# HELP process_open_fds Number of "
      "open file descriptors.\n# TYPE process_open_fds gauge\nprocess_open_fds "
      "7\n# HELP process_resident_memory_bytes Resident memory size in "
      "bytes.\n# TYPE process_resident_memory_bytes "
      "gauge\nprocess_resident_memory_bytes 1.0170368e+07\n# HELP "
      "process_start_time_seconds Start time of the process since unix epoch "
      "in seconds.\n# TYPE process_start_time_seconds "
      "gauge\nprocess_start_time_seconds 1.48475733855e+09\n# HELP "
      "process_virtual_memory_bytes Virtual memory size in bytes.\n# TYPE "
      "process_virtual_memory_bytes gauge\nprocess_virtual_memory_bytes "
      "1.3934592e+07\n",
      now,
  };
  std::map<std::string, PrometheusResponseData> sr = {{"example1.com", r0}};

  // Initialize expected output.
  QueryData expected = {
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_unevictable_pgs_stranded"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_workingset_activate"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_workingset_nodereclaim"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_workingset_refault"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_cpu_seconds_total"},
          {kColValue, "0.25"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_max_fds"},
          {kColValue, "1.048576e+06"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_open_fds"},
          {kColValue, "7"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_resident_memory_bytes"},
          {kColValue, "1.0170368e+07"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_start_time_seconds"},
          {kColValue, "1.48475733855e+09"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_virtual_memory_bytes"},
          {kColValue, "1.3934592e+07"},
          {kColTimeStamp, nowStr},
      },
  };

  validate(sr, expected);
}

TEST_F(PrometheusMetricsTest, happy_path_10_metrics_2_targets) {
  // Initialize stubbed scrape results.
  std::chrono::milliseconds now(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()));

  std::string nowStr(std::to_string(now.count()));

  PrometheusResponseData r0 = PrometheusResponseData{
      "# HELP node_vmstat_unevictable_pgs_stranded /proc/vmstat information "
      "field unevictable_pgs_stranded.\n# TYPE "
      "node_vmstat_unevictable_pgs_stranded "
      "untyped\nnode_vmstat_unevictable_pgs_stranded 0\n# HELP "
      "node_vmstat_workingset_activate /proc/vmstat information field "
      "workingset_activate.\n# TYPE node_vmstat_workingset_activate "
      "untyped\nnode_vmstat_workingset_activate 0\n# HELP "
      "node_vmstat_workingset_nodereclaim /proc/vmstat information field "
      "workingset_nodereclaim.\n# TYPE node_vmstat_workingset_nodereclaim "
      "untyped\nnode_vmstat_workingset_nodereclaim 0\n# HELP "
      "node_vmstat_workingset_refault /proc/vmstat information field "
      "workingset_refault.\n# TYPE node_vmstat_workingset_refault "
      "untyped\nnode_vmstat_workingset_refault 0\n# HELP "
      "process_cpu_seconds_total Total user and system CPU time spent in "
      "seconds.\n# TYPE process_cpu_seconds_total "
      "counter\nprocess_cpu_seconds_total 0.25\n# HELP process_max_fds Maximum "
      "number of open file descriptors.\n# TYPE process_max_fds "
      "gauge\nprocess_max_fds 1.048576e+06\n# HELP process_open_fds Number of "
      "open file descriptors.\n# TYPE process_open_fds gauge\nprocess_open_fds "
      "7\n# HELP process_resident_memory_bytes Resident memory size in "
      "bytes.\n# TYPE process_resident_memory_bytes "
      "gauge\nprocess_resident_memory_bytes 1.0170368e+07\n# HELP "
      "process_start_time_seconds Start time of the process since unix epoch "
      "in seconds.\n# TYPE process_start_time_seconds "
      "gauge\nprocess_start_time_seconds 1.48475733855e+09\n# HELP "
      "process_virtual_memory_bytes Virtual memory size in bytes.\n# TYPE "
      "process_virtual_memory_bytes gauge\nprocess_virtual_memory_bytes "
      "1.3934592e+07\n",
      now,
  };
  PrometheusResponseData r1 = PrometheusResponseData{
      "# HELP node_vmstat_unevictable_pgs_stranded /proc/vmstat information "
      "field unevictable_pgs_stranded.\n# TYPE "
      "node_vmstat_unevictable_pgs_stranded "
      "untyped\nnode_vmstat_unevictable_pgs_stranded2 0\n# HELP "
      "node_vmstat_workingset_activate /proc/vmstat information field "
      "workingset_activate.\n# TYPE node_vmstat_workingset_activate "
      "untyped\nnode_vmstat_workingset_activate2 0\n# HELP "
      "node_vmstat_workingset_nodereclaim /proc/vmstat information field "
      "workingset_nodereclaim.\n# TYPE node_vmstat_workingset_nodereclaim "
      "untyped\nnode_vmstat_workingset_nodereclaim2 0\n# HELP "
      "node_vmstat_workingset_refault /proc/vmstat information field "
      "workingset_refault.\n# TYPE node_vmstat_workingset_refault "
      "untyped\nnode_vmstat_workingset_refault2 0\n# HELP "
      "process_cpu_seconds_total Total user and system CPU time spent in "
      "seconds.\n# TYPE process_cpu_seconds_total "
      "counter\nprocess_cpu_seconds_total2 0.25\n# HELP process_max_fds "
      "Maximum "
      "number of open file descriptors.\n# TYPE process_max_fds "
      "gauge\nprocess_max_fds2 1.048576e+06\n# HELP process_open_fds Number of "
      "open file descriptors.\n# TYPE process_open_fds "
      "gauge\nprocess_open_fds2 "
      "7\n# HELP process_resident_memory_bytes Resident memory size in "
      "bytes.\n# TYPE process_resident_memory_bytes "
      "gauge\nprocess_resident_memory_bytes2 1.0170368e+07\n# HELP "
      "process_start_time_seconds Start time of the process since unix epoch "
      "in seconds.\n# TYPE process_start_time_seconds "
      "gauge\nprocess_start_time_seconds2 1.48475733855e+09\n# HELP "
      "process_virtual_memory_bytes Virtual memory size in bytes.\n# TYPE "
      "process_virtual_memory_bytes gauge\nprocess_virtual_memory_bytes2 "
      "1.3934592e+07\n",
      now,
  };
  std::map<std::string, PrometheusResponseData> sr = {{"example1.com", r0},
                                                      {"example2.com", r1}};

  // Initialize expected output.
  QueryData expected = {
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_unevictable_pgs_stranded"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_workingset_activate"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_workingset_nodereclaim"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "node_vmstat_workingset_refault"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_cpu_seconds_total"},
          {kColValue, "0.25"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_max_fds"},
          {kColValue, "1.048576e+06"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_open_fds"},
          {kColValue, "7"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_resident_memory_bytes"},
          {kColValue, "1.0170368e+07"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_start_time_seconds"},
          {kColValue, "1.48475733855e+09"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example1.com"},
          {kColMetric, "process_virtual_memory_bytes"},
          {kColValue, "1.3934592e+07"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "node_vmstat_unevictable_pgs_stranded2"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "node_vmstat_workingset_activate2"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "node_vmstat_workingset_nodereclaim2"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "node_vmstat_workingset_refault2"},
          {kColValue, "0"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "process_cpu_seconds_total2"},
          {kColValue, "0.25"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "process_max_fds2"},
          {kColValue, "1.048576e+06"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "process_open_fds2"},
          {kColValue, "7"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "process_resident_memory_bytes2"},
          {kColValue, "1.0170368e+07"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "process_start_time_seconds2"},
          {kColValue, "1.48475733855e+09"},
          {kColTimeStamp, nowStr},
      },
      {
          {kColTargetName, "example2.com"},
          {kColMetric, "process_virtual_memory_bytes2"},
          {kColValue, "1.3934592e+07"},
          {kColTimeStamp, nowStr},
      },
  };

  validate(sr, expected);
}

TEST_F(PrometheusMetricsTest, malformed_config_non_object_section) {
  const std::string config = R"({"prometheus_targets": "malformed"})";
  auto doc = JSON::newObject();
  ASSERT_TRUE(doc.fromString(config).ok());

  std::map<std::string, PrometheusResponseData> sr;
  size_t timeout = 0;

  parsePrometheusTargetsConfig(doc, sr, timeout);

  EXPECT_TRUE(sr.empty());
  EXPECT_EQ(timeout, 1U);
}

TEST_F(PrometheusMetricsTest, malformed_config_non_array_urls) {
  const std::string config =
      R"({"prometheus_targets": {"urls": "not-an-array"}})";
  auto doc = JSON::newObject();
  ASSERT_TRUE(doc.fromString(config).ok());

  std::map<std::string, PrometheusResponseData> sr;
  size_t timeout = 0;

  parsePrometheusTargetsConfig(doc, sr, timeout);

  EXPECT_TRUE(sr.empty());
  EXPECT_EQ(timeout, 1U);
}

TEST_F(PrometheusMetricsTest, malformed_config_skips_non_string_urls) {
  const std::string config =
      R"({"prometheus_targets": {"urls": ["http://valid", 42]}})";
  auto doc = JSON::newObject();
  ASSERT_TRUE(doc.fromString(config).ok());

  std::map<std::string, PrometheusResponseData> sr;
  size_t timeout = 0;

  parsePrometheusTargetsConfig(doc, sr, timeout);

  EXPECT_EQ(sr.size(), 1U);
  EXPECT_NE(sr.find("http://valid"), sr.end());
  EXPECT_EQ(timeout, 1U);
}

TEST_F(PrometheusMetricsTest, malformed_config_non_integer_timeout) {
  const std::string config =
      R"({"prometheus_targets": {"urls": ["http://valid"], "timeout": "10"}})";
  auto doc = JSON::newObject();
  ASSERT_TRUE(doc.fromString(config).ok());

  std::map<std::string, PrometheusResponseData> sr;
  size_t timeout = 0;

  parsePrometheusTargetsConfig(doc, sr, timeout);

  EXPECT_EQ(sr.size(), 1U);
  EXPECT_EQ(timeout, 1U);
}

TEST_F(PrometheusMetricsTest, valid_config) {
  const std::string config =
      R"({"prometheus_targets": {"urls": ["http://valid"], "timeout": 10}})";
  auto doc = JSON::newObject();
  ASSERT_TRUE(doc.fromString(config).ok());

  std::map<std::string, PrometheusResponseData> sr;
  size_t timeout = 0;

  parsePrometheusTargetsConfig(doc, sr, timeout);

  EXPECT_EQ(sr.size(), 1U);
  EXPECT_EQ(timeout, 10U);
}
} // namespace tables
} // namespace osquery
