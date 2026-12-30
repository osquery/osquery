/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <chrono>

#include <boost/algorithm/string/predicate.hpp>
#include <boost/filesystem.hpp>

#include <osquery/config/tests/test_utils.h>
#include <osquery/core/core.h>
#include <osquery/core/flags.h>
#include <osquery/logger/logger.h>
#include <osquery/process/process.h>
#include <osquery/remote/requests.h>
#include <osquery/remote/serializers/json.h>
#include <osquery/remote/tests/test_utils.h>
#include <osquery/remote/transports/tls.h>
#include <osquery/tests/test_util.h>
#include <osquery/utils/conversions/join.h>
#include <osquery/utils/conversions/tryto.h>
#include <osquery/utils/scope_guard.h>

namespace osquery {

DECLARE_string(tls_hostname);
DECLARE_string(enroll_tls_endpoint);
DECLARE_string(tls_server_certs);
DECLARE_string(enroll_secret_path);

Status TLSServerRunner::startAndSetScript(const std::string& port_file,
                                          const std::string& server_cert,
                                          bool verify_client_cert,
                                          bool require_gzip) {
  auto script = (getTestHelperScriptsDirectory() / "test_http_server.py");
  auto config_dir = getTestConfigDirectory();
  std::vector<std::string> args = {
      script.make_preferred().string(),
      "--tls",
      "--verbose",
      "--test-configs-dir",
      config_dir.make_preferred().string(),
  };

  if (!server_cert.empty()) {
    args.push_back("--cert");
    args.push_back(server_cert);
  }

  if (verify_client_cert) {
    args.push_back("--verify-client-cert");
  }

  if (require_gzip) {
    args.push_back("--require-gzip");
  }

  args.push_back("--port-file");
  args.push_back(port_file);
  args.push_back("0");

  server_ = PlatformProcess::launchPythonScript(args);
  if (server_ == nullptr) {
    return Status::failure("Cannot create test python script: " +
                           osquery::join(args, " "));
  }
  return Status::success();
}

namespace {
bool isTimeoutError(const Status& status) {
  const std::string& error_message = status.getMessage();
  return boost::icontains(error_message, "timed out") ||
         boost::icontains(error_message, "timeout");
}
} // namespace

bool TLSServerRunner::start(const std::string& server_cert,
                            bool verify_client_cert,
                            bool require_gzip) {
  auto& self = instance();
  if (self.server_ != nullptr) {
    return true;
  }

  // Launching the server can fail transiently on busy or constrained
  // machines (CI runners especially): retry the whole start with a short
  // backoff before giving up (#9453).
  const size_t max_start_attempts{3};
  for (size_t attempt = 1; attempt <= max_start_attempts; ++attempt) {
    if (attempt > 1) {
      LOG(WARNING) << "Retrying TLS test server start (attempt " << attempt
                   << " of " << max_start_attempts << ")";
      sleepFor(1000);
    }

    if (self.startOnce(server_cert, verify_client_cert, require_gzip)) {
      return true;
    }
  }

  return false;
}

bool TLSServerRunner::startOnce(const std::string& server_cert,
                                bool verify_client_cert,
                                bool require_gzip) {
  auto readiness_dir = boost::filesystem::temp_directory_path() /
                       boost::filesystem::unique_path("osquery-tls-%%%%-%%%%");
  if (!boost::filesystem::create_directory(readiness_dir)) {
    LOG(ERROR) << "Cannot create TLS test server readiness directory";
    return false;
  }
  auto cleanup = scope_guard::create(
      [&readiness_dir] { boost::filesystem::remove_all(readiness_dir); });
  auto port_file = (readiness_dir / "port").string();
  auto start_status = startAndSetScript(
      port_file, server_cert, verify_client_cert, require_gzip);
  if (!start_status.ok()) {
    LOG(ERROR) << start_status.getMessage();
    return false;
  }

  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  while (!boost::filesystem::exists(port_file)) {
    int exit_status{0};
    auto process_state = server_->checkStatus(exit_status);
    if (process_state == PROCESS_EXITED) {
      LOG(ERROR) << "TLS test server exited before publishing its port: "
                 << exit_status;
      server_.reset();
      port_.clear();
      return false;
    }
    if (process_state == PROCESS_ERROR) {
      LOG(ERROR) << "Cannot check TLS test server process status";
      stop();
      return false;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      LOG(ERROR) << "TLS test server did not publish its bound port in time";
      stop();
      return false;
    }
    sleepFor(100);
  }

  std::string assigned_port;
  auto read_status = readFile(port_file, assigned_port);
  auto port = tryTo<int>(assigned_port);
  if (!read_status.ok() || port.isError() || port.get() <= 0 ||
      port.get() > 65535) {
    LOG(ERROR) << "TLS test server published an invalid port: "
               << assigned_port;
    stop();
    return false;
  }
  port_ = assigned_port;

  const size_t max_retry = 3;
  size_t retry = 0;

  LOG(WARNING) << "Python server process started correctly";

  // Verify that the server is also actually ready to serve
  bool ready_to_serve = false;

  /* Temporarily configure the test certificates,
     so that the client doesn't immediately fail
     for not finding certificate files */
  std::string client_cert = Flag::getValue("tls_client_cert");
  Flag::updateValue(
      "tls_client_cert",
      (getTestConfigDirectory() / "test_client.pem").make_preferred().string());

  std::string client_key = Flag::getValue("tls_client_key");
  Flag::updateValue(
      "tls_client_key",
      (getTestConfigDirectory() / "test_client.key").make_preferred().string());

  std::string server_ca_certs = Flag::getValue("tls_server_certs");
  Flag::updateValue("tls_server_certs",
                    (getTestConfigDirectory() / "test_server_ca.pem")
                        .make_preferred()
                        .string());

  while (retry++ < max_retry) {
    std::string ping_server_uri = "https://localhost:" + port_;

    Request<TLSTransport, JSONSerializer> request(ping_server_uri);
    Status status = request.call();

    /* The provided client settings won't always make us succeed
       in establishing a correct TLS connection,
       but we assume that if it's not a timeout,
       then the server is ready enough. */
    if (!status.ok()) {
      if (isTimeoutError(status)) {
        LOG(WARNING) << "Python HTTP Server not ready yet";
        sleepFor(5000);
        continue;
      } else {
        /* We still log this failure to see what was the issue,
           but in theory the server is ready to serve. */
        LOG(WARNING) << "Failed to ping: " << status.getMessage();
      }
    }

    ready_to_serve = true;
    break;
  }

  Flag::updateValue("tls_client_cert", client_cert);
  Flag::updateValue("tls_client_key", client_key);
  Flag::updateValue("tls_server_certs", server_ca_certs);

  if (!ready_to_serve) {
    LOG(ERROR) << "The Python server was not ready to serve in time";
    stop();
    return false;
  }

  LOG(WARNING) << "Server is now ready to serve";

  return true;
}

void TLSServerRunner::setClientConfig() {
  auto& self = instance();

  self.tls_hostname_ = Flag::getValue("tls_hostname");
  Flag::updateValue("tls_hostname", "localhost:" + port());

  self.enroll_tls_endpoint_ = Flag::getValue("enroll_tls_endpoint");
  Flag::updateValue("enroll_tls_endpoint", "/enroll");

  self.tls_server_certs_ = Flag::getValue("tls_server_certs");
  Flag::updateValue("tls_server_certs",
                    (getTestConfigDirectory() / "test_server_ca.pem")
                        .make_preferred()
                        .string());

  self.enroll_secret_path_ = Flag::getValue("enroll_secret_path");
  Flag::updateValue("enroll_secret_path",
                    (getTestConfigDirectory() / "test_enroll_secret.txt")
                        .make_preferred()
                        .string());

  self.tls_client_cert_ = Flag::getValue("tls_client_cert");

  Flag::updateValue(
      "tls_client_cert",
      (getTestConfigDirectory() / "test_client.pem").make_preferred().string());

  self.tls_client_key_ = Flag::getValue("tls_client_key");

  Flag::updateValue(
      "tls_client_key",
      (getTestConfigDirectory() / "test_client.key").make_preferred().string());
}

void TLSServerRunner::unsetClientConfig() {
  auto& self = instance();
  Flag::updateValue("tls_hostname", self.tls_hostname_);
  Flag::updateValue("enroll_tls_endpoint", self.enroll_tls_endpoint_);
  Flag::updateValue("tls_server_certs", self.tls_server_certs_);
  Flag::updateValue("enroll_secret_path", self.enroll_secret_path_);
  Flag::updateValue("tls_client_cert", self.tls_client_cert_);
  Flag::updateValue("tls_client_key", self.tls_client_key_);
}

void TLSServerRunner::stop() {
  auto& self = instance();
  if (self.server_ != nullptr) {
    self.server_->kill();
    if (!self.server_->cleanup(std::chrono::seconds(5))) {
      LOG(ERROR) << "Cannot reap TLS test server process";
    }
    self.server_.reset();
  }
  self.port_.clear();
}
} // namespace osquery
