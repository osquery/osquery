/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <fstream>

#include <boost/filesystem.hpp>
#include <gtest/gtest.h>

#include <osquery/core/flags.h>
#include <osquery/tables/applications/posix/docker.h>

namespace osquery {

DECLARE_string(docker_socket);

namespace tables {

class DockerSocketPathTests : public testing::Test {
 protected:
  void SetUp() override {
    namespace fs = boost::filesystem;

    directory_ = fs::temp_directory_path() /
                 fs::unique_path("osquery.docker_tests.%%%%-%%%%");
    ASSERT_TRUE(fs::create_directories(directory_));

    default_socket_ = directory_ / fs::path("default.sock");
    home_ = directory_ / fs::path("home");
    fallback_socket_ =
        home_ / fs::path(".docker") / fs::path("run") / fs::path("docker.sock");
  }

  void TearDown() override {
    boost::filesystem::remove_all(directory_);
  }

  void createEmptyFile(const boost::filesystem::path& path) {
    boost::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path.string());
    ASSERT_TRUE(stream.is_open());
  }

  boost::filesystem::path directory_;
  boost::filesystem::path default_socket_;
  boost::filesystem::path home_;
  boost::filesystem::path fallback_socket_;
};

TEST_F(DockerSocketPathTests, explicit_socket_wins) {
  createEmptyFile(default_socket_);
  createEmptyFile(fallback_socket_);

  EXPECT_EQ(
      resolveDockerSocketPath(
          "/custom/docker.sock", default_socket_.string(), home_.string()),
      "/custom/docker.sock");
}

TEST_F(DockerSocketPathTests, default_socket_exists) {
  createEmptyFile(default_socket_);
  createEmptyFile(fallback_socket_);

  EXPECT_EQ(
      resolveDockerSocketPath(
          default_socket_.string(), default_socket_.string(), home_.string()),
      default_socket_.string());
}

TEST_F(DockerSocketPathTests, falls_back_to_home_socket) {
  createEmptyFile(fallback_socket_);

  EXPECT_EQ(
      resolveDockerSocketPath(
          default_socket_.string(), default_socket_.string(), home_.string()),
      fallback_socket_.string());
}

TEST_F(DockerSocketPathTests, no_socket_anywhere) {
  EXPECT_EQ(
      resolveDockerSocketPath(
          default_socket_.string(), default_socket_.string(), home_.string()),
      default_socket_.string());
}

TEST_F(DockerSocketPathTests, no_home_directory) {
  EXPECT_EQ(
      resolveDockerSocketPath(
          default_socket_.string(), default_socket_.string(), boost::none),
      default_socket_.string());
}

TEST_F(DockerSocketPathTests, get_docker_socket_path_returns_configured) {
  const std::string original_socket = FLAGS_docker_socket;
  FLAGS_docker_socket = "/custom/docker.sock";
  EXPECT_EQ(getDockerSocketPath(), "/custom/docker.sock");
  FLAGS_docker_socket = original_socket;
}

} // namespace tables
} // namespace osquery
