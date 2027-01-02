/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string/replace.hpp>
#include <boost/filesystem.hpp>

#include <gtest/gtest.h>

#include <osquery/core/flags.h>
#include <osquery/tables/applications/posix/docker.h>

namespace osquery {

DECLARE_string(docker_socket);

namespace tables {
namespace {

/**
 * @brief A minimal stand-in for the Docker daemon's API socket.
 *
 * It listens on a UNIX socket, answers each HTTP GET with the response
 * registered for that exact URI (404 otherwise), and records the URIs it was
 * asked for. Values that start with "HTTP/" are sent as the complete response,
 * so tests can return error statuses.
 */
class FakeDockerDaemon {
 public:
  using Responses = std::map<std::string, std::string>;

  explicit FakeDockerDaemon(Responses responses)
      : responses_(std::move(responses)) {
    static std::atomic<unsigned> counter{0};
    path_ = (boost::filesystem::temp_directory_path() /
             ("osquery-docker-" + std::to_string(::getpid()) + "-" +
              std::to_string(counter++) + ".sock"))
                .string();

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path_.size() >= sizeof(address.sun_path)) {
      return;
    }
    std::memcpy(address.sun_path, path_.c_str(), path_.size() + 1);

    ::unlink(path_.c_str());
    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
      return;
    }
    if (::bind(listen_fd_,
               reinterpret_cast<const sockaddr*>(&address),
               sizeof(address)) != 0 ||
        ::listen(listen_fd_, 8) != 0) {
      ::close(listen_fd_);
      listen_fd_ = -1;
      return;
    }

    thread_ = std::thread([this]() { serve(); });
  }

  ~FakeDockerDaemon() {
    if (thread_.joinable()) {
      stopping_ = true;
      // Connect once so that the blocking accept() returns.
      auto fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
      if (fd >= 0) {
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path_.c_str(), path_.size() + 1);
        ::connect(
            fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        ::close(fd);
      }
      thread_.join();
    }
    if (listen_fd_ >= 0) {
      ::close(listen_fd_);
      ::unlink(path_.c_str());
    }
  }

  bool listening() const {
    return listen_fd_ >= 0;
  }

  const std::string& path() const {
    return path_;
  }

  std::vector<std::string> requests() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return requests_;
  }

 private:
  void serve() {
    while (true) {
      auto client = ::accept(listen_fd_, nullptr, nullptr);
      if (client < 0) {
        if (errno == EINTR) {
          continue;
        }
        return;
      }
      if (stopping_) {
        ::close(client);
        return;
      }
      answer(client);
      ::close(client);
    }
  }

  void answer(int client) {
    std::string request;
    char buffer[4096];
    while (request.find("\r\n\r\n") == std::string::npos &&
           request.size() < 65536) {
      auto received = ::recv(client, buffer, sizeof(buffer), 0);
      if (received <= 0) {
        break;
      }
      request.append(buffer, static_cast<std::size_t>(received));
    }

    // The request line is "GET <uri> HTTP/1.0".
    std::string uri;
    auto uri_start = request.find(' ');
    auto uri_end = request.find(' ', uri_start + 1);
    if (uri_start != std::string::npos && uri_end != std::string::npos) {
      uri = request.substr(uri_start + 1, uri_end - uri_start - 1);
    }

    {
      std::lock_guard<std::mutex> lock(mutex_);
      requests_.push_back(uri);
    }

    std::string response;
    auto it = responses_.find(uri);
    if (it == responses_.end()) {
      response =
          "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n"
          "{\"message\":\"No such object\"}";
    } else if (boost::starts_with(it->second, "HTTP/")) {
      response = it->second;
    } else {
      response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" +
                 it->second;
    }
    sendAll(client, response);
  }

  static void sendAll(int fd, const std::string& data) {
#ifdef SO_NOSIGPIPE
    int enable = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enable, sizeof(enable));
#endif
#ifdef MSG_NOSIGNAL
    constexpr int kSendFlags = MSG_NOSIGNAL;
#else
    constexpr int kSendFlags = 0;
#endif
    std::size_t sent = 0;
    while (sent < data.size()) {
      auto count =
          ::send(fd, data.data() + sent, data.size() - sent, kSendFlags);
      if (count <= 0) {
        return;
      }
      sent += static_cast<std::size_t>(count);
    }
  }

  Responses responses_;
  std::string path_;
  int listen_fd_{-1};
  std::atomic<bool> stopping_{false};
  std::thread thread_;
  mutable std::mutex mutex_;
  std::vector<std::string> requests_;
};

const std::string kRunningId = "c0ffee" + std::string(58, '1');
const std::string kExitedId = "decade" + std::string(58, '2');
const std::string kRemovedId = "facade" + std::string(58, '3');
const std::string kImageId = "beef" + std::string(60, '4');
const std::string kImage2Id = "feed" + std::string(60, '5');
const std::string kNetworkId = "0b0e" + std::string(60, '6');
const std::string kNetwork2Id = "0dd0" + std::string(60, '7');
const std::string kLayer1 = "1a" + std::string(62, '8');
const std::string kLayer2 = "2b" + std::string(62, '9');

/// Replace the {NAME} placeholders used in the canned responses below.
std::string expand(std::string text) {
  const std::vector<std::pair<std::string, std::string>> values = {
      {"{RUNNING}", kRunningId},
      {"{EXITED}", kExitedId},
      {"{REMOVED}", kRemovedId},
      {"{IMAGE}", kImageId},
      {"{IMAGE2}", kImage2Id},
      {"{NETWORK}", kNetworkId},
      {"{NETWORK2}", kNetwork2Id},
      {"{LAYER1}", kLayer1},
      {"{LAYER2}", kLayer2},
      {"{PID}", std::to_string(::getpid())},
  };
  for (const auto& value : values) {
    boost::replace_all(text, value.first, value.second);
  }
  return text;
}

FakeDockerDaemon::Responses expand(const FakeDockerDaemon::Responses& in) {
  FakeDockerDaemon::Responses out;
  for (const auto& entry : in) {
    out[expand(entry.first)] = expand(entry.second);
  }
  return out;
}

std::string column(const Row& row, const std::string& name) {
  auto it = row.find(name);
  return it == row.end() ? std::string() : it->second;
}

// Shortened versions of real Docker Engine API responses. The running
// container has every optional field, the exited one has empty or null
// values, and the removed one is listed but can no longer be inspected.
const std::string kContainerList = R"json([
  {
    "Id": "{RUNNING}",
    "Names": ["/web", "/web-alias"],
    "Image": "nginx:1.27",
    "ImageID": "sha256:{IMAGE}",
    "Command": "/docker-entrypoint.sh nginx -g 'daemon off;'",
    "Created": 1718000000,
    "State": "running",
    "Status": "Up 2 hours",
    "Ports": [
      {"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
      {"PrivatePort": 443, "Type": "tcp"}
    ],
    "Labels": {
      "com.example.team": "web",
      "maintainer": "Jane Doe <jane@example.com>",
      "empty": ""
    },
    "Mounts": [
      {
        "Type": "bind",
        "Source": "/srv/www",
        "Destination": "/usr/share/nginx/html",
        "Mode": "ro",
        "RW": false,
        "Propagation": "rprivate"
      },
      {
        "Type": "volume",
        "Name": "cache",
        "Source": "/var/lib/docker/volumes/cache/_data",
        "Destination": "/var/cache/nginx",
        "Driver": "local",
        "Mode": "z",
        "RW": true,
        "Propagation": ""
      }
    ],
    "NetworkSettings": {
      "Networks": {
        "bridge": {
          "NetworkID": "{NETWORK}",
          "EndpointID": "e1e1",
          "Gateway": "172.17.0.1",
          "IPAddress": "172.17.0.2",
          "IPPrefixLen": 16,
          "IPv6Gateway": "fe80::1",
          "GlobalIPv6Address": "2001:db8::2",
          "GlobalIPv6PrefixLen": 64,
          "MacAddress": "02:42:ac:11:00:02"
        },
        "proj.default": {
          "NetworkID": "{NETWORK2}",
          "EndpointID": "e2e2",
          "Gateway": "10.0.0.1",
          "IPAddress": "10.0.0.5",
          "IPPrefixLen": 24,
          "IPv6Gateway": "",
          "GlobalIPv6Address": "",
          "GlobalIPv6PrefixLen": 0,
          "MacAddress": "02:42:0a:00:00:05"
        }
      }
    }
  },
  {
    "Id": "{EXITED}",
    "Names": ["/job"],
    "Image": "busybox",
    "ImageID": "sha256:{IMAGE2}",
    "Command": "sh -c 'exit 1'",
    "Created": 1718000100,
    "State": "exited",
    "Status": "Exited (1) 3 minutes ago",
    "Ports": [],
    "Labels": {},
    "Mounts": [],
    "NetworkSettings": {"Networks": {}}
  },
  {
    "Id": "{REMOVED}",
    "Names": ["/gone"],
    "Image": "busybox",
    "ImageID": "sha256:{IMAGE2}",
    "Command": "true",
    "Created": 1718000200,
    "State": "exited",
    "Status": "Exited (0) 1 second ago",
    "Labels": {"stage": "cleanup"}
  }
])json";

const std::string kRunningDetails = R"json({
  "Id": "{RUNNING}",
  "Path": "/docker-entrypoint.sh",
  "State": {
    "Status": "running",
    "Pid": {PID},
    "StartedAt": "2024-06-10T06:13:21.123456789Z",
    "FinishedAt": "0001-01-01T00:00:00Z"
  },
  "HostConfig": {
    "Privileged": true,
    "ReadonlyRootfs": false,
    "SecurityOpt": ["seccomp=unconfined", "apparmor=unconfined"]
  },
  "Config": {
    "Entrypoint": ["/docker-entrypoint.sh"],
    "Env": ["PATH=/usr/local/bin:/usr/bin", "NGINX_VERSION=1.27.0",
            "GREETING=a=b, c"]
  }
})json";

const std::string kExitedDetails = R"json({
  "Id": "{EXITED}",
  "Path": "sh",
  "State": {
    "Status": "exited",
    "Pid": 0,
    "StartedAt": "2024-06-10T06:19:59.5Z",
    "FinishedAt": "2024-06-10T06:20:00.25Z"
  },
  "HostConfig": {
    "Privileged": false,
    "ReadonlyRootfs": true,
    "SecurityOpt": null
  },
  "Config": {
    "Entrypoint": null,
    "Env": ["PATH=/bin"]
  }
})json";

const FakeDockerDaemon::Responses kContainerResponses = {
    {"/containers/json", kContainerList},
    {"/containers/{RUNNING}/json?stream=false", kRunningDetails},
    {"/containers/{EXITED}/json?stream=false", kExitedDetails},
};

const std::string kImageList = R"json([
  {
    "Id": "sha256:{IMAGE}",
    "RepoTags": ["nginx:1.27", "nginx:latest"],
    "Created": 1717000000,
    "Size": 187654321,
    "Labels": {
      "maintainer": "NGINX Docker Maintainers <docker-maint@nginx.com>"
    }
  },
  {
    "Id": "sha256:{IMAGE2}",
    "RepoTags": null,
    "Created": 1716000000,
    "Size": 4261550,
    "Labels": null
  }
])json";

const std::string kNetworkList = R"json([
  {
    "Name": "bridge",
    "Id": "{NETWORK}",
    "Created": "2024-06-01T10:00:00.123456789Z",
    "Driver": "bridge",
    "EnableIPv6": false,
    "IPAM": {
      "Config": [
        {"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"},
        {"Subnet": "fd00::/64"}
      ]
    },
    "Labels": {}
  },
  {
    "Name": "host",
    "Id": "{NETWORK2}",
    "Created": "2024-06-01T10:00:00Z",
    "Driver": "host",
    "EnableIPv6": true,
    "IPAM": {"Config": null},
    "Labels": {
      "com.docker.compose.network": "default",
      "com.example.owner": "ops"
    }
  }
])json";

const std::string kVolumeList = R"json({
  "Volumes": [
    {
      "Name": "cache",
      "Driver": "local",
      "Mountpoint": "/var/lib/docker/volumes/cache/_data",
      "Labels": {"com.example.purpose": "nginx cache"},
      "Options": {"type": "tmpfs"},
      "Scope": "local"
    },
    {
      "Name": "data",
      "Driver": "local",
      "Mountpoint": "/var/lib/docker/volumes/data/_data",
      "Labels": null,
      "Options": null,
      "Scope": "local"
    }
  ],
  "Warnings": null
})json";

const std::string kTopUri =
    "/containers/{RUNNING}/top?ps_args=axwwo%20pid,state,uid,gid,euid,egid,"
    "suid,sgid,rss,vsz,etime,ppid,pgrp,nlwp,nice,user,time,pcpu,pmem,comm,cmd";

class DockerTablesTests : public testing::Test {
 protected:
  void SetUp() override {
    saved_socket_ = FLAGS_docker_socket;

    // The tables convert Docker's timestamps with mktime(), so pin the time
    // zone to keep the expected values the same on every machine.
    auto tz = std::getenv("TZ");
    had_tz_ = tz != nullptr;
    if (had_tz_) {
      saved_tz_ = tz;
    }
    ::setenv("TZ", "UTC", 1);
    ::tzset();
  }

  void TearDown() override {
    FLAGS_docker_socket = saved_socket_;
    if (had_tz_) {
      ::setenv("TZ", saved_tz_.c_str(), 1);
    } else {
      ::unsetenv("TZ");
    }
    ::tzset();
  }

  std::unique_ptr<FakeDockerDaemon> startDaemon(
      const FakeDockerDaemon::Responses& responses) {
    auto daemon = std::make_unique<FakeDockerDaemon>(expand(responses));
    FLAGS_docker_socket = daemon->path();
    return daemon;
  }

 private:
  std::string saved_socket_;
  std::string saved_tz_;
  bool had_tz_{false};
};

TEST_F(DockerTablesTests, test_version) {
  auto daemon = startDaemon({{"/version", R"json({
    "Version": "27.3.1",
    "ApiVersion": "1.47",
    "MinAPIVersion": "1.24",
    "GitCommit": "41ca978",
    "GoVersion": "go1.22.7",
    "Os": "linux",
    "Arch": "amd64",
    "KernelVersion": "6.8.0-45-generic",
    "BuildTime": "2024-09-20T11:41:14.000000000+00:00"
  })json"}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genVersion(context);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(column(rows[0], "version"), "27.3.1");
  EXPECT_EQ(column(rows[0], "api_version"), "1.47");
  EXPECT_EQ(column(rows[0], "min_api_version"), "1.24");
  EXPECT_EQ(column(rows[0], "git_commit"), "41ca978");
  EXPECT_EQ(column(rows[0], "go_version"), "go1.22.7");
  EXPECT_EQ(column(rows[0], "os"), "linux");
  EXPECT_EQ(column(rows[0], "arch"), "amd64");
  EXPECT_EQ(column(rows[0], "kernel_version"), "6.8.0-45-generic");
  EXPECT_EQ(column(rows[0], "build_time"),
            "2024-09-20T11:41:14.000000000+00:00");
  EXPECT_EQ(daemon->requests(), std::vector<std::string>{"/version"});
}

TEST_F(DockerTablesTests, test_api_errors_return_no_rows) {
  QueryContext context;

  // Nothing listening on the socket.
  FLAGS_docker_socket =
      (boost::filesystem::temp_directory_path() / "osquery-docker-missing.sock")
          .string();
  EXPECT_TRUE(genVersion(context).empty());

  // An error status, and a 200 response whose body is not JSON.
  auto daemon = startDaemon(
      {{"/version",
        "HTTP/1.1 500 Internal Server Error\r\n\r\n{\"message\":\"boom\"}"},
       {"/info", "{\"ID\": "}});
  ASSERT_TRUE(daemon->listening());
  EXPECT_TRUE(genVersion(context).empty());
  EXPECT_TRUE(genInfo(context).empty());

  // An unknown object (404).
  EXPECT_TRUE(genContainers(context).empty());
}

TEST_F(DockerTablesTests, test_info) {
  auto daemon = startDaemon({{"/info", R"json({
    "ID": "7TRN:IPZB:QYBB:VPBQ:UWS4:CPEL:3ZKC:D3KA:2TQ5:7BZS:J3FF:MG7Z",
    "Containers": 3,
    "ContainersRunning": 1,
    "ContainersPaused": 0,
    "ContainersStopped": 2,
    "Images": 5,
    "Driver": "overlay2",
    "MemoryLimit": true,
    "SwapLimit": false,
    "KernelMemory": false,
    "CpuCfsPeriod": true,
    "CpuCfsQuota": true,
    "CPUShares": true,
    "CPUSet": false,
    "IPv4Forwarding": true,
    "BridgeNfIptables": true,
    "BridgeNfIp6tables": false,
    "OomKillDisable": false,
    "LoggingDriver": "json-file",
    "CgroupDriver": "systemd",
    "KernelVersion": "6.8.0-45-generic",
    "OperatingSystem": "Ubuntu 24.04.1 LTS",
    "OSType": "linux",
    "Architecture": "x86_64",
    "NCPU": 8,
    "MemTotal": 33554432000,
    "HttpProxy": "http://proxy.example.com:3128",
    "HttpsProxy": "",
    "NoProxy": "localhost,127.0.0.1",
    "Name": "build-host",
    "ServerVersion": "27.3.1",
    "DockerRootDir": "/var/lib/docker"
  })json"}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genInfo(context);
  ASSERT_EQ(rows.size(), 1U);
  const auto& row = rows[0];
  EXPECT_EQ(column(row, "id"),
            "7TRN:IPZB:QYBB:VPBQ:UWS4:CPEL:3ZKC:D3KA:2TQ5:7BZS:J3FF:MG7Z");
  EXPECT_EQ(column(row, "containers"), "3");
  EXPECT_EQ(column(row, "containers_running"), "1");
  EXPECT_EQ(column(row, "containers_paused"), "0");
  EXPECT_EQ(column(row, "containers_stopped"), "2");
  EXPECT_EQ(column(row, "images"), "5");
  EXPECT_EQ(column(row, "storage_driver"), "overlay2");
  EXPECT_EQ(column(row, "memory_limit"), "1");
  EXPECT_EQ(column(row, "swap_limit"), "0");
  EXPECT_EQ(column(row, "kernel_memory"), "0");
  EXPECT_EQ(column(row, "cpu_cfs_period"), "1");
  EXPECT_EQ(column(row, "cpu_cfs_quota"), "1");
  EXPECT_EQ(column(row, "cpu_shares"), "1");
  EXPECT_EQ(column(row, "cpu_set"), "0");
  EXPECT_EQ(column(row, "ipv4_forwarding"), "1");
  EXPECT_EQ(column(row, "bridge_nf_iptables"), "1");
  EXPECT_EQ(column(row, "bridge_nf_ip6tables"), "0");
  EXPECT_EQ(column(row, "oom_kill_disable"), "0");
  EXPECT_EQ(column(row, "logging_driver"), "json-file");
  EXPECT_EQ(column(row, "cgroup_driver"), "systemd");
  EXPECT_EQ(column(row, "kernel_version"), "6.8.0-45-generic");
  EXPECT_EQ(column(row, "os"), "Ubuntu 24.04.1 LTS");
  EXPECT_EQ(column(row, "os_type"), "linux");
  EXPECT_EQ(column(row, "architecture"), "x86_64");
  EXPECT_EQ(column(row, "cpus"), "8");
  EXPECT_EQ(column(row, "memory"), "33554432000");
  EXPECT_EQ(column(row, "http_proxy"), "http://proxy.example.com:3128");
  EXPECT_EQ(column(row, "https_proxy"), "");
  EXPECT_EQ(column(row, "no_proxy"), "localhost,127.0.0.1");
  EXPECT_EQ(column(row, "name"), "build-host");
  EXPECT_EQ(column(row, "server_version"), "27.3.1");
  EXPECT_EQ(column(row, "root_dir"), "/var/lib/docker");
}

TEST_F(DockerTablesTests, test_containers) {
  auto daemon = startDaemon(kContainerResponses);
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genContainers(context);
  ASSERT_EQ(rows.size(), 3U);

  const auto& running = rows[0];
  EXPECT_EQ(column(running, "id"), kRunningId);
  EXPECT_EQ(column(running, "name"), "/web");
  EXPECT_EQ(column(running, "image_id"), kImageId);
  EXPECT_EQ(column(running, "image"), "nginx:1.27");
  EXPECT_EQ(column(running, "command"),
            "/docker-entrypoint.sh nginx -g 'daemon off;'");
  EXPECT_EQ(column(running, "created"), "1718000000");
  EXPECT_EQ(column(running, "state"), "running");
  EXPECT_EQ(column(running, "status"), "Up 2 hours");
  EXPECT_EQ(column(running, "pid"), std::to_string(::getpid()));
  EXPECT_EQ(column(running, "started_at"), "2024-06-10T06:13:21.123456789Z");
  EXPECT_EQ(column(running, "finished_at"), "");
  EXPECT_EQ(column(running, "privileged"), "1");
  EXPECT_EQ(column(running, "readonly_rootfs"), "0");
  EXPECT_EQ(column(running, "path"), "/docker-entrypoint.sh");
  EXPECT_EQ(column(running, "config_entrypoint"), "/docker-entrypoint.sh");
  EXPECT_EQ(column(running, "security_options"),
            "seccomp=unconfined, apparmor=unconfined");
  EXPECT_EQ(column(running, "env_variables"),
            "PATH=/usr/local/bin:/usr/bin, NGINX_VERSION=1.27.0, "
            "GREETING=a=b, c");
#ifdef __linux__
  // The Linux schema adds the namespaces of the container's main process.
  EXPECT_FALSE(column(running, "mnt_namespace").empty());
  EXPECT_FALSE(column(running, "pid_namespace").empty());
#endif

  const auto& exited = rows[1];
  EXPECT_EQ(column(exited, "id"), kExitedId);
  EXPECT_EQ(column(exited, "name"), "/job");
  EXPECT_EQ(column(exited, "image_id"), kImage2Id);
  EXPECT_EQ(column(exited, "state"), "exited");
  EXPECT_EQ(column(exited, "pid"), "0");
  EXPECT_EQ(column(exited, "started_at"), "2024-06-10T06:19:59.5Z");
  EXPECT_EQ(column(exited, "finished_at"), "2024-06-10T06:20:00.25Z");
  EXPECT_EQ(column(exited, "privileged"), "0");
  EXPECT_EQ(column(exited, "readonly_rootfs"), "1");
  EXPECT_EQ(column(exited, "path"), "sh");
  EXPECT_EQ(column(exited, "config_entrypoint"), "");
  EXPECT_EQ(column(exited, "security_options"), "");
  EXPECT_EQ(column(exited, "env_variables"), "PATH=/bin");
#ifdef __linux__
  EXPECT_TRUE(column(exited, "mnt_namespace").empty());
#endif

  // A container that was removed after it was listed keeps its listing data.
  const auto& removed = rows[2];
  EXPECT_EQ(column(removed, "id"), kRemovedId);
  EXPECT_EQ(column(removed, "name"), "/gone");
  EXPECT_EQ(column(removed, "state"), "exited");
  EXPECT_EQ(column(removed, "pid"), "");
  EXPECT_EQ(column(removed, "path"), "");

  EXPECT_EQ(daemon->requests(),
            (std::vector<std::string>{
                "/containers/json",
                "/containers/" + kRunningId + "/json?stream=false",
                "/containers/" + kExitedId + "/json?stream=false",
                "/containers/" + kRemovedId + "/json?stream=false",
            }));
}

TEST_F(DockerTablesTests, test_container_envs) {
  auto daemon = startDaemon(kContainerResponses);
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genContainerEnvs(context);
  ASSERT_EQ(rows.size(), 4U);
  EXPECT_EQ(column(rows[0], "id"), kRunningId);
  EXPECT_EQ(column(rows[0], "key"), "PATH");
  EXPECT_EQ(column(rows[0], "value"), "/usr/local/bin:/usr/bin");
  EXPECT_EQ(column(rows[1], "key"), "NGINX_VERSION");
  EXPECT_EQ(column(rows[1], "value"), "1.27.0");
  // Only the first '=' separates the name from the value.
  EXPECT_EQ(column(rows[2], "key"), "GREETING");
  EXPECT_EQ(column(rows[2], "value"), "a=b, c");
  EXPECT_EQ(column(rows[3], "id"), kExitedId);
  EXPECT_EQ(column(rows[3], "key"), "PATH");
  EXPECT_EQ(column(rows[3], "value"), "/bin");
}

TEST_F(DockerTablesTests, test_container_labels) {
  auto daemon = startDaemon(kContainerResponses);
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genContainerLabels(context);
  ASSERT_EQ(rows.size(), 4U);
  EXPECT_EQ(column(rows[0], "id"), kRunningId);
  EXPECT_EQ(column(rows[0], "key"), "com.example.team");
  EXPECT_EQ(column(rows[0], "value"), "web");
  EXPECT_EQ(column(rows[1], "key"), "maintainer");
  EXPECT_EQ(column(rows[1], "value"), "Jane Doe <jane@example.com>");
  EXPECT_EQ(column(rows[2], "key"), "empty");
  EXPECT_EQ(column(rows[2], "value"), "");
  EXPECT_EQ(column(rows[3], "id"), kRemovedId);
  EXPECT_EQ(column(rows[3], "key"), "stage");
  EXPECT_EQ(column(rows[3], "value"), "cleanup");
  EXPECT_EQ(daemon->requests(), std::vector<std::string>{"/containers/json"});
}

TEST_F(DockerTablesTests, test_id_constraint_is_sent_as_a_filter) {
  const std::string filtered_uri =
      "/containers/json?all=1&filters=%7B%22id%22%3A%7B%22c0ffee%22%3Atrue%7D%"
      "7D";
  const std::string running_only = R"json([
    {
      "Id": "{RUNNING}",
      "Labels": {
        "com.example.team": "web",
        "maintainer": "Jane Doe <jane@example.com>",
        "empty": ""
      }
    }
  ])json";
  auto daemon = startDaemon({{filtered_uri, running_only}});
  ASSERT_TRUE(daemon->listening());

  // Docker matches IDs by prefix. The rows keep the prefix from the query, so
  // SQLite's own `id = 'c0ffee'` check still matches them.
  QueryContext context;
  context.constraints["id"].add(Constraint(EQUALS, "c0ffee"));
  auto rows = genContainerLabels(context);
  ASSERT_EQ(rows.size(), 3U);
  for (const auto& row : rows) {
    EXPECT_EQ(column(row, "id"), "c0ffee");
  }
  EXPECT_EQ(daemon->requests(), std::vector<std::string>{filtered_uri});
}

TEST_F(DockerTablesTests, test_invalid_id_constraints_stay_out_of_the_uri) {
  const std::string unfiltered_uri =
      "/containers/json?all=1&filters=%7B%22id%22%3A%7B%7D%7D";
  auto daemon = startDaemon(
      {{unfiltered_uri, kContainerList}, {"/containers/json", kContainerList}});
  ASSERT_TRUE(daemon->listening());

  // Only hexadecimal IDs of up to 64 characters are passed to the daemon.
  QueryContext context;
  context.constraints["id"].add(Constraint(EQUALS, "../../info"));
  context.constraints["id"].add(Constraint(EQUALS, "c0ffee&all=0"));
  context.constraints["id"].add(Constraint(EQUALS, std::string(65, 'a')));
  auto rows = genContainerLabels(context);
  EXPECT_EQ(rows.size(), 4U);
  EXPECT_EQ(daemon->requests(), std::vector<std::string>{unfiltered_uri});

  // Tables that put the ID in the URI path skip invalid IDs entirely.
  QueryContext path_context;
  path_context.constraints["id"].add(Constraint(EQUALS, "../../info"));
  EXPECT_TRUE(genContainerProcesses(path_context).empty());
  EXPECT_TRUE(genContainerFsChanges(path_context).empty());
  EXPECT_TRUE(genContainerStats(path_context).empty());
  EXPECT_TRUE(genImageLayers(path_context).empty());
  EXPECT_TRUE(genImageHistory(path_context).empty());
  EXPECT_EQ(daemon->requests().size(), 1U);
}

TEST_F(DockerTablesTests, test_container_mounts) {
  auto daemon = startDaemon(kContainerResponses);
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genContainerMounts(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kRunningId);
  EXPECT_EQ(column(rows[0], "type"), "bind");
  EXPECT_EQ(column(rows[0], "name"), "");
  EXPECT_EQ(column(rows[0], "source"), "/srv/www");
  EXPECT_EQ(column(rows[0], "destination"), "/usr/share/nginx/html");
  EXPECT_EQ(column(rows[0], "driver"), "");
  EXPECT_EQ(column(rows[0], "mode"), "ro");
  EXPECT_EQ(column(rows[0], "rw"), "0");
  EXPECT_EQ(column(rows[0], "propagation"), "rprivate");
  EXPECT_EQ(column(rows[1], "type"), "volume");
  EXPECT_EQ(column(rows[1], "name"), "cache");
  EXPECT_EQ(column(rows[1], "source"), "/var/lib/docker/volumes/cache/_data");
  EXPECT_EQ(column(rows[1], "destination"), "/var/cache/nginx");
  EXPECT_EQ(column(rows[1], "driver"), "local");
  EXPECT_EQ(column(rows[1], "mode"), "z");
  EXPECT_EQ(column(rows[1], "rw"), "1");
  EXPECT_EQ(column(rows[1], "propagation"), "");
}

TEST_F(DockerTablesTests, test_container_networks) {
  auto daemon = startDaemon(kContainerResponses);
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genContainerNetworks(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kRunningId);
  EXPECT_EQ(column(rows[0], "name"), "bridge");
  EXPECT_EQ(column(rows[0], "network_id"), kNetworkId);
  EXPECT_EQ(column(rows[0], "endpoint_id"), "e1e1");
  EXPECT_EQ(column(rows[0], "gateway"), "172.17.0.1");
  EXPECT_EQ(column(rows[0], "ip_address"), "172.17.0.2");
  EXPECT_EQ(column(rows[0], "ip_prefix_len"), "16");
  EXPECT_EQ(column(rows[0], "ipv6_gateway"), "fe80::1");
  EXPECT_EQ(column(rows[0], "ipv6_address"), "2001:db8::2");
  EXPECT_EQ(column(rows[0], "ipv6_prefix_len"), "64");
  EXPECT_EQ(column(rows[0], "mac_address"), "02:42:ac:11:00:02");
  // Network names can contain dots.
  EXPECT_EQ(column(rows[1], "name"), "proj.default");
  EXPECT_EQ(column(rows[1], "network_id"), kNetwork2Id);
  EXPECT_EQ(column(rows[1], "ip_address"), "10.0.0.5");
  EXPECT_EQ(column(rows[1], "ip_prefix_len"), "24");
  EXPECT_EQ(column(rows[1], "ipv6_prefix_len"), "0");
}

TEST_F(DockerTablesTests, test_container_ports) {
  auto daemon = startDaemon(kContainerResponses);
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genContainerPorts(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kRunningId);
  EXPECT_EQ(column(rows[0], "type"), "tcp");
  EXPECT_EQ(column(rows[0], "port"), "80");
  EXPECT_EQ(column(rows[0], "host_ip"), "0.0.0.0");
  EXPECT_EQ(column(rows[0], "host_port"), "8080");
  // An exposed port that is not published has no host side.
  EXPECT_EQ(column(rows[1], "port"), "443");
  EXPECT_EQ(column(rows[1], "host_ip"), "");
  EXPECT_EQ(column(rows[1], "host_port"), "0");
}

TEST_F(DockerTablesTests, test_container_processes) {
  auto daemon = startDaemon({{kTopUri, R"json({
    "Titles": ["PID", "S", "UID", "GID", "EUID", "EGID", "SUID", "SGID", "RSS",
               "VSZ", "ELAPSED", "PPID", "PGRP", "NLWP", "NI", "USER", "TIME",
               "%CPU", "%MEM", "COMMAND", "CMD"],
    "Processes": [
      ["4321", "S", "0", "0", "0", "0", "0", "0", "5120", "10240",
       "01:02:03", "4300", "4321", "2", "0", "root", "00:00:01", "0.5",
       "1.2", "nginx", "nginx: master process nginx -g daemon off;"],
      ["4322", "S", "101", "101", "101", "101", "101", "101", "2048",
       "10240", "01:02:00", "4321", "4321", "1", "-5", "nginx", "00:00:00",
       "0.0", "0.4", "nginx", "nginx: worker process"],
      ["4323", "S", "0"]
    ]
  })json"}});
  ASSERT_TRUE(daemon->listening());

  // The table needs an id constraint.
  QueryContext context;
  EXPECT_TRUE(genContainerProcesses(context).empty());
  EXPECT_TRUE(daemon->requests().empty());

  context.constraints["id"].add(Constraint(EQUALS, kRunningId));
  auto rows = genContainerProcesses(context);
  // The row with the wrong number of fields is skipped.
  ASSERT_EQ(rows.size(), 2U);
  const auto& row = rows[0];
  EXPECT_EQ(column(row, "id"), kRunningId);
  EXPECT_EQ(column(row, "pid"), "4321");
  EXPECT_EQ(column(row, "state"), "S");
  EXPECT_EQ(column(row, "uid"), "0");
  EXPECT_EQ(column(row, "gid"), "0");
  EXPECT_EQ(column(row, "euid"), "0");
  EXPECT_EQ(column(row, "egid"), "0");
  EXPECT_EQ(column(row, "suid"), "0");
  EXPECT_EQ(column(row, "sgid"), "0");
  // ps reports rss and vsz in KiB.
  EXPECT_EQ(column(row, "resident_size"), "5242880");
  EXPECT_EQ(column(row, "total_size"), "10485760");
  EXPECT_EQ(column(row, "parent"), "4300");
  EXPECT_EQ(column(row, "pgroup"), "4321");
  EXPECT_EQ(column(row, "threads"), "2");
  EXPECT_EQ(column(row, "nice"), "0");
  EXPECT_EQ(column(row, "user"), "root");
  EXPECT_EQ(column(row, "time"), "00:00:01");
  EXPECT_EQ(column(row, "cpu"), "0.5");
  EXPECT_EQ(column(row, "mem"), "1.2");
  EXPECT_EQ(column(row, "name"), "nginx");
  EXPECT_EQ(column(row, "cmdline"),
            "nginx: master process nginx -g daemon off;");
  EXPECT_EQ(column(rows[1], "uid"), "101");
  EXPECT_EQ(column(rows[1], "nice"), "-5");
  EXPECT_EQ(column(rows[1], "user"), "nginx");
  EXPECT_EQ(daemon->requests(), std::vector<std::string>{expand(kTopUri)});
}

TEST_F(DockerTablesTests, test_container_fs_changes) {
  auto daemon = startDaemon({{"/containers/{RUNNING}/changes", R"json([
    {"Path": "/etc", "Kind": 0},
    {"Path": "/etc/nginx/conf.d/site.conf", "Kind": 1},
    {"Path": "/tmp/old.log", "Kind": 2},
    {"Path": "/unknown-kind", "Kind": 7},
    {"Kind": 1}
  ])json"}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  EXPECT_TRUE(genContainerFsChanges(context).empty());
  EXPECT_TRUE(daemon->requests().empty());

  context.constraints["id"].add(Constraint(EQUALS, kRunningId));
  auto rows = genContainerFsChanges(context);
  // Unknown kinds and entries without a path are skipped.
  ASSERT_EQ(rows.size(), 3U);
  EXPECT_EQ(column(rows[0], "id"), kRunningId);
  EXPECT_EQ(column(rows[0], "path"), "/etc");
  EXPECT_EQ(column(rows[0], "change_type"), "C");
  EXPECT_EQ(column(rows[1], "path"), "/etc/nginx/conf.d/site.conf");
  EXPECT_EQ(column(rows[1], "change_type"), "A");
  EXPECT_EQ(column(rows[2], "path"), "/tmp/old.log");
  EXPECT_EQ(column(rows[2], "change_type"), "D");
}

TEST_F(DockerTablesTests, test_container_stats) {
  auto daemon = startDaemon({{"/containers/{RUNNING}/stats?stream=false",
                              R"json({
    "name": "/web",
    "read": "2024-06-10T06:30:01.500000000Z",
    "preread": "2024-06-10T06:30:00.999999999Z",
    "pids_stats": {"current": 3},
    "num_procs": 0,
    "blkio_stats": {
      "io_service_bytes_recursive": [
        {"major": 8, "minor": 0, "op": "read", "value": 4096},
        {"major": 8, "minor": 0, "op": "write", "value": 8192},
        {"major": 8, "minor": 16, "op": "Read", "value": 1000},
        {"major": 8, "minor": 16, "op": "Total", "value": 13288}
      ]
    },
    "cpu_stats": {
      "cpu_usage": {
        "total_usage": 5000000000,
        "usage_in_kernelmode": 2000000000,
        "usage_in_usermode": 3000000000
      },
      "system_cpu_usage": 900000000000,
      "online_cpus": 4
    },
    "precpu_stats": {
      "cpu_usage": {
        "total_usage": 4000000000,
        "usage_in_kernelmode": 1500000000,
        "usage_in_usermode": 2500000000
      },
      "system_cpu_usage": 896000000000,
      "online_cpus": 4
    },
    "memory_stats": {
      "usage": 1048576,
      "max_usage": 2097152,
      "limit": 8589934592,
      "stats": {"cache": 4096, "inactive_file": 512, "total_inactive_file": 1024}
    },
    "networks": {
      "eth0": {"rx_bytes": 100, "tx_bytes": 200},
      "eth1": {"rx_bytes": 1, "tx_bytes": 2}
    }
  })json"}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  EXPECT_TRUE(genContainerStats(context).empty());
  EXPECT_TRUE(daemon->requests().empty());

  context.constraints["id"].add(Constraint(EQUALS, kRunningId));
  auto rows = genContainerStats(context);
  ASSERT_EQ(rows.size(), 1U);
  const auto& row = rows[0];
  EXPECT_EQ(column(row, "id"), kRunningId);
  EXPECT_EQ(column(row, "name"), "/web");
  EXPECT_EQ(column(row, "pids"), "3");
  EXPECT_EQ(column(row, "read"), "1718001001");
  EXPECT_EQ(column(row, "preread"), "1718001000");
  EXPECT_EQ(column(row, "interval"), "500000001");
  // The op names are matched without regard to case.
  EXPECT_EQ(column(row, "disk_read"), "5096");
  EXPECT_EQ(column(row, "disk_write"), "8192");
  EXPECT_EQ(column(row, "num_procs"), "0");
  EXPECT_EQ(column(row, "cpu_total_usage"), "5000000000");
  EXPECT_EQ(column(row, "cpu_kernelmode_usage"), "2000000000");
  EXPECT_EQ(column(row, "cpu_usermode_usage"), "3000000000");
  EXPECT_EQ(column(row, "system_cpu_usage"), "900000000000");
  EXPECT_EQ(column(row, "online_cpus"), "4");
  EXPECT_EQ(column(row, "pre_cpu_total_usage"), "4000000000");
  EXPECT_EQ(column(row, "pre_cpu_kernelmode_usage"), "1500000000");
  EXPECT_EQ(column(row, "pre_cpu_usermode_usage"), "2500000000");
  EXPECT_EQ(column(row, "pre_system_cpu_usage"), "896000000000");
  EXPECT_EQ(column(row, "pre_online_cpus"), "4");
  EXPECT_EQ(column(row, "memory_usage"), "1048576");
  EXPECT_EQ(column(row, "memory_cached"), "4096");
  EXPECT_EQ(column(row, "memory_inactive_file"), "512");
  EXPECT_EQ(column(row, "memory_total_inactive_file"), "1024");
  EXPECT_EQ(column(row, "memory_max_usage"), "2097152");
  EXPECT_EQ(column(row, "memory_limit"), "8589934592");
  // Summed over every interface.
  EXPECT_EQ(column(row, "network_rx_bytes"), "101");
  EXPECT_EQ(column(row, "network_tx_bytes"), "202");
}

// Docker drops trailing zeros from a timestamp's fraction, so ".5" is half a
// second. The interval is wrong for such timestamps; see
// https://github.com/osquery/osquery/issues/9505. Enable this test with the
// fix.
TEST_F(DockerTablesTests, DISABLED_test_container_stats_short_fraction) {
  auto daemon = startDaemon({{"/containers/{RUNNING}/stats?stream=false",
                              R"json({
    "name": "/web",
    "read": "2024-06-10T06:30:01.5Z",
    "preread": "2024-06-10T06:30:00.999999999Z",
    "blkio_stats": {"io_service_bytes_recursive": []}
  })json"}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  context.constraints["id"].add(Constraint(EQUALS, kRunningId));
  auto rows = genContainerStats(context);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(column(rows[0], "read"), "1718001001");
  EXPECT_EQ(column(rows[0], "preread"), "1718001000");
  EXPECT_EQ(column(rows[0], "interval"), "500000001");
}

TEST_F(DockerTablesTests, test_networks) {
  auto daemon = startDaemon({{"/networks", kNetworkList}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genNetworks(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kNetworkId);
  EXPECT_EQ(column(rows[0], "name"), "bridge");
  EXPECT_EQ(column(rows[0], "driver"), "bridge");
  EXPECT_EQ(column(rows[0], "created"), "1717236000");
  EXPECT_EQ(column(rows[0], "enable_ipv6"), "0");
  // Only the first IPAM configuration is reported.
  EXPECT_EQ(column(rows[0], "subnet"), "172.17.0.0/16");
  EXPECT_EQ(column(rows[0], "gateway"), "172.17.0.1");
  EXPECT_EQ(column(rows[1], "id"), kNetwork2Id);
  EXPECT_EQ(column(rows[1], "name"), "host");
  EXPECT_EQ(column(rows[1], "driver"), "host");
  EXPECT_EQ(column(rows[1], "created"), "1717236000");
  EXPECT_EQ(column(rows[1], "enable_ipv6"), "1");
  EXPECT_EQ(column(rows[1], "subnet"), "");
  EXPECT_EQ(column(rows[1], "gateway"), "");
}

TEST_F(DockerTablesTests, test_network_labels) {
  auto daemon = startDaemon({{"/networks", kNetworkList}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genNetworkLabels(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kNetwork2Id);
  EXPECT_EQ(column(rows[0], "key"), "com.docker.compose.network");
  EXPECT_EQ(column(rows[0], "value"), "default");
  EXPECT_EQ(column(rows[1], "key"), "com.example.owner");
  EXPECT_EQ(column(rows[1], "value"), "ops");
}

TEST_F(DockerTablesTests, test_volumes) {
  auto daemon = startDaemon({{"/volumes", kVolumeList}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genVolumes(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "name"), "cache");
  EXPECT_EQ(column(rows[0], "driver"), "local");
  EXPECT_EQ(column(rows[0], "mount_point"),
            "/var/lib/docker/volumes/cache/_data");
  EXPECT_EQ(column(rows[0], "type"), "tmpfs");
  EXPECT_EQ(column(rows[1], "name"), "data");
  EXPECT_EQ(column(rows[1], "type"), "");
}

TEST_F(DockerTablesTests, test_no_volumes) {
  auto daemon = startDaemon(
      {{"/volumes", R"json({"Volumes": null, "Warnings": null})json"}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  EXPECT_TRUE(genVolumes(context).empty());
  EXPECT_TRUE(genVolumeLabels(context).empty());
}

TEST_F(DockerTablesTests, test_volume_labels) {
  auto daemon = startDaemon({{"/volumes", kVolumeList}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genVolumeLabels(context);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(column(rows[0], "name"), "cache");
  EXPECT_EQ(column(rows[0], "key"), "com.example.purpose");
  EXPECT_EQ(column(rows[0], "value"), "nginx cache");
}

TEST_F(DockerTablesTests, test_images) {
  auto daemon = startDaemon({{"/images/json", kImageList}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genImages(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kImageId);
  EXPECT_EQ(column(rows[0], "created"), "1717000000");
  EXPECT_EQ(column(rows[0], "size_bytes"), "187654321");
  EXPECT_EQ(column(rows[0], "tags"), "nginx:1.27,nginx:latest");
  // An untagged image.
  EXPECT_EQ(column(rows[1], "id"), kImage2Id);
  EXPECT_EQ(column(rows[1], "size_bytes"), "4261550");
  EXPECT_EQ(column(rows[1], "tags"), "");
}

TEST_F(DockerTablesTests, test_image_labels) {
  auto daemon = startDaemon({{"/images/json", kImageList}});
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genImageLabels(context);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(column(rows[0], "id"), kImageId);
  EXPECT_EQ(column(rows[0], "key"), "maintainer");
  EXPECT_EQ(column(rows[0], "value"),
            "NGINX Docker Maintainers <docker-maint@nginx.com>");
}

TEST_F(DockerTablesTests, test_image_layers) {
  auto daemon = startDaemon({
      {"/images/json", kImageList},
      {"/images/{IMAGE}/json",
       R"json({"RootFS": {"Type": "layers",
                          "Layers": ["sha256:{LAYER1}", "sha256:{LAYER2}"]}})json"},
  });
  ASSERT_TRUE(daemon->listening());

  // Without a constraint, every listed image is inspected. The second image
  // can't be inspected (404) and adds no rows.
  QueryContext context;
  auto rows = genImageLayers(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kImageId);
  EXPECT_EQ(column(rows[0], "layer_order"), "1");
  EXPECT_EQ(column(rows[0], "layer_id"), kLayer1);
  EXPECT_EQ(column(rows[1], "layer_order"), "2");
  EXPECT_EQ(column(rows[1], "layer_id"), kLayer2);
  EXPECT_EQ(daemon->requests(),
            (std::vector<std::string>{"/images/json",
                                      "/images/" + kImageId + "/json",
                                      "/images/" + kImage2Id + "/json"}));

  context.constraints["id"].add(Constraint(EQUALS, kImageId));
  EXPECT_EQ(genImageLayers(context).size(), 2U);
  EXPECT_EQ(daemon->requests().back(), "/images/" + kImageId + "/json");
}

TEST_F(DockerTablesTests, test_image_history) {
  auto daemon = startDaemon({
      {"/images/json", kImageList},
      {"/images/{IMAGE}/history", R"json([
        {
          "Id": "sha256:{IMAGE}",
          "Created": 1717000000,
          "CreatedBy": "/bin/sh -c #(nop)  CMD [\"nginx\" \"-g\" \"daemon off;\"]",
          "Tags": ["nginx:1.27", "nginx:latest"],
          "Size": 0,
          "Comment": ""
        },
        {
          "Id": "<missing>",
          "Created": 1716900000,
          "CreatedBy": "RUN /bin/sh -c apt-get update # buildkit",
          "Tags": null,
          "Size": 1234,
          "Comment": "buildkit.dockerfile.v0"
        }
      ])json"},
  });
  ASSERT_TRUE(daemon->listening());

  QueryContext context;
  auto rows = genImageHistory(context);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(column(rows[0], "id"), kImageId);
  EXPECT_EQ(column(rows[0], "created"), "1717000000");
  EXPECT_EQ(column(rows[0], "size"), "0");
  EXPECT_EQ(column(rows[0], "created_by"),
            "/bin/sh -c #(nop)  CMD [\"nginx\" \"-g\" \"daemon off;\"]");
  EXPECT_EQ(column(rows[0], "tags"), "nginx:1.27,nginx:latest");
  EXPECT_EQ(column(rows[0], "comment"), "");
  EXPECT_EQ(column(rows[1], "id"), kImageId);
  EXPECT_EQ(column(rows[1], "created"), "1716900000");
  EXPECT_EQ(column(rows[1], "size"), "1234");
  EXPECT_EQ(column(rows[1], "created_by"),
            "RUN /bin/sh -c apt-get update # buildkit");
  EXPECT_EQ(column(rows[1], "tags"), "");
  EXPECT_EQ(column(rows[1], "comment"), "buildkit.dockerfile.v0");
}

} // namespace
} // namespace tables
} // namespace osquery
