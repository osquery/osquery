/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/core/core.h>
#include <osquery/core/system.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>

#include <thrift/concurrency/ThreadManager.h>
#include <thrift/protocol/TBinaryProtocol.h>
#include <thrift/server/TThreadedServer.h>
#include <thrift/transport/TBufferTransports.h>

#include <osquery/filesystem/fileops.h>

#ifdef WIN32
#include <osquery/utils/system/windows/users_groups_helpers.h>
#include <thrift/transport/TPipe.h>
#include <thrift/transport/TPipeServer.h>

#else
#include <grp.h>
#include <thrift/transport/TServerSocket.h>
#include <thrift/transport/TSocket.h>
#endif

#include "Extension.h"
#include "ExtensionManager.h"

#include "osquery/extensions/interface.h"

#include <osquery/core/shutdown.h>
#include <osquery/extensions/extensions.h>
#include <osquery/utils/conversions/tryto.h>

#include <boost/chrono/include.hpp>
#include <boost/filesystem.hpp>
#include <boost/optional.hpp>
#include <boost/thread/condition_variable.hpp>

#ifndef WIN32
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>
#endif
#include <boost/thread/lock_types.hpp>
#include <boost/thread/locks.hpp>

namespace osquery {

FLAG(bool, thrift_verbose, false, "Enable the thrift log handler");
FLAG(uint32, thrift_timeout, 300, "Timeout for thrift socket operations");
FLAG(int32,
     thrift_string_size_limit,
     0,
     "Sets the maximum string size allowed in a thrift message, use 0 for "
     "unlimited");

using namespace apache::thrift;
using namespace apache::thrift::protocol;
using namespace apache::thrift::transport;
using namespace apache::thrift::server;
using namespace apache::thrift::concurrency;

#ifdef WIN32
using TPlatformServerSocket = TPipeServer;
using TPlatformSocket = TPipe;
#else
using TPlatformServerSocket = TServerSocket;
using TPlatformSocket = TSocket;
#endif

#ifndef WIN32
namespace {

constexpr std::size_t kMaxGroupBufferSize = 16 * 1024 * 1024;

bool resolveGroup(const std::string& group_str, gid_t& out_gid) {
  if (group_str.empty()) {
    return false;
  }

  std::vector<char> buf(16384);
  struct group grp {};
  struct group* result = nullptr;
  int rc = 0;
  do {
    rc = ::getgrnam_r(group_str.c_str(), &grp, buf.data(), buf.size(), &result);
    if (rc == ERANGE) {
      if (buf.size() >= kMaxGroupBufferSize) {
        return false;
      }
      buf.resize(buf.size() * 2);
    }
  } while (rc == ERANGE);
  if (rc == 0 && result != nullptr) {
    out_gid = result->gr_gid;
    return true;
  }

  if (!std::all_of(group_str.begin(), group_str.end(), [](unsigned char c) {
        return std::isdigit(c) != 0;
      })) {
    return false;
  }

  auto gid_exp = osquery::tryTo<std::uint64_t>(group_str, 10);
  if (gid_exp.isError() ||
      gid_exp.get() >=
          static_cast<std::uint64_t>(std::numeric_limits<gid_t>::max())) {
    return false;
  }
  out_gid = static_cast<gid_t>(gid_exp.get());
  return true;
}

bool validateSocketDirectory(const std::string& socket_path,
                             std::string& error) {
  auto parent = boost::filesystem::path(socket_path).parent_path();
  if (parent.empty()) {
    parent = ".";
  }

  boost::system::error_code ec;
  auto path = boost::filesystem::system_complete(parent, ec);
  if (ec || path.empty()) {
    error = "Invalid extension socket directory: " + parent.string();
    return false;
  }

  const uid_t euid = ::geteuid();
  size_t symlinks = 0;
  while (true) {
    std::vector<boost::filesystem::path> components;
    auto cursor = path;
    while (!cursor.empty() && cursor != cursor.root_path()) {
      components.push_back(cursor);
      cursor = cursor.parent_path();
    }
    std::reverse(components.begin(), components.end());
    bool followed_symlink = false;

    for (size_t index = 0; index < components.size(); ++index) {
      auto current = components[index];

      struct stat path_stat {};
      if (::lstat(current.c_str(), &path_stat) != 0) {
        error = "Cannot stat extension socket directory " + current.string() +
                ": " + std::strerror(errno);
        return false;
      }
      if (path_stat.st_uid != 0 && path_stat.st_uid != euid) {
        error = "Refusing extension socket directory path not owned by root: " +
                current.string();
        return false;
      }

      if (S_ISLNK(path_stat.st_mode)) {
        if (++symlinks > 40) {
          error = "Too many symlinks in extension socket directory path: " +
                  parent.string();
          return false;
        }
        auto target = boost::filesystem::read_symlink(current, ec);
        if (ec || target.empty()) {
          error = "Cannot resolve extension socket directory symlink: " +
                  current.string();
          return false;
        }
        if (target.is_relative()) {
          target = current.parent_path() / target;
        }
        for (size_t remainder = index + 1; remainder < components.size();
             ++remainder) {
          target /= components[remainder].filename();
        }
        // Keep ".." components: collapsing them before the symlinks that
        // precede them are resolved would validate a different directory
        // than the one bind() reaches. The walk lstat()s each prefix, so the
        // kernel resolves any ".." against the real directory.
        path = target;
        followed_symlink = true;
        break;
      }

      if (!S_ISDIR(path_stat.st_mode)) {
        error = "Invalid extension socket directory: " + current.string();
        return false;
      }
      if (index + 1 == components.size() &&
          (path_stat.st_mode & S_IWOTH) != 0) {
        error = "Refusing world-writable extension socket directory: " +
                current.string();
        return false;
      }
      if ((path_stat.st_mode & (S_IWGRP | S_IWOTH)) != 0 &&
          (path_stat.st_mode & S_ISVTX) == 0) {
        error =
            "Refusing writable extension socket directory without sticky "
            "bit: " +
            current.string();
        return false;
      }
    }

    if (!followed_symlink) {
      return true;
    }
  }
}

[[noreturn]] void failSocketSetup(const std::string& path,
                                  const std::string& message) {
  if (!path.empty()) {
    (void)::unlink(path.c_str());
  }
  requestShutdown(EXIT_CATASTROPHIC, message);
  throw TTransportException(TTransportException::NOT_OPEN, message);
}

} // namespace
#endif

class ThriftServerEventHandler : public TServerEventHandler,
                                 boost::noncopyable {
 public:
  ThriftServerEventHandler() : server_is_listening_{false} {}

  void preServe() override {
    boost::unique_lock<boost::mutex> lock(m_);
    server_is_listening_ = true;
    server_is_listening_cv_.notify_all();
  }

  /**
    Waits either until the preServe() function is called,
    so until the TServerSocket has exited from its listen(),
    or a one minute timeout is reached.
    The one minute timeout is there only to mitigate a possible developer error.
  */
  void waitUntilServerIsListening() {
    boost::unique_lock<boost::mutex> lock(m_);
    if (!server_is_listening_cv_.wait_for(
            lock, boost::chrono::minutes(1), [this] {
              return server_is_listening_ || server_start_failed_;
            })) {
      VLOG(1)
          << "Wait for Thrift server listen() has timed out. A tentative of "
             "stopping a server that will never start has been attempted";
    }
  }

  void serverStartFailed() {
    boost::unique_lock<boost::mutex> lock(m_);
    server_start_failed_ = true;
    server_is_listening_cv_.notify_all();
  }

  void reset() {
    boost::unique_lock<boost::mutex> lock(m_);
    server_is_listening_ = false;
    server_start_failed_ = false;
  }

 private:
  boost::condition_variable server_is_listening_cv_;
  boost::mutex m_;
  bool server_is_listening_;
  bool server_start_failed_{false};
};

class ExtensionHandler : virtual public extensions::ExtensionIf,
                         public ExtensionInterface {
 public:
  ExtensionHandler() : ExtensionInterface(0) {}
  explicit ExtensionHandler(RouteUUID uuid) : ExtensionInterface(uuid) {}

 public:
  using ExtensionInterface::ping;
  void ping(extensions::ExtensionStatus& _return) override;

  using ExtensionInterface::call;
  void call(extensions::ExtensionResponse& _return,
            const std::string& registry,
            const std::string& item,
            const extensions::ExtensionPluginRequest& request) override;

  using ExtensionInterface::shutdown;
  void shutdown() override;

 protected:
  /// UUID accessor.
  RouteUUID getUUID() const;
};

#ifdef WIN32
#pragma warning(push, 3)
#pragma warning(disable : 4250)
#endif

class ExtensionManagerHandler : virtual public extensions::ExtensionManagerIf,
                                public ExtensionManagerInterface,
                                public ExtensionHandler {
 public:
  ExtensionManagerHandler() = default;

 public:
  using ExtensionManagerInterface::extensions;
  void extensions(extensions::InternalExtensionList& _return) override;

  using ExtensionManagerInterface::options;
  void options(extensions::InternalOptionList& _return) override;

  using ExtensionManagerInterface::registerExtension;
  void registerExtension(
      extensions::ExtensionStatus& _return,
      const extensions::InternalExtensionInfo& info,
      const extensions::ExtensionRegistry& registry) override;

  using ExtensionManagerInterface::deregisterExtension;
  void deregisterExtension(extensions::ExtensionStatus& _return,
                           const extensions::ExtensionRouteUUID uuid) override;

  using ExtensionManagerInterface::query;
  void query(extensions::ExtensionResponse& _return,
             const std::string& sql) override;

  using ExtensionManagerInterface::getQueryColumns;
  void getQueryColumns(extensions::ExtensionResponse& _return,
                       const std::string& sql) override;

 public:
  using ExtensionHandler::call;
  using ExtensionHandler::ping;
  using ExtensionHandler::shutdown;
};

#ifdef WIN32
#pragma warning(pop)
#endif

struct ImplExtensionRunner {
  std::shared_ptr<TServerTransport> transport;
  std::shared_ptr<TThreadedServer> server;
  std::shared_ptr<TProcessor> processor;
  std::shared_ptr<ThriftServerEventHandler> server_event_handler;
};

struct ImplExtensionClient {
  std::shared_ptr<extensions::ExtensionClient> e;
  std::shared_ptr<extensions::ExtensionManagerClient> em;

  std::shared_ptr<TBufferedTransport> transport;
  std::shared_ptr<TPlatformSocket> socket;
};

void ExtensionHandler::ping(extensions::ExtensionStatus& _return) {
  auto s = ExtensionInterface::ping();
  _return.code = (int)extensions::ExtensionCode::EXT_SUCCESS;
  _return.uuid = s.getCode();
  _return.message = s.getMessage();
}

void ExtensionHandler::call(extensions::ExtensionResponse& _return,
                            const std::string& registry,
                            const std::string& item,
                            const extensions::ExtensionPluginRequest& request) {
  PluginRequest plugin_request;
  for (const auto& request_item : request) {
    // Create a PluginRequest from an ExtensionPluginRequest.
    plugin_request[request_item.first] = request_item.second;
  }

  PluginResponse response;
  auto s = ExtensionInterface::call(registry, item, plugin_request, response);
  _return.status.code = s.getCode();
  _return.status.message = s.getMessage();
  _return.status.uuid = getUUID();

  if (s.ok()) {
    for (const auto& response_item : response) {
      // Translate a PluginResponse to an ExtensionPluginResponse.
      _return.response.push_back(response_item);
    }
  }
}

void ExtensionHandler::shutdown() {}

RouteUUID ExtensionHandler::getUUID() const {
  return uuid_;
}

void ExtensionManagerHandler::extensions(
    extensions::InternalExtensionList& _return) {
  //_return = ExtensionManagerInterface::extensions();
  auto extensions = ExtensionManagerInterface::extensions();
  for (const auto& extension : extensions) {
    auto& ext = _return[extension.first];
    ext.min_sdk_version = extension.second.min_sdk_version;
    ext.version = extension.second.version;
    ext.sdk_version = extension.second.sdk_version;
    ext.name = extension.second.name;
  }
}

void ExtensionManagerHandler::options(extensions::InternalOptionList& _return) {
  auto options = ExtensionManagerInterface::options();
  for (const auto& option : options) {
    _return[option.first].value = option.second.value;
    _return[option.first].default_value = option.second.default_value;
    _return[option.first].type = option.second.type;
  }
}

void ExtensionManagerHandler::registerExtension(
    extensions::ExtensionStatus& _return,
    const extensions::InternalExtensionInfo& info,
    const extensions::ExtensionRegistry& registry) {
  extensions::ExtensionRegistry er;
  for (const auto& rt : registry) {
    er[rt.first] = rt.second;
  }

  RouteUUID uuid;
  auto s = ExtensionManagerInterface::registerExtension(
      {info.name, info.version, info.sdk_version, info.min_sdk_version},
      er,
      uuid);
  _return.message = s.getMessage();
  if (s.ok()) {
    _return.code = (int)extensions::ExtensionCode::EXT_SUCCESS;
    _return.uuid = uuid;
  } else {
    _return.code = (int)extensions::ExtensionCode::EXT_FAILED;
  }
}

void ExtensionManagerHandler::deregisterExtension(
    extensions::ExtensionStatus& _return,
    const extensions::ExtensionRouteUUID uuid) {
  auto s = ExtensionManagerInterface::deregisterExtension(uuid);
  _return.message = s.getMessage();
  if (s.ok()) {
    _return.code = (int)extensions::ExtensionCode::EXT_SUCCESS;
    _return.uuid = getUUID();
  } else {
    _return.code = (int)extensions::ExtensionCode::EXT_FAILED;
  }
}

void ExtensionManagerHandler::query(extensions::ExtensionResponse& _return,
                                    const std::string& sql) {
  QueryData qd;
  auto s = ExtensionManagerInterface::query(sql, qd);
  for (auto& row : qd) {
    _return.response.emplace_back(std::move(row));
  }
  _return.status.message = s.getMessage();
  if (s.ok()) {
    _return.status.code = (int)extensions::ExtensionCode::EXT_SUCCESS;
    _return.status.uuid = getUUID();
  } else {
    _return.status.code = (int)extensions::ExtensionCode::EXT_FAILED;
  }
}

void ExtensionManagerHandler::getQueryColumns(
    extensions::ExtensionResponse& _return, const std::string& sql) {
  QueryData qd;
  auto s = ExtensionManagerInterface::getQueryColumns(sql, qd);
  for (auto& row : qd) {
    _return.response.emplace_back(std::move(row));
  }
  _return.status.message = s.getMessage();
  if (s.ok()) {
    _return.status.code = (int)extensions::ExtensionCode::EXT_SUCCESS;
    _return.status.uuid = getUUID();
  } else {
    _return.status.code = (int)extensions::ExtensionCode::EXT_FAILED;
  }
}

ExtensionRunnerInterface::~ExtensionRunnerInterface() {
#ifndef WIN32
  if (!path_.empty()) {
    (void)::unlink(path_.c_str());
  }
#else
  // Only remove the socket file; removal is recursive, so a directory
  // at this path must be left alone (#8090).
  if (!isDirectory(path_).ok()) {
    removePath(path_);
  }
#endif
};

ExtensionRunnerInterface::ExtensionRunnerInterface()
    : server_{std::make_unique<ImplExtensionRunner>()} {}

void ExtensionRunnerInterface::serve() {
  try {
    server_->server->serve();
  } catch (...) {
    if (server_->transport != nullptr) {
      server_->transport->close();
    }
    if (server_->server_event_handler != nullptr) {
      server_->server_event_handler->serverStartFailed();
    }
    throw;
  }
}

void ExtensionRunnerInterface::connect() {
#ifdef WIN32
  // Specify a security descriptor string, in SDDL format, that allows RW access
  // (to the named pipe) only to the System and the Built-in Administrators.
  std::string sddlString = "D:(A;;FA;;;SY)(A;;FA;;;BA)";

  // Attempt to get the current user's SID and also allow RW access to that.
  auto ptuSmartPtr = getCurrentUserInfo();
  if (ptuSmartPtr) {
    PTOKEN_USER ptu = reinterpret_cast<PTOKEN_USER>(ptuSmartPtr.get());
    const std::string& userSid = psidToString(ptu->User.Sid);
    sddlString += "(A;;FA;;;" + userSid + ")";
  } else {
    VLOG(1) << "Failed to allow current user access to the Thrift server "
               "(named pipe). Extensions must run as Administrator.";
  }

  const std::string& securityDescriptor = sddlString;
  uint32_t bufsize = 1024;
  server_->transport = std::make_shared<TPlatformServerSocket>(
      path_, bufsize, TPIPE_SERVER_MAX_CONNS_DEFAULT, securityDescriptor);
#else
  boost::optional<gid_t> socket_group;
  if (manager_ && !osquery::FLAGS_extensions_socket_group.empty()) {
    std::string error;
    if (!validateSocketDirectory(path_, error)) {
      failSocketSetup("", error);
    }

    gid_t gid = 0;
    if (!resolveGroup(osquery::FLAGS_extensions_socket_group, gid)) {
      failSocketSetup("",
                      "Invalid extensions_socket_group: " +
                          osquery::FLAGS_extensions_socket_group);
    }
    socket_group = gid;
  }

  auto transport_socket = std::make_shared<TPlatformServerSocket>(path_);

  // bind() creates the socket with permissions derived from the process
  // umask. Restrict it to the owner (or owner and configured group on the
  // manager socket), as the Windows named pipe's SDDL restricts access to
  // SYSTEM and Administrators. Thrift runs this callback after bind() and
  // before listen(), so the socket never accepts a connection with wider
  // permissions.
  transport_socket->setListenCallback(
      [path = path_, socket_group](THRIFT_SOCKET) {
        const auto* group = socket_group ? &socket_group.get() : nullptr;
        auto mode = socket_group ? (S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP)
                                 : (S_IRUSR | S_IWUSR);
        if (!platformChmodSocket(path, mode, group)) {
          int err = errno;
          auto message = "Failed to secure extension socket " + path + ": " +
                         std::strerror(err);
          if (socket_group) {
            failSocketSetup(path, message);
          }
          LOG(ERROR) << message;
        }
      });
  server_->transport = std::move(transport_socket);
#endif

  // Construct the service's transport, protocol, thread pool.
  auto transport_fac = std::make_shared<TBufferedTransportFactory>();
  auto protocol_fac = std::make_shared<TBinaryProtocolFactory>();
  protocol_fac->setStringSizeLimit(FLAGS_thrift_string_size_limit);

  server_->server = std::make_shared<TThreadedServer>(
      server_->processor, server_->transport, transport_fac, protocol_fac);

  server_->server_event_handler = std::make_shared<ThriftServerEventHandler>();
  server_->server->setServerEventHandler(server_->server_event_handler);
}

void ExtensionRunnerInterface::init(RouteUUID uuid, bool manager) {
  manager_ = manager;

  // Create the thrift instances.
  if (!manager_) {
    auto handler = std::make_shared<ExtensionHandler>(uuid);
    server_->processor =
        std::make_shared<extensions::ExtensionProcessor>(handler);
  } else {
    auto handler = std::make_shared<ExtensionManagerHandler>();
    server_->processor =
        std::make_shared<extensions::ExtensionManagerProcessor>(handler);
  }
  // Set the global output function for thrift
  if (FLAGS_thrift_verbose) {
    TOutput::instance().setOutputFunction(
        [](const char* message) -> void { VLOG(1) << "Thrift: " << message; });
  } else {
    TOutput::instance().setOutputFunction([](const char* message) -> void {});
  }
}

void ExtensionRunnerInterface::stopServer() {
  // In most cases the service thread has started before the stop request.
  if (server_->server != nullptr) {
    server_->server_event_handler->waitUntilServerIsListening();
    server_->server_event_handler->reset();
    server_->server->stop();
  }
}

void ExtensionRunnerInterface::stopServerManager() {
  if (server_->server != nullptr) {
    removeStalePaths(path_);
  }
}

void ExtensionClientCore::init(const std::string& path, bool manager) {
  path_ = path;
  manager_ = manager;

  client_ = std::make_unique<ImplExtensionClient>();
  client_->socket = std::make_shared<TPlatformSocket>(path);
  client_->transport = std::make_shared<TBufferedTransport>(client_->socket);
  auto protocol = std::make_shared<TBinaryProtocol>(client_->transport);

  if (!manager_) {
    client_->e = std::make_shared<extensions::ExtensionClient>(protocol);
  } else {
    client_->em =
        std::make_shared<extensions::ExtensionManagerClient>(protocol);
  }

  (void)client_->transport->open();
}

ExtensionClientCore::~ExtensionClientCore() {
  try {
    client_->transport->close();
  } catch (const std::exception& /* e */) {
    // The transport/socket may have exited.
  }
}

void ExtensionClientCore::setTimeouts(size_t timeouts) {
#if !defined(WIN32)
  // Windows TPipe does not support timeouts.
  client_->socket->setRecvTimeout(timeouts * 1000);
  client_->socket->setSendTimeout(timeouts * 1000);
#endif
}

bool ExtensionClientCore::manager() {
  return manager_;
}

ExtensionClient::ExtensionClient(const std::string& path, size_t timeout) {
  init(path, false);
  setTimeouts(timeout == 0 ? FLAGS_thrift_timeout : timeout);
}

ExtensionManagerClient::ExtensionManagerClient(const std::string& path,
                                               size_t timeout) {
  init(path, true);
  setTimeouts(timeout == 0 ? FLAGS_thrift_timeout : timeout);
}

Status ExtensionClient::ping() {
  extensions::ExtensionStatus status;
  auto client = manager() ? client_->em : client_->e;
  client->ping(status);
  if (status.code != (int)extensions::ExtensionCode::EXT_FAILED) {
    return Status(0, status.message);
  }
  return Status(1);
}

Status ExtensionClient::call(const std::string& registry,
                             const std::string& item,
                             const PluginRequest& request,
                             PluginResponse& response) {
  extensions::ExtensionResponse er;
  auto client = manager() ? client_->em : client_->e;
  client->call(er, registry, item, request);
  for (const auto& r : er.response) {
    response.push_back(r);
  }

  return Status(er.status.code, er.status.message);
}

void ExtensionClient::shutdown() {
  auto client = manager() ? client_->em : client_->e;
  client->shutdown();
}

ExtensionList ExtensionManagerClient::extensions() {
  ExtensionList el;
  extensions::InternalExtensionList iel;
  client_->em->extensions(iel);
  for (const auto& extension : iel) {
    auto& ext = el[extension.first];
    ext.min_sdk_version = extension.second.min_sdk_version;
    ext.version = extension.second.version;
    ext.sdk_version = extension.second.sdk_version;
    ext.name = extension.second.name;
  }
  return el;
}

OptionList ExtensionManagerClient::options() {
  OptionList ol;
  extensions::InternalOptionList iol;
  client_->em->options(iol);
  for (const auto& option : iol) {
    auto& opt = option.second;
    ol[option.first] = {opt.value, opt.default_value, opt.type};
  }
  return ol;
}

Status ExtensionManagerClient::registerExtension(
    const ExtensionInfo& info,
    const extensions::ExtensionRegistry& registry,
    RouteUUID& uuid) {
  extensions::InternalExtensionInfo iei;
  iei.name = info.name;
  iei.version = info.version;
  iei.sdk_version = info.sdk_version;
  iei.min_sdk_version = info.min_sdk_version;
  extensions::ExtensionStatus status;
  client_->em->registerExtension(status, iei, registry);
  uuid = status.uuid;
  return Status(status.code, status.message);
}

Status ExtensionManagerClient::query(const std::string& sql, QueryData& qd) {
  extensions::ExtensionResponse er;
  client_->em->query(er, sql);
  for (const auto& row : er.response) {
    qd.push_back(row);
  }

  return Status(er.status.code, er.status.message);
}

Status ExtensionManagerClient::getQueryColumns(const std::string& sql,
                                               QueryData& qd) {
  extensions::ExtensionResponse er;
  client_->em->getQueryColumns(er, sql);
  for (const auto& row : er.response) {
    qd.push_back(row);
  }

  return Status(er.status.code, er.status.message);
}

Status ExtensionManagerClient::deregisterExtension(RouteUUID uuid) {
  extensions::ExtensionStatus status;
  client_->em->deregisterExtension(status, uuid);
  return Status(status.code, status.message);
}

ExtensionClient::~ExtensionClient() {}

ExtensionManagerClient::~ExtensionManagerClient() {}
} // namespace osquery
