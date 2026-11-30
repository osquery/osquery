/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <grpcpp/grpcpp.h>

#include <osquery/core/flags.h>
#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/applications/linux/containerd.h>
#include <osquery/utils/json/json.h>

#include <containerd/containers.grpc.pb.h>
#include <containerd/content.grpc.pb.h>
#include <containerd/images.grpc.pb.h>
#include <containerd/introspection.grpc.pb.h>
#include <containerd/namespace.grpc.pb.h>
#include <containerd/snapshots.grpc.pb.h>
#include <containerd/tasks.grpc.pb.h>

// Include Linux-specific functionality for reading namespace information
#include <osquery/filesystem/linux/proc.h>

#include <sys/stat.h>

#include <charconv>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string_view>
#include <typeindex>
#include <unordered_map>

namespace osquery {

/**
 * @brief Containerd UNIX domain socket path.
 *
 * By default containerd creates UNIX domain socket at
 * /run/containerd/containerd.sock. If containerd is configured to use a
 * different path, specify that path.
 */
FLAG(string,
     containerd_socket,
     "/run/containerd/containerd.sock",
     "Containerd UNIX domain socket path");

/**
 * @brief Containerd namespace to query.
 *
 * Containerd uses namespaces to isolate containers. By default, all namespaces
 * are queried. Set this flag to query a specific namespace like "default" for
 * ctr command or "k8s.io" for Kubernetes.
 */
FLAG(string,
     containerd_namespace,
     "",
     "Containerd namespace to query (empty = all namespaces)");

namespace tables {

std::optional<std::vector<std::string>> namespaceFilter(
    const std::string& flag_namespace, const QueryContext& context) {
  std::set<std::string> constrained;
  if (auto it = context.constraints.find("namespace");
      it != context.constraints.end() && it->second.exists(EQUALS)) {
    constrained = it->second.getAll(EQUALS);
  }

  if (!flag_namespace.empty()) {
    if (!constrained.empty() && constrained.count(flag_namespace) == 0) {
      return std::vector<std::string>{};
    }
    return std::vector<std::string>{flag_namespace};
  }
  if (!constrained.empty()) {
    return std::vector<std::string>(constrained.begin(), constrained.end());
  }
  return std::nullopt;
}

namespace {

// Timeout for gRPC calls to prevent indefinite blocking on unresponsive
// containerd
constexpr auto kGrpcTimeoutSeconds = 5;

// Upper bound on a single gRPC response. gRPC defaults to 4 MiB; a busy k8s
// node accumulates enough container metadata (OCI specs, labels) that the unary
// ListContainers response exceeds it and the client drops the message before
// any row is seen. Container listing is streamed (ListStream) to avoid this
// ceiling entirely; this bound only guards the remaining unary calls (images,
// tasks, namespaces) and is kept finite for memory safety.
constexpr int kMaxRecvMessageBytes = 128 * 1024 * 1024;

// Upper bound on an index/manifest blob read for image size discovery, in line
// with containerd's MaxManifestSize. containerd applies that only to the
// top-level manifest it resolves from a registry, so a child manifest or an
// imported image can still point at an arbitrarily large blob.
constexpr int64_t kMaxManifestBytes = 4 * 1024 * 1024;

// Boolean string representations for table columns
constexpr const char* kBoolTrue = "1";
constexpr const char* kBoolFalse = "0";

/**
 * @brief Configure a gRPC ClientContext with a timeout deadline.
 *
 * This prevents indefinite blocking if containerd becomes unresponsive.
 * Without a timeout, a hanging containerd could cause osquery to hang.
 *
 * Note: Uses out-parameter pattern because grpc::ClientContext is non-copyable.
 *
 * @param context ClientContext to configure (out parameter)
 * @param namespace_name Optional containerd namespace to add as metadata
 */
void createContextWithTimeout(grpc::ClientContext& context,
                              const std::string& namespace_name = "") {
  auto deadline = std::chrono::system_clock::now() +
                  std::chrono::seconds(kGrpcTimeoutSeconds);
  context.set_deadline(deadline);

  if (!namespace_name.empty()) {
    context.AddMetadata("containerd-namespace", namespace_name);
  }
}

/**
 * @brief Create a gRPC channel to containerd with a raised receive-size limit.
 *
 * See kMaxRecvMessageBytes: the default 4 MiB cap rejects large ListContainers
 * responses on busy nodes before any row is read.
 */
[[nodiscard]] std::shared_ptr<grpc::Channel> makeChannel(
    const std::string& address) {
  grpc::ChannelArguments args;
  args.SetMaxReceiveMessageSize(kMaxRecvMessageBytes);
  return grpc::CreateCustomChannel(
      address, grpc::InsecureChannelCredentials(), args);
}

/**
 * @brief RAII wrapper for gRPC channel creation with connection validation and
 * stub caching.
 *
 * Performance optimization: Caches gRPC stubs to avoid repeated stub creation
 * overhead. Stub creation has non-trivial cost, and stubs are called repeatedly
 * in loops across multiple namespaces and snapshotters.
 */
class ContainerdConnection {
 public:
  explicit ContainerdConnection(const std::string& socket_path)
      : socket_address_("unix://" + socket_path),
        channel_(makeChannel(socket_address_)),
        connected_(false) {
    // Without this, every containerd_* query pays the WaitForConnected
    // deadline below on a host that isn't running containerd.
    struct stat st;
    if (stat(socket_path.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode)) {
      VLOG(1) << "No containerd socket at " << socket_path;
      return;
    }

    auto deadline = std::chrono::system_clock::now() + std::chrono::seconds(1);
    connected_ = channel_->WaitForConnected(deadline);

    if (!connected_) {
      VLOG(1) << "Cannot connect to containerd socket: " << socket_address_;
    }
  }

  std::string_view socket_address() const noexcept {
    return socket_address_;
  }

  bool isConnected() const noexcept {
    return connected_;
  }

  /**
   * @brief Get or create cached stub for the given service type.
   *
   * Uses type-based caching to avoid repeated stub creation.
   * Returns false if stub creation fails (e.g., OOM or network timeout).
   *
   * @tparam StubType The gRPC service stub type (e.g., Containers, Images)
   * @param stub_out Output parameter for stub pointer (non-owning, lifetime
   * managed by cache)
   * @return true if stub was successfully retrieved/created, false on failure
   */
  template <typename StubType>
  bool getStub(typename StubType::Stub** stub_out) const {
    if (!stub_out) {
      return false;
    }

    std::type_index type_id(typeid(StubType));

    auto it = stub_cache_.find(type_id);
    if (it != stub_cache_.end()) {
      *stub_out = static_cast<typename StubType::Stub*>(it->second.get());
      return true;
    }

    // Create new stub and store in cache
    // NewStub can return nullptr on failure (OOM, network issues, etc.)
    auto stub = StubType::NewStub(channel_);
    if (!stub) {
      VLOG(1) << "Failed to create gRPC stub for service type";
      return false;
    }

    auto* raw_ptr = stub.get();

    stub_cache_.emplace(type_id,
                        std::shared_ptr<void>(stub.release(), [](void* p) {
                          delete static_cast<typename StubType::Stub*>(p);
                        }));

    *stub_out = raw_ptr;
    return true;
  }

 private:
  std::string socket_address_;
  std::shared_ptr<grpc::Channel> channel_;
  bool connected_;

  // Mutable to allow caching in const methods (const correctness for table
  // generation)
  mutable std::unordered_map<std::type_index, std::shared_ptr<void>>
      stub_cache_;
};

/**
 * @brief RAII guard for gRPC streaming reader to ensure Finish() is always
 * called.
 *
 * This prevents resource leaks when exceptions are thrown during stream
 * processing. Without this guard, if results.push_back() throws (e.g., OOM),
 * the reader's Finish() method would never be called, potentially leaving the
 * gRPC stream in an invalid state.
 *
 * Usage:
 *   auto reader = stub.List(&context, request);
 *   StreamReaderGuard guard(reader);
 *   while (reader->Read(&response)) {
 *     // Process response - may throw
 *   }
 *   grpc::Status status = guard.Finish();  // Explicit finish, guard disabled
 */
template <typename ReaderType>
class StreamReaderGuard {
 public:
  explicit StreamReaderGuard(ReaderType* reader)
      : reader_(reader), finished_(false) {}

  ~StreamReaderGuard() {
    if (!finished_ && reader_) {
      // Finish() in destructor - ignore return status since we can't throw
      reader_->Finish();
    }
  }

  // Disable copy/move - this is a scope guard
  StreamReaderGuard(const StreamReaderGuard&) = delete;
  StreamReaderGuard& operator=(const StreamReaderGuard&) = delete;
  StreamReaderGuard(StreamReaderGuard&&) = delete;
  StreamReaderGuard& operator=(StreamReaderGuard&&) = delete;

  // Explicit finish - disables automatic cleanup
  grpc::Status Finish() {
    finished_ = true;
    return reader_->Finish();
  }

 private:
  ReaderType* reader_;
  bool finished_;
};

/**
 * @brief Helper to format protobuf timestamp to string (seconds since epoch).
 *
 * Performance optimized: Uses C++17 std::to_chars for zero-allocation
 * integer-to-string conversion, ~10x faster than std::to_string.
 */
std::string formatTimestamp(const google::protobuf::Timestamp& timestamp) {
  // Pre-allocate buffer for int64_t (max 20 digits + sign + null terminator)
  char buffer[24];
  auto [ptr, ec] =
      std::to_chars(buffer, buffer + sizeof(buffer), timestamp.seconds());
  if (ec == std::errc{}) {
    return std::string(buffer, ptr - buffer);
  }
  // Fallback on error (should never happen for valid timestamps)
  return "0";
}

/**
 * @brief Helper to convert JSON array to comma-separated string.
 *
 * Performance optimized: pre-calculates total size to avoid O(n²) string
 * reallocations. Critical for containers with many environment variables.
 */
std::string jsonArrayToString(const rapidjson::Value& arr) {
  if (arr.Empty()) {
    return {};
  }

  // Pre-calculate total size to avoid repeated reallocations
  size_t total_size = 0;
  size_t string_count = 0;
  for (rapidjson::SizeType i = 0; i < arr.Size(); ++i) {
    if (arr[i].IsString()) {
      total_size += arr[i].GetStringLength();
      ++string_count;
    }
  }

  if (string_count == 0) {
    return {};
  }

  // Add space for commas (one less than number of strings)
  if (string_count > 1) {
    total_size += (string_count - 1);
  }

  std::string result;
  result.reserve(total_size);

  bool first = true;
  for (rapidjson::SizeType i = 0; i < arr.Size(); ++i) {
    if (arr[i].IsString()) {
      if (!first) {
        result.push_back(',');
      }
      first = false;
      result.append(arr[i].GetString(), arr[i].GetStringLength());
    }
  }

  return result;
}

/**
 * @brief List every namespace known to containerd.
 *
 * Returns the full Namespace messages (name + labels) so both the namespace
 * and namespace-labels tables share one RPC path. On failure returns empty and
 * logs at WARNING: a silently-dropped namespace list hides every container
 * below it, so the failure must be visible without --verbose.
 */
[[nodiscard]] std::vector<containerd::services::namespaces::v1::Namespace>
listNamespaces(const ContainerdConnection& conn) {
  std::vector<containerd::services::namespaces::v1::Namespace> namespaces;

  containerd::services::namespaces::v1::Namespaces::Stub* stub = nullptr;
  if (!conn.getStub<containerd::services::namespaces::v1::Namespaces>(&stub)) {
    LOG(WARNING) << "Failed to create containerd namespaces stub";
    return namespaces;
  }

  containerd::services::namespaces::v1::ListNamespacesRequest request;
  containerd::services::namespaces::v1::ListNamespacesResponse response;
  grpc::ClientContext context;
  createContextWithTimeout(context);

  grpc::Status status = stub->List(&context, request, &response);
  if (!status.ok()) {
    LOG(WARNING) << "Error listing containerd namespaces: "
                 << status.error_message();
    return namespaces;
  }

  namespaces.reserve(response.namespaces_size());
  for (auto& ns : *response.mutable_namespaces()) {
    namespaces.push_back(std::move(ns));
  }
  return namespaces;
}

/**
 * @brief Get list of containerd namespaces to query.
 *
 * See namespaceFilter; when neither the flag nor a constraint narrows the
 * scan, every namespace the daemon reports is queried.
 */
std::vector<std::string> getNamespacesToQuery(
    const ContainerdConnection& conn, const QueryContext& query_context) {
  if (auto filtered =
          namespaceFilter(FLAGS_containerd_namespace, query_context)) {
    return std::move(*filtered);
  }

  std::vector<std::string> namespaces;
  // List all namespaces. On failure listNamespaces returns empty, so we return
  // empty too rather than assuming "default": that namespace is often empty on
  // Kubernetes nodes (containers live under "k8s.io"), so inventing it would
  // silently hide every container.
  for (const auto& ns : listNamespaces(conn)) {
    namespaces.push_back(ns.name());
  }

  return namespaces;
}

/**
 * @brief Map containerd task status enum to string.
 */
std::string mapTaskStatus(containerd::v1::types::Status status) {
  switch (status) {
  case containerd::v1::types::Status::CREATED:
    return "created";
  case containerd::v1::types::Status::RUNNING:
    return "running";
  case containerd::v1::types::Status::STOPPED:
    return "stopped";
  case containerd::v1::types::Status::PAUSED:
    return "paused";
  case containerd::v1::types::Status::PAUSING:
    return "pausing";
  case containerd::v1::types::Status::UNKNOWN:
  default:
    return "unknown";
  }
}

/**
 * @brief Map snapshot kind enum to string.
 */
std::string mapSnapshotKind(containerd::services::snapshots::v1::Kind kind) {
  switch (kind) {
  case containerd::services::snapshots::v1::VIEW:
    return "view";
  case containerd::services::snapshots::v1::ACTIVE:
    return "active";
  case containerd::services::snapshots::v1::COMMITTED:
    return "committed";
  default:
    return "unknown";
  }
}

/**
 * @brief Return the names of the daemon's usable snapshotter plugins.
 *
 * The Introspection Plugins API enumerates every registered snapshotter
 * (overlayfs, devmapper, stargz, nydus, ...), so discovery does not depend on a
 * fixed list of known names. Snapshotters are daemon-global, so this is queried
 * once rather than per namespace. A plugin with init_err set failed to
 * initialize and cannot serve requests, so it is omitted.
 */
std::vector<std::string> getAvailableSnapshotters(
    const ContainerdConnection& conn) {
  std::vector<std::string> result;

  containerd::services::introspection::v1::Introspection::Stub* stub = nullptr;
  if (!conn.getStub<containerd::services::introspection::v1::Introspection>(
          &stub)) {
    LOG(WARNING) << "Failed to create containerd introspection stub";
    return result;
  }

  containerd::services::introspection::v1::PluginsRequest request;
  request.add_filters("type==io.containerd.snapshotter.v1");

  containerd::services::introspection::v1::PluginsResponse response;
  grpc::ClientContext context;
  createContextWithTimeout(context);

  grpc::Status status = stub->Plugins(&context, request, &response);
  if (!status.ok()) {
    LOG(WARNING) << "Error listing containerd plugins: "
                 << status.error_message();
    return result;
  }

  for (const auto& plugin : response.plugins()) {
    // The request filter is advisory; a daemon that ignores it would return
    // other plugin types, so the type is the authoritative check here.
    if (plugin.type() != "io.containerd.snapshotter.v1") {
      continue;
    }
    if (plugin.has_init_err()) {
      VLOG(1) << "Skipping snapshotter " << plugin.id()
              << " that failed to initialize: " << plugin.init_err().message();
      continue;
    }
    result.push_back(plugin.id());
  }

  VLOG(1) << "Found " << result.size() << " usable snapshotters";
  return result;
}

/**
 * @brief Get all tasks for a namespace via gRPC.
 *
 * Fetches all tasks in a namespace with a single gRPC call and returns them
 * indexed by container ID for efficient lookup. This avoids N+1 gRPC calls
 * when querying task information for multiple containers.
 */
std::unordered_map<std::string, containerd::v1::types::Process> getAllTasks(
    const ContainerdConnection& conn, const std::string& namespace_name) {
  std::unordered_map<std::string, containerd::v1::types::Process>
      tasks_by_container;

  containerd::services::tasks::v1::Tasks::Stub* stub = nullptr;
  if (!conn.getStub<containerd::services::tasks::v1::Tasks>(&stub)) {
    VLOG(1) << "Failed to create tasks stub";
    return tasks_by_container;
  }

  containerd::services::tasks::v1::ListTasksRequest request;
  // Empty filter returns all tasks in the namespace

  containerd::services::tasks::v1::ListTasksResponse response;
  grpc::ClientContext context;
  createContextWithTimeout(context, namespace_name);

  grpc::Status grpc_status = stub->List(&context, request, &response);

  if (!grpc_status.ok()) {
    VLOG(1) << "Failed to list tasks in namespace " << namespace_name << ": "
            << grpc_status.error_message();
    return tasks_by_container;
  }

  VLOG(1) << "Found " << response.tasks_size() << " tasks in namespace "
          << namespace_name;

  // Index tasks by task ID (which matches container ID) for O(1) lookup
  // Note: task.container_id() is often empty; task.id() contains the actual
  // container identifier
  for (const auto& task : response.tasks()) {
    VLOG(1) << "Task: container_id='" << task.container_id() << "' id='"
            << task.id() << "' pid=" << task.pid()
            << " status=" << task.status();
    tasks_by_container[task.id()] = task;
  }

  return tasks_by_container;
}

/**
 * @brief Template function to extract labels from containerd entities.
 *
 * This generic function works with any containerd entity that has a labels map.
 */
template <typename EntityType, typename IdentifierFunc>
void extractLabelsFromEntity(const EntityType& entity,
                             const std::string& namespace_name,
                             QueryData& results,
                             IdentifierFunc&& addIdentifiers) {
  for (const auto& label : entity.labels()) {
    Row r;
    addIdentifiers(r, entity);
    r["namespace"] = namespace_name;
    r["key"] = label.first;
    r["value"] = label.second;
    results.push_back(r);
  }
}

/**
 * @brief Drain the containers ListStream for a namespace into a vector.
 *
 * ListStream (not the unary List) is used so a single message never aggregates
 * every container's OCI spec past gRPC's receive-size limit. The RPC deadline
 * (createContextWithTimeout) exists to bound a stalled containerd, so it must
 * cover only the stream I/O: callers do the per-container work (/proc lookups,
 * OCI-spec parsing) on the returned vector after the RPC closes. Doing that
 * work inside the read loop would charge it against the deadline and silently
 * truncate results on the busy nodes this streaming path targets.
 */
[[nodiscard]] std::vector<containerd::services::containers::v1::Container>
listContainers(const ContainerdConnection& conn,
               const std::string& namespace_name,
               const std::set<std::string>& ids = {}) {
  std::vector<containerd::services::containers::v1::Container> containers;

  containerd::services::containers::v1::Containers::Stub* stub = nullptr;
  if (!conn.getStub<containerd::services::containers::v1::Containers>(&stub)) {
    LOG(WARNING) << "Failed to create containers stub for namespace "
                 << namespace_name;
    return containers;
  }

  containerd::services::containers::v1::ListContainersRequest request;
  // A `WHERE id = ...` / `IN (...)` constraint is pushed to containerd as
  // "id==<value>" filters (OR-combined) so the daemon returns only those
  // containers instead of the full inventory.
  for (const auto& id : ids) {
    request.add_filters("id==" + id);
  }
  grpc::ClientContext context;
  createContextWithTimeout(context, namespace_name);

  auto reader = stub->ListStream(&context, request);
  StreamReaderGuard guard(reader.get());

  containerd::services::containers::v1::ListContainerMessage msg;
  while (reader->Read(&msg)) {
    containers.push_back(std::move(*msg.mutable_container()));
  }

  grpc::Status status = guard.Finish();
  if (!status.ok()) {
    LOG(WARNING) << "Error streaming containerd containers in namespace "
                 << namespace_name << " after " << containers.size()
                 << " streamed; returning a partial list: "
                 << status.error_message();
  }

  return containers;
}

/**
 * @brief List every image in a namespace.
 *
 * On failure returns empty and logs at WARNING so a partial/missing image
 * inventory isn't invisible without --verbose.
 */
[[nodiscard]] std::vector<containerd::services::images::v1::Image> listImages(
    const ContainerdConnection& conn, const std::string& namespace_name) {
  std::vector<containerd::services::images::v1::Image> images;

  containerd::services::images::v1::Images::Stub* stub = nullptr;
  if (!conn.getStub<containerd::services::images::v1::Images>(&stub)) {
    LOG(WARNING) << "Failed to create containerd images stub for namespace "
                 << namespace_name;
    return images;
  }

  containerd::services::images::v1::ListImagesRequest request;
  containerd::services::images::v1::ListImagesResponse response;
  grpc::ClientContext context;
  createContextWithTimeout(context, namespace_name);

  grpc::Status status = stub->List(&context, request, &response);
  if (!status.ok()) {
    LOG(WARNING) << "Error listing containerd images in namespace "
                 << namespace_name << ": " << status.error_message();
    return images;
  }

  images.reserve(response.images_size());
  for (auto& image : *response.mutable_images()) {
    images.push_back(std::move(image));
  }
  return images;
}

/**
 * @brief Read an index/manifest blob by digest, up to kMaxManifestBytes.
 *
 * Returns nullopt on RPC failure (e.g. the blob was garbage-collected between
 * listing and reading) or an oversized blob, and logs at VLOG: a missing blob
 * only degrades the computed image size, it does not make the rest of the row
 * wrong.
 */
[[nodiscard]] std::optional<std::string> readContentBlob(
    const ContainerdConnection& conn,
    const std::string& namespace_name,
    const std::string& digest) {
  containerd::services::content::v1::Content::Stub* stub = nullptr;
  if (!conn.getStub<containerd::services::content::v1::Content>(&stub)) {
    return std::nullopt;
  }

  containerd::services::content::v1::ReadContentRequest request;
  request.set_digest(digest);
  // A zero size streams the whole blob. One byte past the cap lets the daemon
  // stop early while still revealing an oversized blob.
  request.set_size(kMaxManifestBytes + 1);

  grpc::ClientContext context;
  createContextWithTimeout(context, namespace_name);

  auto reader = stub->Read(&context, request);
  StreamReaderGuard guard(reader.get());

  std::string blob;
  containerd::services::content::v1::ReadContentResponse response;
  while (reader->Read(&response)) {
    blob.append(response.data());
  }

  grpc::Status status = guard.Finish();
  if (!status.ok()) {
    VLOG(1) << "Failed to read containerd content blob " << digest
            << " in namespace " << namespace_name << ": "
            << status.error_message();
    return std::nullopt;
  }
  if (static_cast<int64_t>(blob.size()) > kMaxManifestBytes) {
    VLOG(1) << "Skipping containerd content blob " << digest << " in namespace "
            << namespace_name << ": larger than " << kMaxManifestBytes
            << " bytes";
    return std::nullopt;
  }
  return blob;
}

// OCI and Docker media types for the two manifest shapes that carry child
// descriptors. Anything else (an image config, a layer) is a leaf whose size
// is read straight from the descriptor that references it.
bool isImageIndex(std::string_view media_type) {
  return media_type == "application/vnd.oci.image.index.v1+json" ||
         media_type ==
             "application/vnd.docker.distribution.manifest.list.v2+json";
}

bool isImageManifest(std::string_view media_type) {
  return media_type == "application/vnd.oci.image.manifest.v1+json" ||
         media_type == "application/vnd.docker.distribution.manifest.v2+json";
}

// OCI architecture of the running host. A multi-arch image is stored as an
// index of per-platform manifests; `ctr images ls` reports the size of the one
// matching the host, so size discovery selects the same manifest. This table
// is Linux-only, so the OS component is always "linux".
constexpr std::string_view hostOciArch() {
#if defined(__x86_64__)
  return "amd64";
#elif defined(__aarch64__)
  return "arm64";
#else
  return "";
#endif
}

int64_t descriptorSize(const rapidjson::Value& descriptor) {
  if (!descriptor.HasMember("size")) {
    return 0;
  }
  const auto& size = descriptor["size"];
  if (size.IsInt64()) {
    return size.GetInt64();
  }
  if (size.IsUint64()) {
    return static_cast<int64_t>(size.GetUint64());
  }
  return 0;
}

std::string descriptorField(const rapidjson::Value& descriptor,
                            const char* name) {
  if (descriptor.HasMember(name) && descriptor[name].IsString()) {
    return descriptor[name].GetString();
  }
  return "";
}

bool manifestMatchesHost(const rapidjson::Value& manifest) {
  if (!manifest.HasMember("platform") || !manifest["platform"].IsObject()) {
    return false;
  }
  const auto& platform = manifest["platform"];
  const auto os = platform.HasMember("os") && platform["os"].IsString()
                      ? std::string_view(platform["os"].GetString())
                      : std::string_view();
  const auto arch =
      platform.HasMember("architecture") && platform["architecture"].IsString()
          ? std::string_view(platform["architecture"].GetString())
          : std::string_view();
  return os == "linux" && !arch.empty() && arch == hostOciArch();
}

/**
 * @brief Sum of an image's packed content-store blobs.
 *
 * Mirrors containerd's images.Image.Size (what `ctr images ls` prints): every
 * descriptor reachable from the target, with each index narrowed to one entry
 * (see selectIndexManifest). Only index/manifest blobs are read from the
 * content store; config and layer sizes come from the descriptors those
 * manifests list, so the common single-manifest image costs one extra RPC.
 */
int64_t sumContentSize(const ContainerdConnection& conn,
                       const std::string& namespace_name,
                       std::string_view media_type,
                       const std::string& digest,
                       int64_t size,
                       int depth) {
  int64_t total = size;

  // Only an index or manifest references further blobs. Recursion follows
  // index -> manifest (config/layers are summed inline, not recursed); the
  // depth bound leaves headroom for a rare nested index while stopping a
  // self-referential blob from recursing without end.
  constexpr int kMaxManifestDepth = 4;
  if (depth >= kMaxManifestDepth ||
      (!isImageIndex(media_type) && !isImageManifest(media_type))) {
    return total;
  }

  auto blob = readContentBlob(conn, namespace_name, digest);
  if (!blob) {
    return total;
  }

  auto doc = JSON::newObject();
  if (!doc.fromString(*blob) || !doc.doc().IsObject()) {
    VLOG(1) << "Failed to parse containerd manifest JSON for " << digest;
    return total;
  }
  const auto& root = doc.doc();

  if (isImageIndex(media_type)) {
    if (!root.HasMember("manifests") || !root["manifests"].IsArray()) {
      return total;
    }
    if (const auto* manifest = selectIndexManifest(root["manifests"])) {
      total += sumContentSize(conn,
                              namespace_name,
                              descriptorField(*manifest, "mediaType"),
                              descriptorField(*manifest, "digest"),
                              descriptorSize(*manifest),
                              depth + 1);
    }
    return total;
  }

  // Image manifest: add the config blob and every layer blob (all leaves).
  if (root.HasMember("config") && root["config"].IsObject()) {
    total += descriptorSize(root["config"]);
  }
  if (root.HasMember("layers") && root["layers"].IsArray()) {
    for (const auto& layer : root["layers"].GetArray()) {
      if (layer.IsObject()) {
        total += descriptorSize(layer);
      }
    }
  }
  return total;
}

[[nodiscard]] int64_t computeImageSize(
    const ContainerdConnection& conn,
    const std::string& namespace_name,
    const containerd::types::Descriptor& target) {
  return sumContentSize(conn,
                        namespace_name,
                        target.media_type(),
                        target.digest(),
                        target.size(),
                        0);
}

/**
 * @brief Drain the snapshot List stream for one snapshotter into a vector.
 *
 * Like listContainers, the stream is fully drained before callers build rows
 * so per-row work isn't charged against the RPC deadline. NOT_FOUND means the
 * snapshotter isn't configured and is not an error; any other mid-stream
 * failure returns the rows already read and logs at WARNING so an incomplete
 * table isn't invisible without --verbose.
 */
[[nodiscard]] std::vector<containerd::services::snapshots::v1::Info>
listSnapshots(const ContainerdConnection& conn,
              const std::string& namespace_name,
              const std::string& snapshotter) {
  std::vector<containerd::services::snapshots::v1::Info> snapshots;

  containerd::services::snapshots::v1::Snapshots::Stub* stub = nullptr;
  if (!conn.getStub<containerd::services::snapshots::v1::Snapshots>(&stub)) {
    LOG(WARNING) << "Failed to create containerd snapshots stub for namespace "
                 << namespace_name;
    return snapshots;
  }

  containerd::services::snapshots::v1::ListSnapshotsRequest request;
  request.set_snapshotter(snapshotter);

  grpc::ClientContext context;
  createContextWithTimeout(context, namespace_name);

  auto reader = stub->List(&context, request);
  StreamReaderGuard guard(reader.get());

  containerd::services::snapshots::v1::ListSnapshotsResponse response;
  while (reader->Read(&response)) {
    for (auto& info : *response.mutable_info()) {
      snapshots.push_back(std::move(info));
    }
  }

  grpc::Status status = guard.Finish();
  if (!status.ok() && status.error_code() != grpc::StatusCode::NOT_FOUND) {
    LOG(WARNING) << "Error listing snapshots for snapshotter " << snapshotter
                 << " in namespace " << namespace_name << " after "
                 << snapshots.size() << " streamed; returning a partial list: "
                 << status.error_message();
  }
  return snapshots;
}

/**
 * @brief Helper function to query containers in a specific namespace.
 */
void queryContainersInNamespace(const ContainerdConnection& conn,
                                const std::string& namespace_name,
                                const std::set<std::string>& ids,
                                QueryData& results) {
  VLOG(1) << "Querying containerd namespace: " << namespace_name;

  // Fetch all tasks first (single gRPC call) so the loop below avoids N+1
  // task lookups.
  auto tasks_by_container = getAllTasks(conn, namespace_name);

  for (const auto& container : listContainers(conn, namespace_name, ids)) {
    Row r;
    r["id"] = container.id();
    r["namespace"] = namespace_name;
    r["image"] = container.image();
    // name is the container's user-specified id; snapshot_key names the rootfs
    // snapshot, which may differ from the id, so expose it separately.
    r["name"] = container.id();
    r["snapshot_key"] = container.snapshot_key();
    r["runtime"] = container.has_runtime() ? container.runtime().name() : "";
    r["created_at"] = container.has_created_at()
                          ? formatTimestamp(container.created_at())
                          : "";
    r["updated_at"] = container.has_updated_at()
                          ? formatTimestamp(container.updated_at())
                          : "";

    // Look up task information from the pre-fetched map
    // Use empty strings as defaults since containers may exist without running
    // tasks
    std::string task_pid = "";
    std::string task_status = "";
    VLOG(1) << "Looking up task for container id='" << container.id() << "'";
    auto task_it = tasks_by_container.find(container.id());
    if (task_it != tasks_by_container.end()) {
      const auto& process = task_it->second;
      task_pid = std::to_string(process.pid());
      task_status = mapTaskStatus(process.status());
      VLOG(1) << "Found task: pid=" << task_pid << " status=" << task_status;
    } else {
      VLOG(1) << "No task found for container id='" << container.id() << "'";
    }
    r["pid"] = task_pid;
    r["status"] = task_status;

    // Namespace inodes come from /proc/<pid>/ns, so only read them for a task
    // with a live process. A stopped (or not-yet-started) task's reported PID
    // may have been recycled by an unrelated process.
    if (!task_pid.empty() &&
        (task_status == "running" || task_status == "paused" ||
         task_status == "pausing")) {
      ProcessNamespaceList namespace_list;
      if (procGetProcessNamespaces(task_pid, namespace_list).ok()) {
        for (const auto& [ns_type, ns_value] : namespace_list) {
          r[ns_type + "_namespace"] = std::to_string(ns_value);
        }
      } else {
        VLOG(1) << "Failed to retrieve namespace list for container "
                << r["id"];
      }
    }

    results.push_back(r);
  }
}

/**
 * @brief Parse OCI root filesystem specification.
 *
 * Extracts root filesystem configuration including path and readonly flag.
 */
void parseOCIRootSpec(const rapidjson::Value& root_obj, Row& r) {
  if (root_obj.HasMember("path") && root_obj["path"].IsString()) {
    r["root_path"] = root_obj["path"].GetString();
  }
  if (root_obj.HasMember("readonly") && root_obj["readonly"].IsBool()) {
    r["root_readonly"] =
        root_obj["readonly"].GetBool() ? kBoolTrue : kBoolFalse;
  }
}

/**
 * @brief Parse OCI process specification.
 *
 * Extracts process configuration including terminal settings, working
 * directory, command arguments, and environment variables.
 */
void parseOCIProcessSpec(const rapidjson::Value& process_obj, Row& r) {
  if (process_obj.HasMember("terminal") && process_obj["terminal"].IsBool()) {
    r["process_terminal"] =
        process_obj["terminal"].GetBool() ? kBoolTrue : kBoolFalse;
  }
  if (process_obj.HasMember("cwd") && process_obj["cwd"].IsString()) {
    r["process_cwd"] = process_obj["cwd"].GetString();
  }
  if (process_obj.HasMember("args") && process_obj["args"].IsArray()) {
    r["process_args"] = jsonArrayToString(process_obj["args"]);
  }
  if (process_obj.HasMember("env") && process_obj["env"].IsArray()) {
    r["process_env"] = jsonArrayToString(process_obj["env"]);
  }
}

/**
 * @brief Parse OCI Linux-specific specification.
 *
 * Extracts Linux-specific security settings including readonly and masked
 * paths.
 */
void parseOCILinuxSpec(const rapidjson::Value& linux_obj, Row& r) {
  if (linux_obj.HasMember("readonlyPaths") &&
      linux_obj["readonlyPaths"].IsArray()) {
    r["linux_readonly_paths"] = jsonArrayToString(linux_obj["readonlyPaths"]);
  }
  if (linux_obj.HasMember("maskedPaths") &&
      linux_obj["maskedPaths"].IsArray()) {
    r["linux_masked_paths"] = jsonArrayToString(linux_obj["maskedPaths"]);
  }
}

/**
 * @brief Parse OCI spec from JSON and populate row.
 *
 * Orchestrates parsing of different OCI spec sections by delegating to
 * specialized helper functions.
 */
void parseOCISpec(const google::protobuf::Any& spec_any,
                  const std::string& container_id,
                  const std::string& namespace_name,
                  Row& r) {
  r["id"] = container_id;
  r["namespace"] = namespace_name;

  // Initialize with empty values
  r["oci_version"] = "";
  r["root_path"] = "";
  r["root_readonly"] = kBoolFalse;
  r["hostname"] = "";
  r["process_terminal"] = kBoolFalse;
  r["process_cwd"] = "";
  r["process_args"] = "";
  r["process_env"] = "";
  r["linux_readonly_paths"] = "";
  r["linux_masked_paths"] = "";

  auto doc = JSON::newObject();
  if (!doc.fromString(spec_any.value()) || !doc.doc().IsObject()) {
    VLOG(1) << "Failed to parse OCI spec JSON for container " << container_id;
    return;
  }

  const auto& root = doc.doc();

  // Extract top-level fields
  if (root.HasMember("ociVersion") && root["ociVersion"].IsString()) {
    r["oci_version"] = root["ociVersion"].GetString();
  }
  if (root.HasMember("hostname") && root["hostname"].IsString()) {
    r["hostname"] = root["hostname"].GetString();
  }

  // Delegate to specialized parsers for each section
  if (root.HasMember("root") && root["root"].IsObject()) {
    parseOCIRootSpec(root["root"], r);
  }

  if (root.HasMember("process") && root["process"].IsObject()) {
    parseOCIProcessSpec(root["process"], r);
  }

  if (root.HasMember("linux") && root["linux"].IsObject()) {
    parseOCILinuxSpec(root["linux"], r);
  }
}

/**
 * @brief Helper function to query container specs in a specific namespace.
 */
void queryContainerSpecsInNamespace(const ContainerdConnection& conn,
                                    const std::string& namespace_name,
                                    const std::set<std::string>& ids,
                                    QueryData& results) {
  for (const auto& container : listContainers(conn, namespace_name, ids)) {
    if (container.has_spec()) {
      Row r;
      parseOCISpec(container.spec(), container.id(), namespace_name, r);
      results.push_back(r);
    } else {
      VLOG(1) << "Container " << container.id() << " has no spec field";
    }
  }
}

} // anonymous namespace

const rapidjson::Value* selectIndexManifest(const rapidjson::Value& manifests) {
  const rapidjson::Value* platformless = nullptr;
  for (const auto& manifest : manifests.GetArray()) {
    if (!manifest.IsObject()) {
      continue;
    }
    if (manifestMatchesHost(manifest)) {
      return &manifest;
    }
    if (platformless == nullptr &&
        (!manifest.HasMember("platform") || manifest["platform"].IsNull())) {
      platformless = &manifest;
    }
  }
  return platformless;
}

/**
 * @brief Entry point for containerd_containers table.
 */
QueryData genContainerdContainers(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  QueryData results;
  const auto namespaces = getNamespacesToQuery(conn, context);

  // Reserve space: reasonable estimate of 10 containers per namespace
  results.reserve(namespaces.size() * 10);

  const auto ids = context.constraints["id"].getAll(EQUALS);
  for (const auto& ns : namespaces) {
    queryContainersInNamespace(conn, ns, ids, results);
  }

  VLOG(1) << "Completed query, returned " << results.size() << " rows";
  return results;
}

/**
 * @brief Entry point for containerd_namespaces table.
 */
QueryData genContainerdNamespaces(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = listNamespaces(conn);

  QueryData results;
  results.reserve(namespaces.size());
  for (const auto& ns : namespaces) {
    Row r;
    r["name"] = ns.name();
    results.push_back(r);
  }

  return results;
}

/**
 * @brief Entry point for containerd_images table.
 */
QueryData genContainerdImages(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = getNamespacesToQuery(conn, context);

  QueryData results;
  // Reserve space: estimate 5 images per namespace
  results.reserve(namespaces.size() * 5);

  for (const auto& namespace_name : namespaces) {
    for (const auto& image : listImages(conn, namespace_name)) {
      Row r;
      r["name"] = image.name();
      r["namespace"] = namespace_name;

      if (image.has_target()) {
        r["digest"] = image.target().digest();
        // Costs one or more content-store reads per image; skip when unused.
        if (context.isColumnUsed("size_bytes")) {
          r["size_bytes"] = std::to_string(
              computeImageSize(conn, namespace_name, image.target()));
        }
        r["media_type"] = image.target().media_type();
      } else {
        r["digest"] = "";
        r["size_bytes"] = "0";
        r["media_type"] = "";
      }

      r["created_at"] =
          image.has_created_at() ? formatTimestamp(image.created_at()) : "";
      r["updated_at"] =
          image.has_updated_at() ? formatTimestamp(image.updated_at()) : "";

      results.push_back(r);
    }
  }

  return results;
}

/**
 * @brief Entry point for containerd_snapshots table.
 */
QueryData genContainerdSnapshots(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = getNamespacesToQuery(conn, context);

  // Snapshotters are daemon-global, so discover them once rather than per
  // namespace.
  const auto snapshotters = getAvailableSnapshotters(conn);

  QueryData results;
  // Reserve space: estimate 20 snapshots per namespace per snapshotter
  results.reserve(namespaces.size() * snapshotters.size() * 20);

  for (const auto& namespace_name : namespaces) {
    for (const auto& snapshotter : snapshotters) {
      for (const auto& info :
           listSnapshots(conn, namespace_name, snapshotter)) {
        Row r;
        r["name"] = info.name();
        r["namespace"] = namespace_name;
        r["snapshotter"] = snapshotter;
        r["parent"] = info.parent();
        r["kind"] = mapSnapshotKind(info.kind());
        r["created_at"] =
            info.has_created_at() ? formatTimestamp(info.created_at()) : "";
        r["updated_at"] =
            info.has_updated_at() ? formatTimestamp(info.updated_at()) : "";

        results.push_back(r);
      }
    }
  }

  return results;
}

/**
 * @brief Entry point for containerd_container_labels table.
 */
QueryData genContainerdContainerLabels(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = getNamespacesToQuery(conn, context);

  QueryData results;
  // Reserve space: estimate 10 containers * 5 labels per namespace
  results.reserve(namespaces.size() * 50);

  const auto ids = context.constraints["id"].getAll(EQUALS);
  for (const auto& namespace_name : namespaces) {
    for (const auto& container : listContainers(conn, namespace_name, ids)) {
      extractLabelsFromEntity(
          container, namespace_name, results, [](Row& r, const auto& c) {
            r["id"] = c.id();
          });
    }
  }

  return results;
}

/**
 * @brief Entry point for containerd_namespace_labels table.
 */
QueryData genContainerdNamespaceLabels(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = listNamespaces(conn);

  QueryData results;
  // Reserve space: estimate 3 labels per namespace
  results.reserve(namespaces.size() * 3);

  for (const auto& ns : namespaces) {
    extractLabelsFromEntity(ns, ns.name(), results, [](Row& r, const auto& n) {
      r["name"] = n.name();
    });
  }

  return results;
}

/**
 * @brief Entry point for containerd_image_labels table.
 */
QueryData genContainerdImageLabels(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = getNamespacesToQuery(conn, context);

  QueryData results;
  // Reserve space: estimate 5 images * 3 labels per namespace
  results.reserve(namespaces.size() * 15);

  for (const auto& namespace_name : namespaces) {
    for (const auto& image : listImages(conn, namespace_name)) {
      extractLabelsFromEntity(
          image, namespace_name, results, [](Row& r, const auto& i) {
            r["name"] = i.name();
          });
    }
  }

  return results;
}

/**
 * @brief Entry point for containerd_snapshot_labels table.
 */
QueryData genContainerdSnapshotLabels(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = getNamespacesToQuery(conn, context);

  // Snapshotters are daemon-global, so discover them once rather than per
  // namespace.
  const auto snapshotters = getAvailableSnapshotters(conn);

  QueryData results;
  // Reserve space: estimate 20 snapshots * 2 labels per namespace per
  // snapshotter
  results.reserve(namespaces.size() * snapshotters.size() * 40);

  for (const auto& namespace_name : namespaces) {
    for (const auto& snapshotter : snapshotters) {
      for (const auto& info :
           listSnapshots(conn, namespace_name, snapshotter)) {
        // Use extractLabelsFromEntity with a lambda that captures snapshotter
        extractLabelsFromEntity(
            info,
            namespace_name,
            results,
            [&snapshotter](Row& r, const auto& snapshot_info) {
              r["name"] = snapshot_info.name();
              r["snapshotter"] = snapshotter;
            });
      }
    }
  }

  return results;
}

/**
 * @brief Entry point for containerd_container_specs table.
 */
QueryData genContainerdContainerSpecs(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = getNamespacesToQuery(conn, context);

  QueryData results;
  // Reserve space: estimate 10 containers per namespace
  results.reserve(namespaces.size() * 10);

  const auto ids = context.constraints["id"].getAll(EQUALS);
  for (const auto& ns : namespaces) {
    queryContainerSpecsInNamespace(conn, ns, ids, results);
  }

  return results;
}

/**
 * @brief Entry point for containerd_container_envs table.
 *
 * One row per environment variable. OCI process.env entries are "KEY=VALUE"
 * strings; split on the first '=' so values may themselves contain '='. This
 * row-per-variable shape is lossless (unlike the comma-joined process_env
 * column on containerd_container_specs) and mirrors docker_container_envs.
 */
QueryData genContainerdContainerEnvs(QueryContext& context) {
  ContainerdConnection conn(FLAGS_containerd_socket);
  if (!conn.isConnected()) {
    return {};
  }

  const auto namespaces = getNamespacesToQuery(conn, context);

  QueryData results;
  const auto ids = context.constraints["id"].getAll(EQUALS);
  for (const auto& ns : namespaces) {
    for (const auto& container : listContainers(conn, ns, ids)) {
      if (!container.has_spec()) {
        continue;
      }

      auto doc = JSON::newObject();
      if (!doc.fromString(container.spec().value()) || !doc.doc().IsObject()) {
        VLOG(1) << "Failed to parse OCI spec JSON for container "
                << container.id();
        continue;
      }

      const auto& root = doc.doc();
      if (!root.HasMember("process") || !root["process"].IsObject()) {
        continue;
      }
      const auto& process = root["process"];
      if (!process.HasMember("env") || !process["env"].IsArray()) {
        continue;
      }

      const auto& env = process["env"];
      for (rapidjson::SizeType i = 0; i < env.Size(); ++i) {
        if (!env[i].IsString()) {
          continue;
        }
        std::string_view entry(env[i].GetString(), env[i].GetStringLength());
        auto eq = entry.find('=');

        Row r;
        r["id"] = container.id();
        r["namespace"] = ns;
        if (eq == std::string_view::npos) {
          r["key"] = std::string(entry);
          r["value"] = "";
        } else {
          r["key"] = std::string(entry.substr(0, eq));
          r["value"] = std::string(entry.substr(eq + 1));
        }
        results.push_back(std::move(r));
      }
    }
  }

  return results;
}

} // namespace tables
} // namespace osquery
