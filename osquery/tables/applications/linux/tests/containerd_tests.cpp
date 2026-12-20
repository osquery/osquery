/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <osquery/tables/applications/linux/containerd.h>

namespace osquery {
namespace tables {

using Namespaces = std::vector<std::string>;

TEST(ContainerdNamespaceFilter, no_flag_no_constraint_lists_all) {
  QueryContext context;
  EXPECT_FALSE(namespaceFilter("", context).has_value());
}

TEST(ContainerdNamespaceFilter, no_flag_constraint_narrows) {
  QueryContext context;
  context.constraints["namespace"].add(Constraint(EQUALS, "k8s.io"));
  context.constraints["namespace"].add(Constraint(EQUALS, "default"));
  EXPECT_EQ(namespaceFilter("", context), (Namespaces{"default", "k8s.io"}));
}

TEST(ContainerdNamespaceFilter, flag_alone) {
  QueryContext context;
  EXPECT_EQ(namespaceFilter("default", context), (Namespaces{"default"}));
}

TEST(ContainerdNamespaceFilter, constraint_outside_flag_selects_nothing) {
  QueryContext context;
  context.constraints["namespace"].add(Constraint(EQUALS, "k8s.io"));
  EXPECT_EQ(namespaceFilter("default", context), Namespaces{});
}

TEST(ContainerdNamespaceFilter, constraint_including_flag_keeps_flag) {
  QueryContext context;
  context.constraints["namespace"].add(Constraint(EQUALS, "k8s.io"));
  context.constraints["namespace"].add(Constraint(EQUALS, "default"));
  EXPECT_EQ(namespaceFilter("default", context), (Namespaces{"default"}));
}

// selectIndexManifest only matches the build host's architecture.
#if defined(__x86_64__)
constexpr const char* kHostArch = "amd64";
constexpr const char* kOtherArch = "arm64";
#elif defined(__aarch64__)
constexpr const char* kHostArch = "arm64";
constexpr const char* kOtherArch = "amd64";
#endif

#if defined(__x86_64__) || defined(__aarch64__)
namespace {

// One `manifests` entry; no architecture means no platform (e.g. nested index).
std::string entry(const std::string& digest, const char* arch = nullptr) {
  std::string json = R"({"digest":")" + digest + R"(")";
  if (arch != nullptr) {
    json += R"(,"platform":{"os":"linux","architecture":")" +
            std::string(arch) + R"("})";
  }
  return json + "}";
}

std::string selectedDigest(const std::string& manifests_json) {
  rapidjson::Document doc;
  doc.Parse(manifests_json.c_str());
  EXPECT_TRUE(doc.IsArray()) << manifests_json;
  const auto* selected = selectIndexManifest(doc);
  return selected == nullptr ? "" : (*selected)["digest"].GetString();
}

} // namespace

TEST(ContainerdSelectIndexManifest, host_match_wins_over_earlier_platformless) {
  EXPECT_EQ(selectedDigest("[" + entry("nested") + "," +
                           entry("host", kHostArch) + "]"),
            "host");
}

TEST(ContainerdSelectIndexManifest, first_host_match) {
  EXPECT_EQ(selectedDigest("[" + entry("other", kOtherArch) + "," +
                           entry("host1", kHostArch) + "," +
                           entry("host2", kHostArch) + "]"),
            "host1");
}

TEST(ContainerdSelectIndexManifest, falls_back_to_platformless) {
  EXPECT_EQ(selectedDigest("[" + entry("other", kOtherArch) + "," +
                           entry("nested") + "]"),
            "nested");
}

TEST(ContainerdSelectIndexManifest, no_candidate) {
  EXPECT_EQ(selectedDigest("[" + entry("other", kOtherArch) + "]"), "");
}
#endif

} // namespace tables
} // namespace osquery
