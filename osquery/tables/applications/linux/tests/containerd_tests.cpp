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

} // namespace tables
} // namespace osquery
