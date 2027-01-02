/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <map>
#include <string>

#include <gtest/gtest.h>

#include <boost/filesystem.hpp>

#include <osquery/filesystem/filesystem.h>
#include <osquery/tables/applications/ai_agent_skills.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

class AIAgentSkillsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    boost::system::error_code ec;
    fs::path canonical_tmp = fs::canonical(fs::temp_directory_path(), ec);
    ASSERT_FALSE(ec) << "Failed to canonicalize temp directory: "
                     << ec.message();
    root_ =
        canonical_tmp / fs::unique_path("osquery-ai-agent-skills-%%%%-%%%%");
    fs::create_directories(root_, ec);
    ASSERT_FALSE(ec) << "Failed to create temp directory: " << ec.message();
  }

  void TearDown() override {
    boost::system::error_code ec;
    fs::remove_all(root_, ec);
  }

  void writeSkill(const fs::path& skill_dir, const std::string& name) {
    boost::system::error_code ec;
    fs::create_directories(skill_dir, ec);
    ASSERT_FALSE(ec) << "Failed to create skill dir: " << ec.message();
    const std::string content =
        "---\nname: " + name + "\ndescription: Test skill\n---\nBody\n";
    ASSERT_TRUE(writeTextFile(skill_dir / "SKILL.md", content).ok());
  }

  fs::path root_;
};

TEST_F(AIAgentSkillsTest, scans_codex_bundled_system_skills) {
  const fs::path user_skill_dir = root_ / ".codex" / "skills" / "my-user-skill";
  const fs::path system_skill_dir =
      root_ / ".codex" / "skills" / ".system" / "skill-installer";
  const fs::path fake_dir =
      root_ / ".codex" / "skills" / ".system" / "not-a-file" / "SKILL.md";

  writeSkill(user_skill_dir, "my-user-skill");
  writeSkill(system_skill_dir, "skill-installer");
  boost::system::error_code ec;
  fs::create_directories(fake_dir, ec);
  ASSERT_FALSE(ec);

  QueryData results;
  scanUserAIAgentSkills(root_, "1000", "alice", results);

  ASSERT_EQ(results.size(), 2U);
  std::map<std::string, Row> by_name;
  for (const auto& r : results) {
    by_name[r.at("name")] = r;
  }

  ASSERT_EQ(by_name.count("my-user-skill"), 1U);
  EXPECT_EQ(by_name["my-user-skill"].at("agent"), "codex");
  EXPECT_EQ(by_name["my-user-skill"].at("scope"), "user");
  EXPECT_EQ(by_name["my-user-skill"].at("uid"), "1000");
  EXPECT_EQ(by_name["my-user-skill"].at("username"), "alice");
  EXPECT_EQ(by_name["my-user-skill"].at("directory"), user_skill_dir.string());

  ASSERT_EQ(by_name.count("skill-installer"), 1U);
  EXPECT_EQ(by_name["skill-installer"].at("agent"), "codex");
  EXPECT_EQ(by_name["skill-installer"].at("scope"), "system");
  EXPECT_EQ(by_name["skill-installer"].at("uid"), "1000");
  EXPECT_EQ(by_name["skill-installer"].at("username"), "alice");
  EXPECT_EQ(by_name["skill-installer"].at("directory"),
            system_skill_dir.string());
  EXPECT_EQ(by_name["skill-installer"].at("path"),
            (system_skill_dir / "SKILL.md").string());
}

TEST_F(AIAgentSkillsTest, scans_claude_plugins_cache_only) {
  const fs::path cached_skill_dir = root_ / ".claude" / "plugins" / "cache" /
                                    "official" / "demo-plugin" / "1.0.0" /
                                    "skills" / "cached-skill";
  const fs::path marketplace_skill_dir =
      root_ / ".claude" / "plugins" / "marketplaces" / "official" / "plugins" /
      "uninstalled" / "skills" / "marketplace-skill";
  const fs::path trashed_skill_dir = root_ / ".claude" / "plugins" / ".trash" /
                                     "removed-plugin" / "skills" /
                                     "trashed-skill";

  writeSkill(cached_skill_dir, "cached-skill");
  writeSkill(marketplace_skill_dir, "marketplace-skill");
  writeSkill(trashed_skill_dir, "trashed-skill");

  QueryData results;
  scanUserAIAgentSkills(root_, "1000", "alice", results);

  ASSERT_EQ(results.size(), 1U);
  const Row& r = results.front();
  EXPECT_EQ(r.at("name"), "cached-skill");
  EXPECT_EQ(r.at("agent"), "claude");
  EXPECT_EQ(r.at("scope"), "plugin");
  EXPECT_EQ(r.at("uid"), "1000");
  EXPECT_EQ(r.at("username"), "alice");
  EXPECT_EQ(r.at("directory"), cached_skill_dir.string());
  EXPECT_EQ(r.at("path"), (cached_skill_dir / "SKILL.md").string());
}

TEST_F(AIAgentSkillsTest, missing_home_dir_yields_no_rows) {
  QueryData results;
  scanUserAIAgentSkills(root_ / "nonexistent", "1000", "alice", results);
  EXPECT_TRUE(results.empty());
}

} // namespace tables
} // namespace osquery
