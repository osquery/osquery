/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#include <yaml-cpp/eventhandler.h>
#include <yaml-cpp/yaml.h>

#include <boost/filesystem.hpp>

#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/applications/ai_agent_skills.h>
#include <osquery/tables/system/system_utils.h>
#include <osquery/utils/conversions/join.h>
#include <osquery/utils/conversions/trim.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

namespace {

// A skill discovery root: a path relative to some base (a home directory,
// or an operator-supplied project directory) and the agent runtime it's
// associated with, per that runtime's own documented discovery convention.
struct SkillRoot {
  std::string relative_path;
  std::string agent;
};

const std::vector<SkillRoot> kUserSkillRoots = {
    {".claude/skills", "claude"},
    {".cursor/skills", "cursor"},
    // Observed in practice (not in Cursor's own docs, which say
    // .cursor/skills/): some Cursor installs sync another tool's skills
    // into .cursor/skills-<source>/ (a .sync-manifest.json marks it as a
    // sync target). Kept alongside the documented path since it holds real,
    // loadable skill content.
    {".cursor/skills-cursor", "cursor"},
    {".copilot/skills", "copilot"},
    {".codex/skills", "codex"},
    {".agents/skills", "agents"},
};

// OpenAI Codex installs its bundled system skills into
// ~/.codex/skills/.system/<name>/SKILL.md (one level deeper than
// kUserSkillRoots' %/SKILL.md glob, under a dot-prefixed directory).
const std::vector<SkillRoot> kCodexBundledSkillRoots = {
    {".codex/skills/.system", "codex"},
};

const std::vector<SkillRoot> kProjectSkillRoots = {
    {".claude/skills", "claude"},
    {".cursor/skills", "cursor"},
    {".github/skills", "copilot"},
    {".agents/skills", "agents"},
};

// Relative to "/"; POSIX-only (there is no documented Windows equivalent).
const std::string kSystemSkillRootRelative = "etc/codex/skills";
const std::string kSystemSkillAgent = "codex";

// Subdirectory names pruned entirely from any bounded walk below: a skill
// installed from (or bundling) a git checkout or vendored JS dependencies
// can otherwise make resource/script counting expensive and inflate counts
// with unrelated files, potentially exhausting the scan budget before
// reaching the skill's own content.
const std::unordered_set<std::string> kPrunedDirNames = {
    ".git",
    "node_modules",
};

// SKILL.md files are recommended to stay under 500 lines / ~5000 tokens, so
// frontmatter is always near the start of the file. Rather than skipping
// parsing entirely for oversized files (which would silently blank out
// name/description/etc. for an otherwise-valid, just-large SKILL.md), only
// this many leading bytes are ever read: enough for any real frontmatter
// block, bounding per-row cost regardless of total file size. The body
// past it is never needed, since it is not reported.
const size_t kMaxFrontmatterFileSize = 256 * 1024;

// Agent Skills metadata is normally only two or three collections deep.
// yaml-cpp already guards parser recursion at 500 levels; this tighter
// collection-depth ceiling matches osquery's configuration depth limit and
// applies before a YAML::Node tree is built.
const size_t kMaxYamlCollectionDepth = 32;

// Skill directories are inherently shallow (SKILL.md plus scripts/,
// references/, assets/); these bound resource/script counting cost without
// exposing a query-configurable knob like npm_packages' max_depth.
const int kMaxResourceScanDepth = 8;
const size_t kMaxResourceScanDirs = 5000;

// Claude Code plugin installs put plugin copies under
// ~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/, whereas
// ~/.claude/plugins/marketplaces/ holds full marketplace clones (including
// never-installed plugins) and ~/.claude/plugins/.trash/ holds removed plugins.
// Scanning cache/ avoids reporting whole marketplace clones as installed
// plugins while still walking bounded (pruning .git/node_modules) since skill
// depth varies per plugin layout. Note that Claude Code keeps previous
// versions in cache/ for at least 14 days after an update or uninstall, so
// those entries still appear as scope = 'plugin' until cleaned up.
const std::string kClaudePluginsRootRelative = ".claude/plugins/cache";
const int kMaxPluginScanDepth = 12;
const size_t kMaxPluginScanDirs = 20000;

struct ParsedSkill {
  std::string name;
  std::string description;
  std::string license;
  std::string compatibility;
  std::string allowed_tools;
  std::string version;
};

class FrontmatterValidationError final : public std::runtime_error {
 public:
  explicit FrontmatterValidationError(const std::string& message)
      : std::runtime_error(message) {}
};

// Validates structural complexity through yaml-cpp's event API. This parser
// path reports scalars and collection boundaries without constructing the
// YAML::Node graph that YAML::Load creates. Anchors and aliases are not needed
// by the Agent Skills format, so rejecting them also prevents cyclic or highly
// connected node graphs from reaching the materializing parse below.
class FrontmatterEventValidator final : public YAML::EventHandler {
 public:
  bool hasAnchor() const {
    return has_anchor_;
  }

  void OnDocumentStart(const YAML::Mark& /* mark */) override {}
  void OnDocumentEnd() override {}

  void OnNull(const YAML::Mark& /* mark */,
              YAML::anchor_t /* anchor */) override {}

  void OnAlias(const YAML::Mark& /* mark */,
               YAML::anchor_t /* anchor */) override {
    throw FrontmatterValidationError(
        "YAML aliases are not supported in SKILL.md frontmatter");
  }

  void OnScalar(const YAML::Mark& /* mark */,
                const std::string& /* tag */,
                YAML::anchor_t /* anchor */,
                const std::string& /* value */) override {}

  void OnSequenceStart(const YAML::Mark& /* mark */,
                       const std::string& /* tag */,
                       YAML::anchor_t /* anchor */,
                       YAML::EmitterStyle::value /* style */) override {
    enterCollection();
  }

  void OnSequenceEnd() override {
    collection_depth_--;
  }

  void OnMapStart(const YAML::Mark& /* mark */,
                  const std::string& /* tag */,
                  YAML::anchor_t /* anchor */,
                  YAML::EmitterStyle::value /* style */) override {
    enterCollection();
  }

  void OnMapEnd() override {
    collection_depth_--;
  }

  void OnAnchor(const YAML::Mark& /* mark */,
                const std::string& /* anchor_name */) override {
    has_anchor_ = true;
  }

 private:
  void enterCollection() {
    if (collection_depth_ >= kMaxYamlCollectionDepth) {
      throw FrontmatterValidationError(
          "YAML nesting exceeds the SKILL.md frontmatter limit");
    }
    collection_depth_++;
  }

  size_t collection_depth_{0};
  bool has_anchor_{false};
};

bool validateFrontmatter(const std::string& frontmatter) {
  std::istringstream input(frontmatter);
  YAML::Parser parser(input);
  FrontmatterEventValidator validator;

  try {
    if (!parser.HandleNextDocument(validator)) {
      return false;
    }
    if (validator.hasAnchor()) {
      VLOG(1) << "ai_agent_skills: rejected SKILL.md frontmatter: YAML anchors "
                 "are not supported";
      return false;
    }
    return true;
  } catch (const FrontmatterValidationError& e) {
    VLOG(1) << "ai_agent_skills: rejected SKILL.md frontmatter: " << e.what();
  } catch (const YAML::Exception& e) {
    VLOG(1) << "ai_agent_skills: failed to validate SKILL.md frontmatter: "
            << e.what();
  }

  return false;
}

// Renders a frontmatter value as a single column string. Scalars are taken
// verbatim (yaml-cpp has already resolved quoting, escapes and block
// scalars). A sequence of scalars -- the common shape for `allowed-tools`
// -- is joined, which reads better in a column than YAML syntax. Anything
// structured (a `compatibility:` map, a nested sequence) is emitted in
// flow style so it stays on one line rather than becoming a multi-line
// blob in the middle of a result set.
std::string nodeToString(const YAML::Node& node) {
  if (!node || node.IsNull()) {
    return "";
  }

  if (node.IsScalar()) {
    return std::string(trim(node.Scalar()));
  }

  if (node.IsSequence()) {
    std::vector<std::string> items;
    bool all_scalar = true;
    size_t joined_size = 0;
    for (const auto& item : node) {
      if (!item.IsScalar()) {
        all_scalar = false;
        break;
      }

      // An alias (`[*a, *a, ...]`) repeats a scalar without repeating its
      // bytes, so joining copies of it can grow far past the frontmatter
      // that was read. Scalars written out in full stay within that size;
      // past it, fall back to the emitter below, which writes aliases back
      // out as aliases. Keep this size cap as an independent safeguard even
      // though frontmatter validation currently rejects anchors and aliases.
      const auto value = trim(item.Scalar());
      joined_size += value.size() + 2;
      if (joined_size > kMaxFrontmatterFileSize) {
        all_scalar = false;
        break;
      }
      items.push_back(std::string(value));
    }

    if (all_scalar) {
      return join(items, ", ");
    }
  }

  // Flow style is set on the emitter rather than on the node: the `YAML::Flow`
  // manipulator loses to the style a node carries from the document it was
  // parsed out of, whereas these defaults apply to every collection emitted,
  // at any depth.
  YAML::Emitter emitter;
  emitter.SetSeqFormat(YAML::Flow);
  emitter.SetMapFormat(YAML::Flow);
  emitter << node;
  if (!emitter.good()) {
    return "";
  }

  std::string emitted(emitter.c_str());
  return std::string(trim(emitted));
}

void assignIfPresent(const YAML::Node& doc,
                     const std::string& key,
                     std::string& out) {
  const auto& node = doc[key];
  if (node) {
    out = nodeToString(node);
  }
}

// Parses the YAML frontmatter block of a SKILL.md: the document delimited
// by a leading `---` fence and the next `---` line, per the Agent Skills
// open standard (agentskills.io/specification). Only the keys that
// standard defines at the top level (name, description, license,
// compatibility, allowed-tools) are pulled out, plus `version` from the
// `metadata:` block, per that spec's own documented convention for where
// version numbers live. Unrecognized keys are dropped rather than surfaced
// as a partial blob.
//
// Locating the fences is markdown framing, not YAML, so it is done here;
// everything inside is handed to yaml-cpp. Both LF and CRLF line endings
// are accepted for the fences themselves. A frontmatter block that does
// not parse leaves the columns blank rather than failing the row, since
// the path/agent/scope columns are still worth reporting for a skill whose
// SKILL.md is malformed.
void parseFrontmatter(const std::string& file_content, ParsedSkill& skill) {
  size_t fence_len = 0;
  if (file_content.compare(0, 4, "---\n") == 0) {
    fence_len = 4;
  } else if (file_content.compare(0, 5, "---\r\n") == 0) {
    fence_len = 5;
  } else {
    return;
  }

  size_t close = std::string::npos;

  // Start the search one character before fence_len: for an empty
  // frontmatter block ("---\n---\n..."), the closing fence's leading '\n'
  // is the very same '\n' that ends the opening fence line, at index
  // fence_len - 1. Starting at fence_len would skip past it entirely.
  for (size_t search_pos = fence_len - 1;;) {
    auto pos = file_content.find("\n---", search_pos);
    if (pos == std::string::npos) {
      break;
    }

    const auto after = pos + 4; // just after "\n---"
    if (after == file_content.size() || file_content[after] == '\n' ||
        (file_content[after] == '\r' && after + 1 < file_content.size() &&
         file_content[after + 1] == '\n')) {
      close = pos;
      break;
    }

    search_pos = after;
  }

  if (close == std::string::npos) {
    return;
  }

  // close can be less than fence_len for an empty frontmatter block
  // ("---\n---\n..."), where the closing fence is found at fence_len - 1;
  // close - fence_len would underflow (both are size_t) and substr's clamped
  // count would silently turn the rest of the file into `frontmatter`.
  if (close <= fence_len) {
    return;
  }

  std::string frontmatter = file_content.substr(fence_len, close - fence_len);

  if (!validateFrontmatter(frontmatter)) {
    return;
  }

  YAML::Node doc;
  try {
    doc = YAML::Load(frontmatter);
  } catch (const YAML::Exception& e) {
    VLOG(1) << "ai_agent_skills: failed to parse SKILL.md frontmatter: "
            << e.what();
    return;
  }

  if (!doc.IsMap()) {
    return;
  }

  try {
    assignIfPresent(doc, "name", skill.name);
    assignIfPresent(doc, "description", skill.description);
    assignIfPresent(doc, "license", skill.license);
    assignIfPresent(doc, "compatibility", skill.compatibility);

    // The standard spells it `allowed-tools`; `allowed_tools` is accepted
    // as well since it shows up in the wild.
    assignIfPresent(doc, "allowed-tools", skill.allowed_tools);
    if (skill.allowed_tools.empty()) {
      assignIfPresent(doc, "allowed_tools", skill.allowed_tools);
    }

    const auto& metadata = doc["metadata"];
    if (metadata && metadata.IsMap()) {
      assignIfPresent(metadata, "version", skill.version);
    }
  } catch (const YAML::Exception& e) {
    VLOG(1) << "ai_agent_skills: failed to read SKILL.md frontmatter keys: "
            << e.what();
  }
}

// Inode-tracking loop guard, modeled on npm_packages.cpp's dirs_to_search
// queue + inode-tracking pattern (there is no existing depth-limited
// counting utility in osquery/filesystem/filesystem.h). platformLstat() is
// a stub that always fails on Windows (osquery/filesystem/windows/fileops.cpp),
// so this check is inert there -- a genuine symlink cycle would do
// redundant re-visiting rather than being caught here, bounded only by
// max_depth/max_dirs in the callers below, same as npm_packages.cpp today.
// A directory is identified by (device, inode). An inode number is only
// unique within its own filesystem, so the device has to be part of the
// key, and both are wider than an int on the platforms this runs on.
// Same shape as the recursive-glob visited set in
// osquery/filesystem/filesystem.cpp.
using DirIdentifier = std::pair<dev_t, ino_t>;

bool isDirVisited(std::set<DirIdentifier>& visited_dir_ids,
                  const std::string& path) {
  if (path.empty()) {
    return true;
  }

  struct stat d_stat;
  if (!platformLstat(path, d_stat).ok()) {
    return false;
  }

  auto [_, inserted] = visited_dir_ids.emplace(d_stat.st_dev, d_stat.st_ino);
  return !inserted;
}

// True if `candidate` is `root` itself or a path-segment-aligned descendant
// of it. A plain string-prefix check would wrongly accept "/a/bc" as being
// under "/a/b"; this requires the next character after the shared prefix
// to be a path separator.
bool isUnderRoot(const fs::path& root, const fs::path& candidate) {
  const auto root_str = root.string();
  const auto candidate_str = candidate.string();

  if (candidate_str == root_str) {
    return true;
  }

  if (root_str.empty() || candidate_str.size() <= root_str.size() ||
      candidate_str.compare(0, root_str.size(), root_str) != 0) {
    return false;
  }

  // If the root already ends with a separator (e.g. "/"), a prefix match is
  // sufficient.
  const char last = root_str.back();
  if (last == '/' || last == '\\') {
    return true;
  }

  const char next = candidate_str[root_str.size()];
  return next == '/' || next == '\\';
}

struct WalkedDir {
  std::string path;
  int depth;
  std::vector<std::string> files;
};

// True for a dot-prefixed entry name. Hidden entries are filtered out of
// the walk below explicitly rather than left to the platform: POSIX
// glob("*") drops them, but the Windows directory iteration behind
// listFilesInDirectory() (WindowsFindFiles, which skips only "." and "..")
// returns them, so the same skill would otherwise report a different
// resource_count on each platform. Dot-prefixed is the whole rule, on
// every platform -- a Windows entry carrying FILE_ATTRIBUTE_HIDDEN without
// a leading dot is counted, since there is no portable way to ask, and the
// column's documented contract says the same.
bool isHiddenName(const std::string& path) {
  const auto name = fs::path(path).filename().string();
  return !name.empty() && name.front() == '.';
}

// Bounded and containment-checked directory walk shared by the per-skill
// resource/script counter and the plugin-cache SKILL.md finder below (each
// previously carried its own copy of this traversal). A subdirectory whose
// canonical path resolves outside `root` -- e.g. a symlink pointing
// elsewhere on disk -- is skipped rather than followed, so
// a skill directory can't use a symlink to pull unrelated parts of the
// filesystem into the scan. `skip_dir_names` subdirectory names are pruned
// entirely (e.g. ".git"), as is any dot-prefixed entry. Note that `root`
// itself is walked whether or not it is hidden: the skill roots this runs
// against are routinely under a dotted directory (~/.claude/skills/...).
std::vector<WalkedDir> walkBounded(
    const fs::path& root,
    int max_depth,
    size_t max_dirs,
    const std::unordered_set<std::string>& skip_dir_names) {
  std::vector<WalkedDir> result;
  if (!isDirectory(root).ok()) {
    return result;
  }

  boost::system::error_code ec;
  fs::path root_canonical = fs::canonical(root, ec);
  if (ec) {
    return result;
  }

  size_t visited_dirs = 0;
  std::set<DirIdentifier> visited_dir_ids;
  std::vector<std::pair<std::string, int>> dirs_to_search;
  dirs_to_search.emplace_back(root.string(), 0);

  while (!dirs_to_search.empty() && visited_dirs < max_dirs) {
    auto [current_dir, depth] = dirs_to_search.back();
    dirs_to_search.pop_back();

    if (isDirVisited(visited_dir_ids, current_dir)) {
      continue;
    }
    visited_dirs++;

    // Individual files are canonicalized and containment-checked too, not
    // just subdirectories: a file entry can itself be a symlink (e.g. one
    // named SKILL.md pointing outside root), and callers like
    // findSkillMdFiles() read/hash whatever path is returned here.
    std::vector<std::string> files;
    if (!listFilesInDirectory(current_dir, files, false).ok()) {
      continue;
    }
    std::vector<std::string> contained_files;
    contained_files.reserve(files.size());
    for (const auto& file : files) {
      if (isHiddenName(file)) {
        continue;
      }

      fs::path file_canonical = fs::canonical(file, ec);
      if (ec || !isUnderRoot(root_canonical, file_canonical)) {
        continue;
      }
      contained_files.push_back(file_canonical.string());
    }

    result.push_back(WalkedDir{current_dir, depth, std::move(contained_files)});

    if (depth >= max_depth) {
      continue;
    }

    std::vector<std::string> subdirs;
    if (!listDirectoriesInDirectory(current_dir, subdirs, false).ok()) {
      continue;
    }

    for (const auto& subdir : subdirs) {
      if (isHiddenName(subdir) ||
          skip_dir_names.count(fs::path(subdir).filename().string())) {
        continue;
      }

      fs::path subdir_canonical = fs::canonical(subdir, ec);
      if (ec || !isUnderRoot(root_canonical, subdir_canonical)) {
        continue;
      }

      // Queued canonical: pushing the symlink's own path would let a
      // link to a sibling directory (ln -s ../references refs) be walked
      // twice, once under each name, double counting every file below it.
      dirs_to_search.emplace_back(subdir_canonical.string(), depth + 1);
    }
  }

  return result;
}

struct SkillCounts {
  int resource_count = 0;
  int script_count = 0;
};

// Counts bundled resources (every file under the skill directory, excluding
// any SKILL.md file) and files under scripts/, in a single traversal rather
// than two full passes over the same directory tree. A skill directory can
// legitimately contain more than one SKILL.md -- e.g. an example or
// reference file bundled by a skill-authoring plugin -- so all of them are
// excluded from resource_count, not just the first one found.
SkillCounts countSkillFiles(const fs::path& skill_dir) {
  SkillCounts counts;
  fs::path scripts_dir = skill_dir / "scripts";

  size_t total = 0;
  size_t skill_md_count = 0;
  for (const auto& dir : walkBounded(skill_dir,
                                     kMaxResourceScanDepth,
                                     kMaxResourceScanDirs,
                                     kPrunedDirNames)) {
    total += dir.files.size();
    if (isUnderRoot(scripts_dir, fs::path(dir.path))) {
      counts.script_count += static_cast<int>(dir.files.size());
    }
    for (const auto& file : dir.files) {
      if (fs::path(file).filename() == "SKILL.md") {
        skill_md_count++;
      }
    }
  }

  counts.resource_count =
      total > skill_md_count ? static_cast<int>(total - skill_md_count) : 0;
  return counts;
}

// Bounded recursive search for SKILL.md files under `root`, pruning
// `.git`/`node_modules` subtrees. Used for plugin-cache discovery, where
// skill depth varies per marketplace repo layout and a single glob pattern
// (as used for kUserSkillRoots) can't cover it.
std::vector<std::string> findSkillMdFiles(const fs::path& root,
                                          int max_depth,
                                          size_t max_dirs) {
  std::vector<std::string> found;
  for (const auto& dir :
       walkBounded(root, max_depth, max_dirs, kPrunedDirNames)) {
    for (const auto& file : dir.files) {
      if (fs::path(file).filename() == "SKILL.md") {
        found.push_back(file);
      }
    }
  }
  return found;
}

// Reads up to `max_bytes` of `path`'s content. Used to bound the cost of
// frontmatter parsing on a large SKILL.md.
//
// Opened the way osquery's own readFile() does, regular files only: anyone
// who can write to a skills directory can leave a FIFO named SKILL.md there,
// and a blocking open on one with no writer never returns, which would hang
// the query for good without burning the CPU the watchdog reaps a worker for.
bool readFilePrefix(const std::string& path,
                    size_t max_bytes,
                    std::string& content) {
  PlatformFile file(path,
                    PF_OPEN_EXISTING | PF_READ | PF_NONBLOCK | PF_REGULAR_ONLY);
  if (!file.isValid()) {
    return false;
  }

  content.resize(max_bytes);
  auto bytes_read = file.read(&content[0], max_bytes);
  if (bytes_read < 0) {
    content.clear();
    return false;
  }

  content.resize(static_cast<size_t>(bytes_read));
  return true;
}

// `directory_override`, when non-empty, is used as the row's `directory`
// column instead of the skill's own folder. This matters because SQLite
// residually re-checks EQUALS constraints against the values a table
// returns (osquery's xBestIndex never sets the `omit` flag - see
// osquery/sql/virtual_table.cpp) - so for project-scope rows, `directory`
// must echo back exactly the constraint value that triggered the scan
// (mirroring npm_packages' `directory` column), or `WHERE directory = 'X'`
// would silently return zero rows despite the scan finding real matches.
// User/system-scope rows aren't driven by that constraint, so they use the
// more informative per-skill folder instead.
void addSkillRow(const std::string& skill_md_path,
                 const std::string& agent,
                 std::string scope,
                 const std::string& uid,
                 const std::string& username,
                 const std::string& directory_override,
                 QueryData& results) {
  fs::path path(skill_md_path);
  fs::path skill_dir = path.parent_path();

  Row r;
  r["path"] = skill_md_path;
  r["directory"] =
      directory_override.empty() ? skill_dir.string() : directory_override;
  r["agent"] = agent;

  // A skill folder that also carries a `.claude-plugin/plugin.json`
  // manifest loads as a plugin, per Claude Code's "skills-directory
  // plugins" behavior; reclassify scope accordingly rather than hardcoding
  // an unstable plugin-cache root.
  if (pathExists(skill_dir / ".claude-plugin" / "plugin.json").ok()) {
    scope = "plugin";
  }
  r["scope"] = scope;

  // The hash, size and modification time of SKILL.md are what the file
  // table already reports, and are joinable on path, so they are not
  // repeated here.
  ParsedSkill parsed;
  std::string file_content;
  if (readFilePrefix(skill_md_path, kMaxFrontmatterFileSize, file_content)) {
    parseFrontmatter(file_content, parsed);
  }

  r["name"] = parsed.name;
  r["description"] = parsed.description;
  r["version"] = parsed.version;
  r["license"] = parsed.license;
  r["compatibility"] = parsed.compatibility;
  r["allowed_tools"] = parsed.allowed_tools;

  auto counts = countSkillFiles(skill_dir);
  r["resource_count"] = INTEGER(counts.resource_count);
  r["script_count"] = INTEGER(counts.script_count);

  r["uid"] = uid;
  r["username"] = username;

  results.push_back(std::move(r));
}

void scanRoots(const fs::path& base,
               const std::vector<SkillRoot>& roots,
               const std::string& scope,
               const std::string& uid,
               const std::string& username,
               const std::string& directory_override,
               QueryData& results) {
  for (const auto& root : roots) {
    fs::path expected_root = base / root.relative_path;

    // Canonicalize the expected root once; a symlink at this level (e.g. a
    // dotfile-managed ~/.claude) is a legitimate, common setup. What isn't
    // legitimate is a *matched* SKILL.md resolving somewhere else entirely,
    // which is checked below per match.
    boost::system::error_code ec;
    fs::path expected_root_canonical = fs::canonical(expected_root, ec);
    if (ec) {
      continue;
    }

    // GLOB_FILES, not the default GLOB_ALL: a *directory* named SKILL.md
    // would otherwise match and reach addSkillRow(), producing a row whose
    // frontmatter columns are all blank because there is no file to read.
    std::vector<std::string> matches;
    resolveFilePattern(expected_root / "%" / "SKILL.md", matches, GLOB_FILES);
    for (const auto& match : matches) {
      fs::path match_canonical = fs::canonical(match, ec);
      if (ec || !isUnderRoot(expected_root_canonical, match_canonical)) {
        continue;
      }

      addSkillRow(match_canonical.string(),
                  root.agent,
                  scope,
                  uid,
                  username,
                  directory_override,
                  results);
    }
  }
}

} // namespace

void scanUserAIAgentSkills(const fs::path& home_dir,
                           const std::string& uid,
                           const std::string& username,
                           QueryData& results) {
  scanRoots(home_dir, kUserSkillRoots, "user", uid, username, "", results);

  scanRoots(
      home_dir, kCodexBundledSkillRoots, "system", uid, username, "", results);

  auto plugin_skills = findSkillMdFiles(home_dir / kClaudePluginsRootRelative,
                                        kMaxPluginScanDepth,
                                        kMaxPluginScanDirs);
  for (const auto& skill_md : plugin_skills) {
    addSkillRow(skill_md, "claude", "plugin", uid, username, "", results);
  }
}

QueryData genAIAgentSkills(QueryContext& context) {
  QueryData results;

  // User scope: personal skill directories under each home directory.
  // usersFromContext honors a uid constraint; without one it returns only
  // the user osquery is running as, whatever its privilege, so an
  // unconstrained query on a root daemon reports root's skills alone. Ask
  // for a uid, or join the users table, to reach anybody else's.
  auto users = usersFromContext(context);
  for (const auto& user : users) {
    auto uid = user.find("uid");
    auto username = user.find("username");
    auto directory = user.find("directory");
    if (uid == user.end() || username == user.end() ||
        directory == user.end() || directory->second.empty()) {
      continue;
    }

    scanUserAIAgentSkills(
        fs::path(directory->second), uid->second, username->second, results);
  }

  // System scope: the one admin-installed system location documented by a
  // vendor (OpenAI Codex's own docs). POSIX-only; there is no equivalent
  // documented Windows system root.
#if !defined(WIN32)
  scanRoots(fs::path("/"),
            {{kSystemSkillRootRelative, kSystemSkillAgent}},
            "system",
            "",
            "",
            "",
            results);
#endif

  // Project scope: never walked implicitly. Only scanned when the caller
  // supplies a directory constraint, matching npm_packages' `directory`
  // pattern, so this table never recurses through arbitrary checkouts.
  if (context.hasConstraint("directory", EQUALS)) {
    auto directories = context.constraints["directory"].getAll(EQUALS);
    for (const auto& directory : directories) {
      scanRoots(fs::path(directory),
                kProjectSkillRoots,
                "project",
                "",
                "",
                directory,
                results);
    }
  }

  return results;
}

} // namespace tables
} // namespace osquery
