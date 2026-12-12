/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/utils/conversions/xml_tags.h>

namespace osquery {

namespace {

bool isWordChar(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '_';
}

} // namespace

std::string getXmlTagContent(const std::string& xml,
                             const std::string& tag_name) {
  const auto tag_start = xml.find("<" + tag_name);
  if (tag_start == std::string::npos) {
    return "";
  }

  const auto tag_end = xml.find('>', tag_start + tag_name.size() + 1);
  if (tag_end == std::string::npos) {
    return "";
  }

  const auto closing_tag = xml.find("</" + tag_name + ">", tag_end + 1);
  if (closing_tag == std::string::npos) {
    return "";
  }

  return xml.substr(tag_end + 1, closing_tag - tag_end - 1);
}

std::string findXmlSelfClosingTag(const std::string& xml,
                                  const std::string& tag_name) {
  const auto tag_start = xml.find("<" + tag_name);
  if (tag_start == std::string::npos) {
    return "";
  }

  const auto tag_end = xml.find("/>", tag_start + tag_name.size() + 1);
  if (tag_end == std::string::npos) {
    return "";
  }

  return xml.substr(tag_start, tag_end + 2 - tag_start);
}

std::map<std::string, std::string> parseXmlAttributes(const std::string& tag) {
  std::map<std::string, std::string> attributes;

  // Each match is the earliest `="` that has a name before it, so it starts
  // where the leftmost regex match would.
  std::size_t search_start = 0;
  std::size_t next = 0;
  while ((next = tag.find("=\"", next)) != std::string::npos) {
    auto name_start = next;
    while (name_start > search_start && isWordChar(tag[name_start - 1])) {
      --name_start;
    }
    if (name_start == next) {
      // No name before this `="`.
      ++next;
      continue;
    }

    const auto value_start = next + 2;
    const auto value_end = tag.find('"', value_start);
    if (value_end == std::string::npos) {
      // An unterminated value: no later attribute can be terminated either.
      break;
    }

    attributes[tag.substr(name_start, next - name_start)] =
        tag.substr(value_start, value_end - value_start);
    search_start = value_end + 1;
    next = search_start;
  }

  return attributes;
}

} // namespace osquery
