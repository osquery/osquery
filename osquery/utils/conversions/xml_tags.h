/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <map>
#include <string>

namespace osquery {

/*
 * Minimal, linear-time lookups in XML text that may be attacker controlled.
 *
 * These are not XML parsers. They keep the behavior of the regular
 * expressions they replace, which backtrack superlinearly on malformed input:
 * the time grows with the cube of the input size, and some regex engines
 * recurse deeply enough to overflow the stack.
 */

/**
 * @brief The text between the first `<tag ...>` and the next `</tag>`.
 *
 * Like the regular expression `<tag[\s\S]*?>([\s\S]*?)</tag>`, the opening
 * tag only has to start with `<tag`, so `<tagName>` also matches `tag`.
 * Returns an empty string if there is no complete element.
 */
std::string getXmlTagContent(const std::string& xml,
                             const std::string& tag_name);

/**
 * @brief The first `<tag ... />`, from `<tag` through the next `/>`.
 *
 * Like the regular expression `<tag[\s\S]*?/>`. Returns an empty string if
 * there is no `/>` after the first `<tag`.
 */
std::string findXmlSelfClosingTag(const std::string& xml,
                                  const std::string& tag_name);

/**
 * @brief The `name="value"` attributes in a tag, by name.
 *
 * Like repeatedly searching for the regular expression `(\w+)="([^"]*)"`:
 * a name is a run of ASCII letters, digits and underscores, and a later
 * attribute with the same name replaces an earlier one.
 */
std::map<std::string, std::string> parseXmlAttributes(const std::string& tag);

} // namespace osquery
