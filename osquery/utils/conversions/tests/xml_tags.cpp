/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <map>
#include <random>
#include <regex>
#include <string>

#include <gtest/gtest.h>

#include <osquery/utils/conversions/xml_tags.h>

namespace osquery {

namespace {

// The regular expressions the helpers replace, used as the reference on
// inputs short enough for their backtracking not to matter.
std::string regexTagContent(const std::string& xml, const std::string& tag) {
  std::regex re("<" + tag + "[\\s\\S]*?>([\\s\\S]*?)<\\/" + tag + ">");
  std::smatch match;
  return std::regex_search(xml, match, re) ? match[1].str() : "";
}

std::string regexSelfClosingTag(const std::string& xml,
                                const std::string& tag) {
  std::regex re("<" + tag + "[\\s\\S]*?/>");
  std::smatch match;
  return std::regex_search(xml, match, re) ? match[0].str() : "";
}

std::map<std::string, std::string> regexAttributes(const std::string& tag) {
  std::regex re("((\\w+)=\"([^\"]*)\")");
  std::smatch match;
  std::map<std::string, std::string> attributes;
  auto start = tag.cbegin();
  while (std::regex_search(start, tag.cend(), match, re)) {
    attributes[match[2]] = match[3];
    start = match.suffix().first;
  }
  return attributes;
}

std::string randomText(std::mt19937& rng, const std::string& alphabet) {
  std::uniform_int_distribution<std::size_t> length(0, 24);
  std::uniform_int_distribution<std::size_t> pick(0, alphabet.size() - 1);
  std::string text;
  for (auto n = length(rng); n > 0; --n) {
    text.push_back(alphabet[pick(rng)]);
  }
  return text;
}

} // namespace

class XmlTagsTests : public testing::Test {};

TEST_F(XmlTagsTests, tag_content) {
  EXPECT_EQ(getXmlTagContent("<a><b>x</b></a>", "b"), "x");
  EXPECT_EQ(getXmlTagContent("<b attr=\"1\">x y</b>", "b"), "x y");
  EXPECT_EQ(getXmlTagContent("<b>first</b><b>second</b>", "b"), "first");
  EXPECT_EQ(getXmlTagContent("<b></b>", "b"), "");
  EXPECT_EQ(getXmlTagContent("<b>x", "b"), "");
  EXPECT_EQ(getXmlTagContent("<b", "b"), "");
  EXPECT_EQ(getXmlTagContent("", "b"), "");
  // As with the regex, the opening tag only has to start with the name.
  EXPECT_EQ(getXmlTagContent("<bc>x</b>", "b"), "x");
}

TEST_F(XmlTagsTests, self_closing_tag) {
  EXPECT_EQ(findXmlSelfClosingTag("<r><Identity Name=\"n\"/></r>", "Identity"),
            "<Identity Name=\"n\"/>");
  EXPECT_EQ(findXmlSelfClosingTag("<Identity/>", "Identity"), "<Identity/>");
  EXPECT_EQ(findXmlSelfClosingTag("<Identity Name=\"n\">", "Identity"), "");
  EXPECT_EQ(findXmlSelfClosingTag("", "Identity"), "");
}

TEST_F(XmlTagsTests, attributes) {
  auto attributes = parseXmlAttributes(
      "<Identity Name=\"App\" Publisher=\"CN=Test, O=Test\" Version=\"1.0\"/>");
  EXPECT_EQ(attributes.size(), 3U);
  EXPECT_EQ(attributes["Name"], "App");
  EXPECT_EQ(attributes["Publisher"], "CN=Test, O=Test");
  EXPECT_EQ(attributes["Version"], "1.0");

  EXPECT_EQ(parseXmlAttributes("a=\"1\" a=\"2\"")["a"], "2");
  EXPECT_EQ(parseXmlAttributes("a=\"\"")["a"], "");
  EXPECT_TRUE(parseXmlAttributes("=\"1\"").empty());
  EXPECT_TRUE(parseXmlAttributes("a=\"unterminated").empty());
  EXPECT_TRUE(parseXmlAttributes("a = \"spaced\"").empty());
}

TEST_F(XmlTagsTests, same_results_as_the_regexes) {
  std::mt19937 rng(9383);
  const std::string tag_alphabet = "<>/bBc x\"=";
  const std::string attribute_alphabet = "ab_1=\" <>/";

  for (int i = 0; i < 20000; ++i) {
    auto xml = randomText(rng, tag_alphabet);
    ASSERT_EQ(getXmlTagContent(xml, "b"), regexTagContent(xml, "b"))
        << "input: " << xml;
    ASSERT_EQ(findXmlSelfClosingTag(xml, "b"), regexSelfClosingTag(xml, "b"))
        << "input: " << xml;

    auto tag = randomText(rng, attribute_alphabet);
    ASSERT_EQ(parseXmlAttributes(tag), regexAttributes(tag))
        << "input: " << tag;
  }
}

TEST_F(XmlTagsTests, malformed_input_is_linear) {
  // Inputs that make the regexes backtrack superlinearly, or recurse once per
  // character. Each of these returns at once here.
  std::string repeated_open;
  for (int i = 0; i < 100000; ++i) {
    repeated_open += "<Properties>";
  }
  EXPECT_EQ(getXmlTagContent(repeated_open, "Properties"), "");

  std::string repeated_identity;
  for (int i = 0; i < 100000; ++i) {
    repeated_identity += "<Identity ";
  }
  EXPECT_EQ(findXmlSelfClosingTag(repeated_identity, "Identity"), "");

  const std::string long_value = "Name=\"" + std::string(1 << 20, 'x');
  EXPECT_TRUE(parseXmlAttributes(long_value).empty());

  // a="1" ba="1" ba="1" ...
  std::string many_names;
  for (int i = 0; i < 100000; ++i) {
    many_names += "a=\"1\" b";
  }
  EXPECT_EQ(parseXmlAttributes(many_names).size(), 2U);
}

} // namespace osquery
