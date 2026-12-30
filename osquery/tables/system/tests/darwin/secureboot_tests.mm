/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#import <Foundation/Foundation.h>

#include <gtest/gtest.h>

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

NSDictionary* loadSecureBootTranslations(NSString* bundle_path);
void parseAarch64SecureBootReport(NSDictionary* report,
                                  NSDictionary* translations,
                                  Row& r);

class SecureBootTests : public testing::Test {
 protected:
  NSDictionary* translations = @{
    @"LocProvenance" : @"not a language",
    @"en" : @{
      @"Full Security" : @"Full Security",
      @"Reduced Security" : @"Reduced Security",
      @"Permissive Security" : @"Permissive Security",
      @"Yes" : @"Yes",
      @"No" : @"No",
    },
    @"fr" : @{
      @"Full Security" : @"Sécurité maximale",
      @"Reduced Security" : @"Sécurité réduite",
      @"Permissive Security" : @"Sécurité moyenne",
      @"Yes" : @"Oui",
      @"No" : @"Non",
    },
  };

  Row parse(NSString* policy, NSString* kext, NSString* manual, NSString* dep) {
    Row r;
    parseAarch64SecureBootReport(@{
      @"ibridge_secure_boot" : policy,
      @"ibridge_sb_other_kext" : kext,
      @"ibridge_sb_manual_mdm" : manual,
      @"ibridge_sb_device_mdm" : dep,
    },
                                 translations,
                                 r);
    return r;
  }
};

TEST_F(SecureBootTests, english_report) {
  Row expected = {{"secure_boot", "1"},
                  {"description", "Full Security"},
                  {"kernel_extensions", "0"},
                  {"mdm_operations", "0"}};
  EXPECT_EQ(parse(@"Full Security", @"No", @"No", @"No"), expected);

  expected = {{"secure_boot", "0"},
              {"description", "Permissive Security"},
              {"kernel_extensions", "1"},
              {"mdm_operations", "1"}};
  EXPECT_EQ(parse(@"Permissive Security", @"Yes", @"Yes", @"No"), expected);
}

TEST_F(SecureBootTests, translated_report) {
  Row expected = {{"secure_boot", "1"},
                  {"description", "Full Security"},
                  {"kernel_extensions", "0"},
                  {"mdm_operations", "0"}};
  EXPECT_EQ(parse(@"Sécurité maximale", @"Non", @"Non", @"Non"), expected);

  expected = {{"secure_boot", "1"},
              {"description", "Reduced Security"},
              {"kernel_extensions", "1"},
              {"mdm_operations", "1"}};
  EXPECT_EQ(parse(@"Sécurité réduite", @"Oui", @"Non", @"Oui"), expected);

  expected = {{"secure_boot", "0"},
              {"description", "Permissive Security"},
              {"kernel_extensions", "0"},
              {"mdm_operations", "1"}};
  EXPECT_EQ(parse(@"Sécurité moyenne", @"Non", @"Oui", @"Non"), expected);
}

TEST_F(SecureBootTests, unknown_values_are_not_reported) {
  Row expected = {{"description", "???"}};
  EXPECT_EQ(parse(@"???", @"???", @"???", @"???"), expected);
}

TEST_F(SecureBootTests, ambiguous_values_are_not_reported) {
  translations = @{
    @"aa" : @{@"Full Security" : @"A", @"Yes" : @"B", @"No" : @"C"},
    @"bb" : @{@"Reduced Security" : @"A", @"Yes" : @"C", @"No" : @"D"},
  };

  // "A" and "C" match two keys. "B" and "D" match one key.
  Row expected = {{"description", "A"}, {"mdm_operations", "1"}};
  EXPECT_EQ(parse(@"A", @"C", @"B", @"D"), expected);
}

TEST_F(SecureBootTests, empty_report) {
  Row r;
  parseAarch64SecureBootReport(@{}, translations, r);
  EXPECT_TRUE(r.empty());

  parseAarch64SecureBootReport(nil, translations, r);
  EXPECT_TRUE(r.empty());
}

// Every language that macOS ships has to give the same row as English.
TEST_F(SecureBootTests, system_translations) {
  NSString* path =
      @"/System/Library/SystemProfiler/SPiBridgeReporter.spreporter";
  if ([NSBundle bundleWithPath:path] == nil) {
    GTEST_SKIP() << "SPiBridgeReporter.spreporter is not present";
  }

  translations = loadSecureBootTranslations(path);
  NSArray* policies =
      @[ @"Full Security", @"Reduced Security", @"Permissive Security" ];
  NSArray* keys = [policies arrayByAddingObjectsFromArray:@[ @"Yes", @"No" ]];

  size_t languages = 0;
  for (NSString* language in translations) {
    NSDictionary* t = translations[language];
    if (![t isKindOfClass:[NSDictionary class]] ||
        [[t objectsForKeys:keys
            notFoundMarker:[NSNull null]] containsObject:[NSNull null]]) {
      continue;
    }

    ++languages;
    for (NSString* policy in policies) {
      EXPECT_EQ(parse(t[policy], t[@"Yes"], t[@"No"], t[@"Yes"]),
                parse(policy, @"Yes", @"No", @"Yes"))
          << [language UTF8String];
    }
  }

  // The table depends on these keys. If macOS moves or renames them, the
  // columns are empty on each Mac that is not in English.
  EXPECT_GE(languages, 2U)
      << "SPiBridgeReporter.spreporter does not have the expected keys";
}

// Without a loctable, each language has its own strings file.
TEST_F(SecureBootTests, strings_files) {
  NSFileManager* files = [NSFileManager defaultManager];
  NSString* name =
      [[[NSUUID UUID] UUIDString] stringByAppendingString:@".bundle"];
  NSString* path = [NSTemporaryDirectory() stringByAppendingPathComponent:name];

  for (NSString* language in @[ @"en", @"fr" ]) {
    NSString* directory = [path
        stringByAppendingFormat:@"/Contents/Resources/%@.lproj", language];
    ASSERT_TRUE([files createDirectoryAtPath:directory
                 withIntermediateDirectories:YES
                                  attributes:nil
                                       error:nil]);
    NSString* file =
        [directory stringByAppendingPathComponent:@"Localizable.strings"];
    ASSERT_TRUE([translations[language] writeToURL:[NSURL fileURLWithPath:file]
                                             error:nil]);
  }

  NSDictionary* loaded = loadSecureBootTranslations(path);
  [files removeItemAtPath:path error:nil];

  EXPECT_EQ(loaded.count, 2U);
  EXPECT_TRUE([loaded[@"en"] isEqual:translations[@"en"]]);
  EXPECT_TRUE([loaded[@"fr"] isEqual:translations[@"fr"]]);
}

TEST_F(SecureBootTests, missing_bundle) {
  EXPECT_EQ(loadSecureBootTranslations(@"/nonexistent.spreporter").count, 0U);
}

} // namespace tables
} // namespace osquery
