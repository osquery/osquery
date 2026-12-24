/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <fstream>

#include <boost/filesystem/operations.hpp>
#include <boost/filesystem/path.hpp>

#include <osquery/tables/system/linux/os_version.h>

namespace osquery {
namespace tables {

namespace fs = boost::filesystem;

namespace {

const std::string kOSReleaseContent =
    "PRETTY_NAME=\"FooBar 1.2.3 LTS\"\n"
    "NAME=\"Test Linux Server\"\n"
    "VERSION_ID=\"1.2.3\"\n"
    "VERSION=\"1.2.3\"\n"
    "VERSION_CODENAME=foobar\n"
    "VARIANT=Server\n"
    "VARIANT_ID=server\n"
    "VERSION_ID=\"1.2.3\"\n"
    "ID=foo\n"
    "ID_LIKE=bar\n"
    "HOME_URL=\"https://www.foo.com/\"\n"
    "SUPPORT_URL=\"https://help.foo.com/\"\n"
    "BUG_REPORT_URL=\"https://bugs.foo.net/bar/\"\n"
    "PRIVACY_POLICY_URL=\"https://www.foo.com/legal/terms-and-policies/"
    "privacy-policy\"\n";

const std::string kOracleReleaseContent = "Oracle Linux Server release 1.2.3\n";
const std::string kRedhatReleaseContent =
    "Red Hat Enterprise Linux Server release 1.2.3 (Santiago)\n";
const std::string kGentooReleaseContent = "Gentoo Base System version 1.2.3\n";

// Amazon Linux 2023: os-release VERSION/VERSION_ID carry only the major
// release (2023); the point release is in PRETTY_NAME.
const std::string kAmazonOSReleaseContent =
    "NAME=\"Amazon Linux\"\n"
    "VERSION=\"2023\"\n"
    "ID=\"amzn\"\n"
    "ID_LIKE=\"fedora\"\n"
    "VERSION_ID=\"2023\"\n"
    "PLATFORM_ID=\"platform:al2023\"\n"
    "PRETTY_NAME=\"Amazon Linux 2023.6.20241010\"\n"
    "CPE_NAME=\"cpe:2.3:o:amazon:amazon_linux:2023\"\n";

// Amazon Linux 2: no point release, so PRETTY_NAME has only the major.
const std::string kAmazon2OSReleaseContent =
    "NAME=\"Amazon Linux\"\n"
    "VERSION=\"2\"\n"
    "ID=\"amzn\"\n"
    "ID_LIKE=\"centos rhel fedora\"\n"
    "VERSION_ID=\"2\"\n"
    "PRETTY_NAME=\"Amazon Linux 2\"\n"
    "CPE_NAME=\"cpe:2.3:o:amazon:amazon_linux:2\"\n";

// Amazon Linux AMI (AL1): VERSION_ID is major.minor and PRETTY_NAME matches.
const std::string kAmazon1OSReleaseContent =
    "NAME=\"Amazon Linux AMI\"\n"
    "VERSION=\"2018.03\"\n"
    "ID=\"amzn\"\n"
    "ID_LIKE=\"rhel fedora\"\n"
    "VERSION_ID=\"2018.03\"\n"
    "PRETTY_NAME=\"Amazon Linux AMI 2018.03\"\n"
    "CPE_NAME=\"cpe:/o:amazon:linux:2018.03:ga\"\n";

void writeFile(const fs::path& path, const std::string& content) {
  std::ofstream stream(path.string());
  ASSERT_TRUE(stream.is_open());
  stream << content;
}

} // namespace

class OSVersion : public testing::Test {
 protected:
  void SetUp() override {
    directory_ = fs::temp_directory_path() /
                 fs::unique_path("osquery.os_version_tests.%%%%-%%%%");
    fs::create_directories(directory_);
  }

  void TearDown() override {
    fs::remove_all(directory_);
  }

  fs::path directory_;
};

TEST_F(OSVersion, parseOSVersion) {
  struct TestCase {
    std::string name;
    bool oracleRelease;
    bool redhatRelease;
    bool gentooRelease;
    Row want;
  };

  TestCase testCases[] = {
      {"OracleRelease",
       true,
       true,
       false,
       Row({
           {"_id", "1.2.3"},
           {"arch", getMachineArchitecture()},
           {"build", ""},
           {"codename", "foobar"},
           {"major", "1"},
           {"minor", "2"},
           {"name", "Oracle Linux Server"},
           {"patch", "3"},
           {"platform", "foo"},
           {"platform_like", "rhel"},
           {"version", "Oracle Linux Server release 1.2.3"},
       })},
      {"RedhatRelease",
       false,
       true,
       false,
       Row({
           {"_id", "1.2.3"},
           {"arch", getMachineArchitecture()},
           {"build", ""},
           {"codename", "foobar"},
           {"major", "1"},
           {"minor", "2"},
           {"name", "Red Hat Enterprise Linux Server"},
           {"patch", "3"},
           {"platform", "rhel"},
           {"platform_like", "rhel"},
           {"version",
            "Red Hat Enterprise Linux Server release 1.2.3 (Santiago)"},
       })},
      {"GentooRelease",
       false,
       false,
       true,
       Row({
           {"_id", "1.2.3"},
           {"arch", getMachineArchitecture()},
           {"build", ""},
           {"codename", "foobar"},
           {"major", "1"},
           {"minor", "2"},
           {"name", "Gentoo Base System"},
           {"patch", "3"},
           {"platform", "gentoo"},
           {"platform_like", "gentoo"},
           {"version", "Gentoo Base System version 1.2.3"},
       })}};

  for (const auto& tc : testCases) {
    writeFile(directory_ / kOSRelease, kOSReleaseContent);
    if (tc.oracleRelease) {
      writeFile(directory_ / kOracleRelease, kOracleReleaseContent);
    }
    if (tc.redhatRelease) {
      writeFile(directory_ / kRedhatRelease, kRedhatReleaseContent);
    }
    if (tc.gentooRelease) {
      writeFile(directory_ / kGentooRelease, kGentooReleaseContent);
    }

    Row got;
    parseOSVersion(directory_.string(), got);

    for (const auto& name :
         {kOSRelease, kOracleRelease, kRedhatRelease, kGentooRelease}) {
      fs::remove(directory_ / name);
    }

    ASSERT_EQ(got, tc.want) << "Test Case Failed: " << tc.name;
  }
}

TEST_F(OSVersion, parseAmazonLinux) {
  struct TestCase {
    std::string name;
    std::string osRelease;
    Row want;
  };

  TestCase testCases[] = {
      {"AL2023",
       kAmazonOSReleaseContent,
       Row({
           {"_id", "2023"},
           {"arch", getMachineArchitecture()},
           {"cpe_name", "cpe:2.3:o:amazon:amazon_linux:2023"},
           {"major", "2023"},
           {"minor", "6"},
           {"name", "Amazon Linux"},
           {"patch", "20241010"},
           {"platform", "amzn"},
           {"platform_like", "fedora"},
           {"version", "2023"},
       })},
      {"AL2",
       kAmazon2OSReleaseContent,
       Row({
           {"_id", "2"},
           {"arch", getMachineArchitecture()},
           {"cpe_name", "cpe:2.3:o:amazon:amazon_linux:2"},
           {"major", "2"},
           {"minor", "0"},
           {"name", "Amazon Linux"},
           {"patch", "0"},
           {"platform", "amzn"},
           {"platform_like", "centos rhel fedora"},
           {"version", "2"},
       })},
      {"AL1",
       kAmazon1OSReleaseContent,
       Row({
           {"_id", "2018.03"},
           {"arch", getMachineArchitecture()},
           {"cpe_name", "cpe:/o:amazon:linux:2018.03:ga"},
           {"major", "2018"},
           {"minor", "03"},
           {"name", "Amazon Linux AMI"},
           {"patch", "0"},
           {"platform", "amzn"},
           {"platform_like", "rhel fedora"},
           {"version", "2018.03"},
       })}};

  for (const auto& tc : testCases) {
    writeFile(directory_ / kOSRelease, tc.osRelease);

    Row got;
    parseOSVersion(directory_.string(), got);

    fs::remove(directory_ / kOSRelease);

    ASSERT_EQ(got, tc.want) << "Test Case Failed: " << tc.name;
  }
}

// Minimal or legacy Oracle images may lack os-release; the platform must still
// be ol (not the generic posix default), with oracle-release taking precedence
// over the redhat-release it ships alongside.
TEST_F(OSVersion, parseOSVersionOracleWithoutOSRelease) {
  writeFile(directory_ / kOracleRelease, kOracleReleaseContent);
  writeFile(directory_ / kRedhatRelease, kRedhatReleaseContent);

  // genOSVersionImpl() starts from platform = posix, so start there too.
  Row got({{"platform", "posix"}});
  parseOSVersion(directory_.string(), got);

  Row want({
      {"arch", getMachineArchitecture()},
      {"build", ""},
      {"major", "1"},
      {"minor", "2"},
      {"name", "Oracle Linux Server"},
      {"patch", "3"},
      {"platform", "ol"},
      {"platform_like", "rhel"},
      {"version", "Oracle Linux Server release 1.2.3"},
  });
  ASSERT_EQ(got, want);
}

// Release files as Oracle Linux 8.6 ships them. os-release says
// ID_LIKE="fedora", but Oracle Linux is reported as RHEL-like, as before.
TEST_F(OSVersion, parseOracleLinux8) {
  writeFile(directory_ / kOSRelease,
            "NAME=\"Oracle Linux Server\"\n"
            "VERSION=\"8.6\"\n"
            "ID=\"ol\"\n"
            "ID_LIKE=\"fedora\"\n"
            "VARIANT=\"Server\"\n"
            "VARIANT_ID=\"server\"\n"
            "VERSION_ID=\"8.6\"\n"
            "PLATFORM_ID=\"platform:el8\"\n"
            "PRETTY_NAME=\"Oracle Linux Server 8.6\"\n"
            "ANSI_COLOR=\"0;31\"\n"
            "CPE_NAME=\"cpe:/o:oracle:linux:8:6:server\"\n"
            "HOME_URL=\"https://linux.oracle.com/\"\n"
            "BUG_REPORT_URL=\"https://bugzilla.oracle.com/\"\n"
            "\n"
            "ORACLE_BUGZILLA_PRODUCT=\"Oracle Linux 8\"\n"
            "ORACLE_BUGZILLA_PRODUCT_VERSION=8.6\n"
            "ORACLE_SUPPORT_PRODUCT=\"Oracle Linux\"\n"
            "ORACLE_SUPPORT_PRODUCT_VERSION=8.6\n");
  writeFile(directory_ / kOracleRelease, "Oracle Linux Server release 8.6\n");
  writeFile(directory_ / kRedhatRelease,
            "Red Hat Enterprise Linux release 8.6 (Ootpa)\n");

  Row got({{"platform", "posix"}});
  parseOSVersion(directory_.string(), got);

  EXPECT_EQ(got["name"], "Oracle Linux Server");
  EXPECT_EQ(got["platform"], "ol");
  EXPECT_EQ(got["platform_like"], "rhel");
  EXPECT_EQ(got["major"], "8");
  EXPECT_EQ(got["minor"], "6");
  EXPECT_EQ(got["patch"], "0");
  EXPECT_EQ(got["version"], "Oracle Linux Server release 8.6");
  EXPECT_EQ(got["cpe_name"], "cpe:/o:oracle:linux:8:6:server");
}

// Release files as Oracle Linux 6.10 ships them: os-release has no ID_LIKE,
// and most of its lines end in a space after the closing quote.
TEST_F(OSVersion, parseOracleLinux6) {
  writeFile(directory_ / kOSRelease,
            "NAME=\"Oracle Linux Server\" \n"
            "VERSION=\"6.10\" \n"
            "ID=\"ol\" \n"
            "VERSION_ID=\"6.10\" \n"
            "PRETTY_NAME=\"Oracle Linux Server 6.10\"\n"
            "ANSI_COLOR=\"0;31\" \n"
            "CPE_NAME=\"cpe:/o:oracle:linux:6:10:server\"\n"
            "HOME_URL=\"https://linux.oracle.com/\" \n"
            "BUG_REPORT_URL=\"https://bugzilla.oracle.com/\" \n"
            "\n"
            "ORACLE_BUGZILLA_PRODUCT=\"Oracle Linux 6\" \n"
            "ORACLE_BUGZILLA_PRODUCT_VERSION=6.10 \n"
            "ORACLE_SUPPORT_PRODUCT=\"Oracle Linux\" \n"
            "ORACLE_SUPPORT_PRODUCT_VERSION=6.10\n");
  writeFile(directory_ / kOracleRelease, "Oracle Linux Server release 6.10\n");
  writeFile(directory_ / kRedhatRelease,
            "Red Hat Enterprise Linux Server release 6.10 (Santiago)\n");

  Row got({{"platform", "posix"}});
  parseOSVersion(directory_.string(), got);

  EXPECT_EQ(got["platform"], "ol");
  EXPECT_EQ(got["platform_like"], "rhel");
  EXPECT_EQ(got["_id"], "6.10");
  EXPECT_EQ(got["major"], "6");
  EXPECT_EQ(got["minor"], "10");
  EXPECT_EQ(got["version"], "Oracle Linux Server release 6.10");
}

} // namespace tables
} // namespace osquery
