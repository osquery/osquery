/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/core/tables.h>
#include <osquery/utils/system/system.h>
#include <osquery/utils/windows/lzxpress.h>

#include <cstring>
#include <string>
#include <vector>

namespace osquery {
namespace tables {

void parsePrefetchData(RowYield& yield,
                       const std::vector<UCHAR>& data,
                       const std::string& file_path);

namespace {

// The structures the parser uses are private to prefetch.cpp, so the buffers
// below are built from byte offsets. They follow the version 30 layout in
// https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20(PF)%20format.asciidoc
const size_t kHeaderSize = 84;
const size_t kFileInfoSize = 136;
const size_t kFileInfoOffset = kHeaderSize;
const size_t kDataOffset = kHeaderSize + kFileInfoSize;

// Fields of PREFETCH_FILE_HEADER.
const size_t kVersionField = 0;
const size_t kSignatureField = 4;
const size_t kFileSizeField = 12;
const size_t kFileNameField = 16;

// Fields of PREFETCH_FILE_INFORMATION.
const size_t kFileNameStringsOffsetField = kFileInfoOffset + 16;
const size_t kFileNameStringsSizeField = kFileInfoOffset + 20;
const size_t kVolumeInformationOffsetField = kFileInfoOffset + 24;
const size_t kNumberOfVolumesField = kFileInfoOffset + 28;
const size_t kVolumesInformationSizeField = kFileInfoOffset + 32;
const size_t kHashStringOffsetField = kFileInfoOffset + 128;
const size_t kHashStringSizeField = kFileInfoOffset + 132;

// Fields of PREFETCH_VOLUME_INFORMATION, relative to the volume offset.
const size_t kDirectoryStringsOffsetField = 28;
const size_t kNumberOfDirectoryStringsField = 32;

// The volume header stride the parser uses for version 30.
const size_t kVolumeHeaderSize = 96;

void putDword(std::vector<UCHAR>& data, size_t offset, DWORD value) {
  std::memcpy(&data[offset], &value, sizeof(value));
}

// Writes str as wide characters at offset, with a terminator unless
// terminated is false. Returns the number of bytes written.
size_t putWide(std::vector<UCHAR>& data,
               size_t offset,
               const std::string& str,
               bool terminated = true) {
  size_t written = 0;
  for (const auto& character : str) {
    WCHAR wide = static_cast<WCHAR>(character);
    std::memcpy(&data[offset + written], &wide, sizeof(wide));
    written += sizeof(wide);
  }
  if (terminated) {
    WCHAR terminator = 0;
    std::memcpy(&data[offset + written], &terminator, sizeof(terminator));
    written += sizeof(terminator);
  }
  return written;
}

// A version 30 prefetch file of total bytes with a valid signature and no
// string regions. Each test fills in the regions it exercises.
std::vector<UCHAR> makePrefetchFile(size_t total) {
  std::vector<UCHAR> data(total, 0);
  putDword(data, kVersionField, 30);
  // 'SCCA' as it appears on disk.
  putDword(data, kSignatureField, 0x41434353);
  putDword(data, kFileSizeField, static_cast<DWORD>(total));
  if (total >= kHeaderSize) {
    putWide(data, kFileNameField, "TEST.EXE");
  }
  return data;
}

std::vector<Row> parseRows(const std::vector<UCHAR>& data) {
  std::vector<Row> rows;
  RowGenerator::pull_type generator(
      [&data](RowYield& yield) { parsePrefetchData(yield, data, "test.pf"); });
  // No range-for: boost.coroutine2's begin/end overloads in namespace std
  // clash with its detail:: ones when the yielded type holds std types.
  while (generator) {
    rows.push_back(static_cast<Row>(*generator.get()));
    generator();
  }
  return rows;
}

} // namespace

// A well formed file parses as before: both file name strings, the directory
// string and the executable path.
TEST(PrefetchTests, test_valid_file) {
  const size_t names_offset = kDataOffset;
  const size_t volume_offset = names_offset + 12;
  const size_t volume_size = 114;
  const size_t hash_offset = volume_offset + volume_size;

  auto data = makePrefetchFile(hash_offset + 20);
  putDword(data, kFileNameStringsOffsetField, static_cast<DWORD>(names_offset));
  putDword(data, kFileNameStringsSizeField, 12);
  putWide(data, names_offset, "\\A");
  putWide(data, names_offset + 6, "\\B");
  putDword(
      data, kVolumeInformationOffsetField, static_cast<DWORD>(volume_offset));
  putDword(data, kNumberOfVolumesField, 1);
  putDword(data, kVolumesInformationSizeField, static_cast<DWORD>(volume_size));
  putDword(data,
           volume_offset + kDirectoryStringsOffsetField,
           static_cast<DWORD>(kVolumeHeaderSize));
  putDword(data, volume_offset + kNumberOfDirectoryStringsField, 1);
  putWide(data, volume_offset + kVolumeHeaderSize + sizeof(USHORT), "\\VOL\\X");
  putDword(data, kHashStringOffsetField, static_cast<DWORD>(hash_offset));
  putDword(data, kHashStringSizeField, 20);
  putWide(data, hash_offset, "\\TEST.EXE");

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("filename"), "TEST.EXE");
  EXPECT_EQ(rows[0].at("accessed_files"), "\\A,\\B");
  EXPECT_EQ(rows[0].at("accessed_files_count"), "2");
  EXPECT_EQ(rows[0].at("accessed_directories"), "\\VOL\\X");
  EXPECT_EQ(rows[0].at("accessed_directories_count"), "1");
  EXPECT_EQ(rows[0].at("executable_path"), "\\TEST.EXE");
}

// A file holding only the 84-byte header is short of the 136-byte file
// information block the parser reads next.
TEST(PrefetchTests, test_file_information_block_truncated) {
  auto data = makePrefetchFile(kHeaderSize);
  EXPECT_TRUE(parseRows(data).empty());
}

// FileNameStringsSize reaches past the end of the data: the scan has to stop
// at the data, and the unterminated tail is dropped.
TEST(PrefetchTests, test_file_name_strings_size_past_end) {
  const size_t names_offset = kDataOffset;
  auto data = makePrefetchFile(names_offset + 10);
  putDword(data, kFileNameStringsOffsetField, static_cast<DWORD>(names_offset));
  putDword(data, kFileNameStringsSizeField, 0x10000);
  putWide(data, names_offset, "\\A");
  putWide(data, names_offset + 6, "\\B", false);

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("accessed_files"), "\\A");
  EXPECT_EQ(rows[0].at("accessed_files_count"), "1");
}

// HashStringOffset plus HashStringSize wraps around 32 bits, so the sum lands
// back inside the data and the region check has to reject it anyway.
TEST(PrefetchTests, test_hash_string_offset_size_wrap) {
  const size_t hash_offset = kDataOffset;
  auto data = makePrefetchFile(hash_offset + 20);
  putWide(data, hash_offset, "\\EVIL.EXE");
  putDword(data, kHashStringOffsetField, static_cast<DWORD>(hash_offset));
  putDword(data,
           kHashStringSizeField,
           static_cast<DWORD>(0u - static_cast<DWORD>(hash_offset) + 8u));

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("executable_path"), "");
}

// VolumesInformationSize reaches past the end of the data: the directory scan
// has to stop at the data rather than at the declared size.
TEST(PrefetchTests, test_volumes_information_size_past_end) {
  const size_t volume_offset = kDataOffset;
  auto data =
      makePrefetchFile(volume_offset + kVolumeHeaderSize + sizeof(USHORT) + 6);
  putDword(
      data, kVolumeInformationOffsetField, static_cast<DWORD>(volume_offset));
  putDword(data, kNumberOfVolumesField, 1);
  putDword(data, kVolumesInformationSizeField, 0x10000);
  putDword(data,
           volume_offset + kDirectoryStringsOffsetField,
           static_cast<DWORD>(kVolumeHeaderSize));
  putDword(data, volume_offset + kNumberOfDirectoryStringsField, 1);
  putWide(
      data, volume_offset + kVolumeHeaderSize + sizeof(USHORT), "\\BC", false);

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("accessed_directories"), "");
  EXPECT_EQ(rows[0].at("accessed_directories_count"), "0");
}

// DirectoryStringsOffset sits at the declared volume size, so the remaining
// size used as the scan bound would underflow.
TEST(PrefetchTests, test_directory_offset_past_volume_size) {
  const size_t volume_offset = kDataOffset;
  auto data =
      makePrefetchFile(volume_offset + kVolumeHeaderSize + sizeof(USHORT) + 12);
  putDword(
      data, kVolumeInformationOffsetField, static_cast<DWORD>(volume_offset));
  putDword(data, kNumberOfVolumesField, 1);
  putDword(data,
           kVolumesInformationSizeField,
           static_cast<DWORD>(kVolumeHeaderSize));
  putDword(data,
           volume_offset + kDirectoryStringsOffsetField,
           static_cast<DWORD>(kVolumeHeaderSize));
  putDword(data, volume_offset + kNumberOfDirectoryStringsField, 1);
  putWide(data, volume_offset + kVolumeHeaderSize + sizeof(USHORT), "\\EVIL");

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("accessed_directories"), "");
  EXPECT_EQ(rows[0].at("accessed_directories_count"), "0");
}

// Several volumes with their own directory strings are all parsed.
TEST(PrefetchTests, test_volumes_with_own_directory_strings) {
  const size_t volume_offset = kDataOffset;
  const size_t first_strings = 2 * kVolumeHeaderSize;
  const size_t second_strings = first_strings + 8;
  const size_t volume_size = second_strings + 12;

  auto data = makePrefetchFile(volume_offset + volume_size);
  putDword(
      data, kVolumeInformationOffsetField, static_cast<DWORD>(volume_offset));
  putDword(data, kNumberOfVolumesField, 2);
  putDword(data, kVolumesInformationSizeField, static_cast<DWORD>(volume_size));
  putDword(data,
           volume_offset + kDirectoryStringsOffsetField,
           static_cast<DWORD>(first_strings));
  putDword(data, volume_offset + kNumberOfDirectoryStringsField, 1);
  putDword(data,
           volume_offset + kVolumeHeaderSize + kDirectoryStringsOffsetField,
           static_cast<DWORD>(second_strings));
  putDword(data,
           volume_offset + kVolumeHeaderSize + kNumberOfDirectoryStringsField,
           1);
  putWide(data, volume_offset + first_strings + sizeof(USHORT), "\\A");
  putWide(data, volume_offset + second_strings + sizeof(USHORT), "\\B");

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("accessed_directories"), "\\A,\\B");
  EXPECT_EQ(rows[0].at("accessed_directories_count"), "2");
}

// One volume with several directory strings, laid out back to back as libscca
// documents each entry: a 2-byte character count (without the terminator),
// then the UTF-16 string and its terminator, so 2 + 2 * (count + 1) bytes and
// no padding. Every string must come back whole, not only the first.
TEST(PrefetchTests, test_consecutive_directory_strings_in_one_volume) {
  const std::vector<std::string> strings = {
      "\\VOLUME{X}",
      "\\VOLUME{X}\\WINDOWS",
      "\\VOLUME{X}\\WINDOWS\\SYSTEM32",
  };

  const size_t volume_offset = kDataOffset;
  const size_t strings_offset = kVolumeHeaderSize;
  size_t strings_size = 0;
  for (const auto& str : strings) {
    strings_size += sizeof(USHORT) + (str.size() + 1) * sizeof(WCHAR);
  }
  const size_t volume_size = strings_offset + strings_size;

  auto data = makePrefetchFile(volume_offset + volume_size);
  putDword(
      data, kVolumeInformationOffsetField, static_cast<DWORD>(volume_offset));
  putDword(data, kNumberOfVolumesField, 1);
  putDword(data, kVolumesInformationSizeField, static_cast<DWORD>(volume_size));
  putDword(data,
           volume_offset + kDirectoryStringsOffsetField,
           static_cast<DWORD>(strings_offset));
  putDword(data,
           volume_offset + kNumberOfDirectoryStringsField,
           static_cast<DWORD>(strings.size()));

  size_t entry = volume_offset + strings_offset;
  for (const auto& str : strings) {
    USHORT count = static_cast<USHORT>(str.size());
    std::memcpy(&data[entry], &count, sizeof(count));
    entry += sizeof(count);
    entry += putWide(data, entry, str);
  }

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("accessed_directories"),
            "\\VOLUME{X},\\VOLUME{X}\\WINDOWS,\\VOLUME{X}\\WINDOWS\\SYSTEM32");
  EXPECT_EQ(rows[0].at("accessed_directories_count"), "3");
}

// Every volume points at the same directory strings. Parsing them once per
// volume would make the output grow with the square of the file size (here,
// about 300 volumes times 3000 strings); the strings parsed must instead fit
// in the volume information, with the volume headers.
TEST(PrefetchTests, test_volumes_sharing_directory_strings) {
  const size_t volume_offset = kDataOffset;
  const DWORD volume_count = 300;
  const DWORD string_count = 3000;
  const size_t strings_offset = volume_count * kVolumeHeaderSize;
  // A size field and "\DD" with its terminator.
  const size_t string_size = sizeof(USHORT) + 4 * sizeof(WCHAR);
  const size_t volume_size = strings_offset + string_count * string_size;

  auto data = makePrefetchFile(volume_offset + volume_size + 16);
  putDword(
      data, kVolumeInformationOffsetField, static_cast<DWORD>(volume_offset));
  putDword(data, kNumberOfVolumesField, volume_count);
  putDword(data, kVolumesInformationSizeField, static_cast<DWORD>(volume_size));
  for (size_t i = 0; i < volume_count; ++i) {
    const auto header = volume_offset + i * kVolumeHeaderSize;
    putDword(data,
             header + kDirectoryStringsOffsetField,
             static_cast<DWORD>(strings_offset));
    putDword(data, header + kNumberOfDirectoryStringsField, string_count);
  }
  for (size_t i = 0; i < string_count; ++i) {
    putWide(data,
            volume_offset + strings_offset + i * string_size + sizeof(USHORT),
            "\\DD");
  }

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  auto count = std::stoul(rows[0].at("accessed_directories_count"));
  EXPECT_GT(count, 0U);
  // Each parsed string is at least a size field and one character.
  EXPECT_LE(count, volume_size / (sizeof(USHORT) + 2 * sizeof(WCHAR)));
}

// Two volumes point at the same unterminated region, a third at a valid
// string. The scan of an unterminated string must count against the budget:
// otherwise every volume repeats it, and the work stays quadratic in the
// file size. Charging it stops the parse before the third volume's string.
TEST(PrefetchTests, test_unterminated_directory_string_charged_to_budget) {
  const size_t volume_offset = kDataOffset;
  const DWORD volume_count = 3;
  const size_t valid_offset = volume_count * kVolumeHeaderSize;
  const size_t region_offset =
      valid_offset + sizeof(USHORT) + 4 * sizeof(WCHAR);
  const size_t region_wchars = 400;
  const size_t volume_size =
      region_offset + sizeof(USHORT) + region_wchars * sizeof(WCHAR);

  auto data = makePrefetchFile(volume_offset + volume_size + 16);
  putDword(
      data, kVolumeInformationOffsetField, static_cast<DWORD>(volume_offset));
  putDword(data, kNumberOfVolumesField, volume_count);
  putDword(data, kVolumesInformationSizeField, static_cast<DWORD>(volume_size));
  // Volumes 0 and 1 share an unterminated region, volume 2 a valid string.
  for (size_t i = 0; i < 2; ++i) {
    const auto header = volume_offset + i * kVolumeHeaderSize;
    putDword(data,
             header + kDirectoryStringsOffsetField,
             static_cast<DWORD>(region_offset));
    putDword(data, header + kNumberOfDirectoryStringsField, 1);
  }
  const auto third = volume_offset + 2 * kVolumeHeaderSize;
  putDword(data,
           third + kDirectoryStringsOffsetField,
           static_cast<DWORD>(valid_offset));
  putDword(data, third + kNumberOfDirectoryStringsField, 1);
  putWide(data, volume_offset + valid_offset + sizeof(USHORT), "\\A");
  putWide(data,
          volume_offset + region_offset + sizeof(USHORT),
          std::string(region_wchars, 'D'),
          false);

  auto rows = parseRows(data);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].at("accessed_directories"), "");
  EXPECT_EQ(rows[0].at("accessed_directories_count"), "0");
}

// The uncompressed size is read from the file; one out of range is refused
// before anything is allocated.
TEST(PrefetchTests, test_decompress_size_limits) {
  std::vector<UCHAR> compressed(64, 0);
  EXPECT_TRUE(decompressLZxpress(compressed, 0xFFFFFFFF).isError());
  EXPECT_TRUE(decompressLZxpress(compressed, 0).isError());

  std::vector<UCHAR> truncated(4, 0);
  EXPECT_TRUE(decompressLZxpress(truncated, 1024).isError());
}

} // namespace tables
} // namespace osquery
