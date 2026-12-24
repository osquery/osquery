/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cerrno>
#include <cstdio>

#include <fcntl.h>
#include <unistd.h>

#include <boost/algorithm/string/trim.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/filesystem.hpp>

#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/logger/logger.h>
#include <osquery/tables/system/linux/tpm_info.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/conversions/tryto.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

namespace {

const std::string kTpmClassDirectory{"/sys/class/tpm"};

// TPM 2.0 command and response constants (TPM 2.0 Library, Part 2).
constexpr std::uint16_t kTpmStNoSessions{0x8001};
constexpr std::uint32_t kTpmCcGetCapability{0x0000017A};
constexpr std::uint32_t kTpmCapTpmProperties{0x00000006};
constexpr std::size_t kTpmHeaderSize{10};
// The kernel's TPM_BUFSIZE: no TPM device returns a larger response.
constexpr std::size_t kTpmMaxResponseSize{4096};

// Fixed properties.
constexpr std::uint32_t kPtFamilyIndicator{kTpm2PtFixed + 0};
constexpr std::uint32_t kPtLevel{kTpm2PtFixed + 1};
constexpr std::uint32_t kPtRevision{kTpm2PtFixed + 2};
constexpr std::uint32_t kPtManufacturer{kTpm2PtFixed + 5};
constexpr std::uint32_t kPtVendorString1{kTpm2PtFixed + 6};
constexpr std::uint32_t kPtVendorString4{kTpm2PtFixed + 9};
constexpr std::uint32_t kPtFirmwareVersion1{kTpm2PtFixed + 11};
constexpr std::uint32_t kPtFirmwareVersion2{kTpm2PtFixed + 12};

// Variable properties, and the bits of them we report.
constexpr std::uint32_t kPtPermanent{kTpm2PtVar + 0};
constexpr std::uint32_t kPtStartupClear{kTpm2PtVar + 1};
constexpr std::uint32_t kPermanentOwnerAuthSet{1u << 0};
constexpr std::uint32_t kStartupClearShEnable{1u << 1};
constexpr std::uint32_t kStartupClearEhEnable{1u << 2};

// The most GetCapability requests sent for one range of properties. Real TPMs
// return the fixed properties in one or two; this covers a TPM that returns
// one property per response for every property the table uses.
constexpr int kMaxCapabilityRequests{16};

// TPM commands and responses are big-endian.
void putUint16(std::string& out, std::uint16_t value) {
  unsigned char bytes[2];
  boost::endian::store_big_u16(bytes, value);
  out.append(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

void putUint32(std::string& out, std::uint32_t value) {
  unsigned char bytes[4];
  boost::endian::store_big_u32(bytes, value);
  out.append(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

std::uint16_t getUint16(const std::string& in, std::size_t offset) {
  return boost::endian::load_big_u16(
      reinterpret_cast<const unsigned char*>(in.data()) + offset);
}

std::uint32_t getUint32(const std::string& in, std::size_t offset) {
  return boost::endian::load_big_u32(
      reinterpret_cast<const unsigned char*>(in.data()) + offset);
}

/// The four bytes of a TPM 2.0 string property, without NULs and padding.
std::string propertyString(std::uint32_t value) {
  std::string text;
  for (int shift = 24; shift >= 0; shift -= 8) {
    auto c = static_cast<char>((value >> shift) & 0xFF);
    if (c != '\0') {
      text.push_back(c);
    }
  }
  return text;
}

/// The printable part of a TPM-provided string, trimmed.
std::string printable(std::string text) {
  for (auto& c : text) {
    if (c < 0x20 || c > 0x7E) {
      c = ' ';
    }
  }
  boost::algorithm::trim(text);
  return text;
}

/// Reads a small sysfs attribute, trimmed. Empty if it does not exist.
std::string readAttribute(const fs::path& path) {
  std::string content;
  if (!pathExists(path).ok() || !readFile(path, content).ok()) {
    return "";
  }
  boost::algorithm::trim(content);
  return content;
}

/// The first of `dir/name` and `dir/device/name` that exists. Kernels before
/// 4.11 put the TPM attributes under the device, newer ones under the class
/// device (with links under the device kept for tpm0).
fs::path attributePath(const fs::path& dir, const std::string& name) {
  auto path = dir / name;
  if (pathExists(path).ok()) {
    return path;
  }
  return dir / "device" / name;
}

/// Sends one command to a TPM device and returns its response.
Status transmitToDevice(int fd,
                        const std::string& command,
                        std::string& response) {
  ssize_t written;
  do {
    written = ::write(fd, command.data(), command.size());
  } while (written < 0 && errno == EINTR);
  if (written < 0) {
    return Status::failure("write failed: errno " + std::to_string(errno));
  }
  if (written != static_cast<ssize_t>(command.size())) {
    return Status::failure("short write: " + std::to_string(written) + " of " +
                           std::to_string(command.size()) + " bytes");
  }

  response.resize(kTpmMaxResponseSize);
  ssize_t read;
  do {
    read = ::read(fd, &response[0], response.size());
  } while (read < 0 && errno == EINTR);
  if (read < 0) {
    return Status::failure("read failed: errno " + std::to_string(errno));
  }
  response.resize(static_cast<std::size_t>(read));
  return Status::success();
}

void genTpm2Info(const std::string& name, Row& row) {
  // Use the kernel's resource manager (/dev/tpmrmN, Linux 4.12+), never
  // /dev/tpmN, which only one process may hold open at a time.
  auto const device = "/dev/tpmrm" + name.substr(3);
  int fd = ::open(device.c_str(), O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    VLOG(1) << "tpm_info: cannot open " << device << ": errno " << errno;
    return;
  }

  auto const send = [fd](const std::string& command, std::string& response) {
    return transmitToDevice(fd, command, response);
  };
  Tpm2Properties properties;
  auto status =
      tpm2ReadProperties(send, kTpm2PtFixed, kTpm2PtFixedCount, properties);
  // A TPM that just failed a request, or sent a malformed response, isn't
  // sent another; the state columns then stay empty.
  if (status.ok()) {
    status = tpm2ReadProperties(send, kTpm2PtVar, 2, properties);
  }
  ::close(fd);

  // Properties from responses that parsed before a failure are still the
  // TPM's own values, so they are reported; the columns they don't cover stay
  // empty.
  if (!status.ok()) {
    VLOG(1) << "tpm_info: cannot read all the properties of " << device << ": "
            << status.getMessage();
  }
  tpm2PropertiesToRow(properties, row);
}

void genTpm12Info(const fs::path& dir, const fs::path& caps, Row& row) {
  tpm12CapsToRow(readAttribute(caps), row);

  for (const auto& column :
       std::map<std::string, std::string>{{"enabled", "enabled"},
                                          {"active", "activated"},
                                          {"owned", "owned"}}) {
    auto value = readAttribute(attributePath(dir, column.first));
    if (value == "0" || value == "1") {
      row[column.second] = value;
    }
  }
}

} // namespace

std::string tpm2GetPropertiesCommand(std::uint32_t first, std::uint32_t count) {
  std::string command;
  putUint16(command, kTpmStNoSessions);
  putUint32(command, 22); // commandSize
  putUint32(command, kTpmCcGetCapability);
  putUint32(command, kTpmCapTpmProperties);
  putUint32(command, first);
  putUint32(command, count);
  return command;
}

Status tpm2ReadProperties(const TpmTransmit& transmit,
                          std::uint32_t first,
                          std::uint32_t count,
                          Tpm2Properties& properties) {
  auto const end = first + count;
  auto next = first;
  for (int i = 0; i < kMaxCapabilityRequests; ++i) {
    std::string response;
    auto status =
        transmit(tpm2GetPropertiesCommand(next, end - next), response);
    if (!status.ok()) {
      return status;
    }

    Tpm2Properties batch;
    bool more_data = false;
    status = tpm2ParsePropertiesResponse(response, batch, more_data);
    if (!status.ok()) {
      return status;
    }

    // A TPM can carry on past the requested range (into the next group of
    // properties); those are not needed, and mean the range is complete.
    bool progressed = false;
    bool past_end = false;
    std::uint32_t last = 0;
    for (const auto& property : batch) {
      if (property.first >= end) {
        past_end = true;
      } else if (property.first >= next) {
        properties.insert(property);
        last = property.first;
        progressed = true;
      }
    }
    if (!more_data || past_end) {
      return Status::success();
    }
    if (!progressed) {
      return Status::failure("TPM claims more properties but returned none");
    }
    next = last + 1;
    if (next >= end) {
      return Status::success();
    }
  }
  return Status::failure("TPM properties still incomplete after " +
                         std::to_string(kMaxCapabilityRequests) + " requests");
}

Status tpm2ParsePropertiesResponse(const std::string& response,
                                   Tpm2Properties& properties,
                                   bool& more_data) {
  more_data = false;
  if (response.size() < kTpmHeaderSize) {
    return Status::failure("response too short");
  }
  if (getUint32(response, 2) != response.size()) {
    return Status::failure("response size does not match its header");
  }
  auto const rc = getUint32(response, 6);
  if (rc != 0) {
    char hex[16];
    std::snprintf(hex, sizeof(hex), "0x%X", rc);
    return Status::failure(std::string("TPM returned ") + hex);
  }
  // A successful response to a command sent without sessions has no sessions
  // either.
  if (getUint16(response, 0) != kTpmStNoSessions) {
    return Status::failure("response has an unexpected tag");
  }

  // moreData (1), capability (4), TPML_TAGGED_TPM_PROPERTY count (4)
  constexpr std::size_t kBodyHeader{kTpmHeaderSize + 1 + 4 + 4};
  if (response.size() < kBodyHeader) {
    return Status::failure("response body too short");
  }
  // moreData is a TPMI_YES_NO.
  auto const more = static_cast<unsigned char>(response[kTpmHeaderSize]);
  if (more > 1) {
    return Status::failure("response has an invalid moreData value");
  }
  if (getUint32(response, kTpmHeaderSize + 1) != kTpmCapTpmProperties) {
    return Status::failure("response is not for TPM properties");
  }
  // The property list is the last thing in the response, so its count has to
  // account for every byte after it.
  auto const count = getUint32(response, kTpmHeaderSize + 5);
  if (response.size() - kBodyHeader != std::size_t{count} * 8) {
    return Status::failure(
        "response size does not match the properties it claims");
  }

  for (std::size_t i = 0; i < count; ++i) {
    auto const offset = kBodyHeader + i * 8;
    properties[getUint32(response, offset)] = getUint32(response, offset + 4);
  }
  more_data = more == 1;
  return Status::success();
}

void tpm2PropertiesToRow(const Tpm2Properties& properties, Row& row) {
  auto const get = [&properties](std::uint32_t tag, std::uint32_t& value) {
    auto it = properties.find(tag);
    if (it == properties.end()) {
      return false;
    }
    value = it->second;
    return true;
  };

  std::uint32_t family = 0;
  std::uint32_t level = 0;
  std::uint32_t revision = 0;
  if (get(kPtFamilyIndicator, family) && get(kPtLevel, level) &&
      get(kPtRevision, revision)) {
    // The format Windows reports, e.g. "2.0, 0, 1.59".
    char text[64];
    std::snprintf(text,
                  sizeof(text),
                  "%s, %u, %u.%02u",
                  printable(propertyString(family)).c_str(),
                  level,
                  revision / 100,
                  revision % 100);
    row["spec_version"] = text;
  }

  std::uint32_t manufacturer = 0;
  if (get(kPtManufacturer, manufacturer)) {
    row["manufacturer_id"] = INTEGER(manufacturer);
    row["manufacturer_name"] = printable(propertyString(manufacturer));
  }

  std::string vendor;
  for (auto tag = kPtVendorString1; tag <= kPtVendorString4; ++tag) {
    std::uint32_t value = 0;
    if (get(tag, value)) {
      vendor += propertyString(value);
    }
  }
  row["product_name"] = printable(vendor);

  std::uint32_t firmware1 = 0;
  std::uint32_t firmware2 = 0;
  if (get(kPtFirmwareVersion1, firmware1) &&
      get(kPtFirmwareVersion2, firmware2)) {
    // The format Windows reports: the two 32-bit words as four 16-bit parts.
    char text[48];
    std::snprintf(text,
                  sizeof(text),
                  "%u.%u.%u.%u",
                  firmware1 >> 16,
                  firmware1 & 0xFFFF,
                  firmware2 >> 16,
                  firmware2 & 0xFFFF);
    row["manufacturer_version"] = text;
  }

  // TPM 2.0 has no separate enable and activate steps. Report the TPM as
  // enabled and activated when its storage and endorsement hierarchies are.
  std::uint32_t startup_clear = 0;
  if (get(kPtStartupClear, startup_clear)) {
    auto const enabled = (startup_clear & kStartupClearShEnable) != 0 &&
                         (startup_clear & kStartupClearEhEnable) != 0;
    row["enabled"] = INTEGER(enabled ? 1 : 0);
    row["activated"] = INTEGER(enabled ? 1 : 0);
  }

  std::uint32_t permanent = 0;
  if (get(kPtPermanent, permanent)) {
    row["owned"] = INTEGER((permanent & kPermanentOwnerAuthSet) != 0 ? 1 : 0);
  }
}

void tpm12CapsToRow(const std::string& caps, Row& row) {
  // Written by the kernel's caps_show:
  //   Manufacturer: 0x49465800
  //   TCG version: 1.2
  //   Firmware version: 3.17
  for (const auto& line : split(caps, "\n")) {
    auto const colon = line.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    auto key = line.substr(0, colon);
    auto value = line.substr(colon + 1);
    boost::algorithm::trim(key);
    boost::algorithm::trim(value);

    if (key == "Manufacturer") {
      auto id = tryTo<std::uint32_t>(value, 16);
      if (id.isValue()) {
        row["manufacturer_id"] = INTEGER(id.get());
        row["manufacturer_name"] = printable(propertyString(id.get()));
      }
    } else if (key == "TCG version") {
      row["spec_version"] = value;
    } else if (key == "Firmware version") {
      row["manufacturer_version"] = value;
    }
  }
}

QueryData genTpmInfo(QueryContext& context) {
  QueryData results;

  boost::system::error_code ec;
  fs::directory_iterator it(kTpmClassDirectory, ec);
  if (ec) {
    // No TPM driver loaded, or no TPM.
    return results;
  }

  for (; it != fs::directory_iterator(); it.increment(ec)) {
    if (ec) {
      break;
    }
    auto const name = it->path().filename().string();
    if (name.rfind("tpm", 0) != 0 || name.size() == 3) {
      continue;
    }

    Row row;
    row["device"] = name;
    auto const dir = it->path();
    auto const caps = attributePath(dir, "caps");
    if (pathExists(caps).ok()) {
      // Only TPM 1.2 devices have a caps attribute.
      genTpm12Info(dir, caps, row);
    } else {
      // The fallback for when /dev/tpmrmN can't be read. genTpm2Info replaces
      // it with the full version (e.g. "2.0, 0, 1.83") when it can.
      if (readAttribute(dir / "tpm_version_major") == "2") {
        row["spec_version"] = "2.0";
      }
      genTpm2Info(name, row);
    }

    auto ppi = readAttribute(dir / "ppi" / "version");
    if (ppi.empty()) {
      ppi = readAttribute(dir / "device" / "ppi" / "version");
    }
    row["physical_presence_version"] = ppi;

    results.push_back(std::move(row));
  }

  return results;
}

} // namespace tables
} // namespace osquery
