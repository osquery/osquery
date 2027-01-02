/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <osquery/utils/system/system.h>

#include <Wintrust.h>
#include <wincrypt.h>

#include <boost/algorithm/hex.hpp>
#include <boost/algorithm/string.hpp>

#include <boost/filesystem.hpp>

#include <cstdio>
#include <iterator>
#include <optional>
#include <unordered_map>
#include <utility>

#include <osquery/core/tables.h>
#include <osquery/logger/logger.h>
#include <osquery/sql/sql.h>

#include <osquery/filesystem/fileops.h>
#include <osquery/tables/system/windows/certificates.h>
#include <osquery/utils/conversions/join.h>
#include <osquery/utils/conversions/tryto.h>
#include <osquery/utils/conversions/windows/strings.h>
#include <osquery/utils/conversions/windows/windows_time.h>
#include <osquery/utils/system/windows/users_groups_helpers.h>

namespace fs = boost::filesystem;

namespace osquery {
namespace tables {

using ServiceNameMap = std::unordered_map<std::string, std::string>;

#define CERT_ENCODING (PKCS_7_ASN_ENCODING | X509_ASN_ENCODING)

const std::map<unsigned long, std::string> kKeyUsages = {
    {CERT_DATA_ENCIPHERMENT_KEY_USAGE, "CERT_DATA_ENCIPHERMENT_KEY_USAGE"},
    {CERT_DIGITAL_SIGNATURE_KEY_USAGE, "CERT_DIGITAL_SIGNATURE_KEY_USAGE"},
    {CERT_KEY_AGREEMENT_KEY_USAGE, "CERT_KEY_AGREEMENT_KEY_USAGE"},
    {CERT_KEY_CERT_SIGN_KEY_USAGE, "CERT_KEY_CERT_SIGN_KEY_USAGE"},
    {CERT_KEY_ENCIPHERMENT_KEY_USAGE, "CERT_KEY_ENCIPHERMENT_KEY_USAGE"},
    {CERT_NON_REPUDIATION_KEY_USAGE, "CERT_NON_REPUDIATION_KEY_USAGE"},
    {CERT_OFFLINE_CRL_SIGN_KEY_USAGE, "CERT_OFFLINE_CRL_SIGN_KEY_USAGE"}};

/// A struct holding the arguments we pass to the WinAPI callback function
typedef struct _ENUM_ARG {
  DWORD dwFlags;
  const void* pvStoreLocationPara;
  QueryData* results;
  std::string storeLocation;
  ServiceNameMap service2sidCache;
} ENUM_ARG, *PENUM_ARG;

template <typename Iterator>
inline void toHexStr(Iterator begin,
                     Iterator end,
                     std::string& output,
                     bool littleEndian = false) {
  std::string s = std::string(begin, end);
  if (littleEndian) {
    std::reverse_iterator<std::string::iterator> r = s.rbegin();
    boost::algorithm::hex(std::string(r, s.rend()), back_inserter(output));
  } else {
    boost::algorithm::hex(s, back_inserter(output));
  }
}

std::string cryptOIDToString(const char* objId) {
  if (objId == nullptr) {
    return "";
  }
  auto objKeyId = const_cast<char*>(objId);
  auto oidInfo = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, objKeyId, 0);
  return oidInfo == nullptr ? "" : wstringToString(oidInfo->pwszName);
}

std::string getKeyUsage(const PCERT_INFO& certInfo) {
  // Key usage size is 1 or 2 bytes of data, we use 4 to cast to uint
  constexpr uint32_t keyUsageSize = 4;
  uint32_t keyUsage;
  auto ret = CertGetIntendedKeyUsage(CERT_ENCODING,
                                     certInfo,
                                     reinterpret_cast<BYTE*>(&keyUsage),
                                     keyUsageSize);
  if (ret == 0) {
    return "";
  }
  std::vector<std::string> usages;
  for (const auto& kv : kKeyUsages) {
    if (keyUsage & kv.first) {
      usages.push_back(kv.second);
    }
  }
  return join(usages, ",");
}

/// Decode a certificate extension into the given buffer
bool decodeCertExtension(LPCSTR structType,
                         const CERT_EXTENSION* extension,
                         std::vector<BYTE>& buffer) {
  unsigned long structSize = 0;
  auto ret = CryptDecodeObjectEx(CERT_ENCODING,
                                 structType,
                                 extension->Value.pbData,
                                 extension->Value.cbData,
                                 CRYPT_DECODE_NOCOPY_FLAG,
                                 nullptr,
                                 nullptr,
                                 &structSize);
  // With no output buffer the call reports the size it needs. Accept
  // ERROR_MORE_DATA as well as success for that, and fail on anything else.
  if ((ret == 0 && GetLastError() != ERROR_MORE_DATA) || structSize == 0) {
    VLOG(1) << "Failed to size certificate extension with " << GetLastError();
    return false;
  }

  buffer.resize(structSize, 0);
  ret = CryptDecodeObjectEx(CERT_ENCODING,
                            structType,
                            extension->Value.pbData,
                            extension->Value.cbData,
                            CRYPT_DECODE_NOCOPY_FLAG,
                            nullptr,
                            buffer.data(),
                            &structSize);
  if (ret == 0) {
    VLOG(1) << "Failed to decode certificate extension with " << GetLastError();
    return false;
  }

  return true;
}

/// Render an alternate name IP address the way OpenSSL prints it, so the
/// column reads the same across platforms
std::string formatAltNameIpAddress(const CRYPT_DATA_BLOB& address) {
  std::vector<std::string> parts;

  if (address.cbData == 4) {
    for (unsigned long i = 0; i < address.cbData; i++) {
      parts.push_back(std::to_string(address.pbData[i]));
    }

    return join(parts, ".");
  }

  if (address.cbData == 16) {
    constexpr char kHexDigits[] = "0123456789ABCDEF";

    for (unsigned long i = 0; i < address.cbData; i += 2) {
      // Match OpenSSL's ipaddr_to_asc, which prints each group as uppercase
      // hex with no leading zeroes and no run compression
      unsigned int group_value =
          (address.pbData[i] << 8) | address.pbData[i + 1];
      std::string group;

      while (group_value != 0) {
        group.insert(group.begin(), kHexDigits[group_value & 0x0F]);
        group_value >>= 4;
      }

      parts.push_back(group.empty() ? "0" : group);
    }

    return join(parts, ":");
  }

  return "";
}

/// The short name OpenSSL prints for a distinguished name attribute, or the
/// dotted OID if it has none. The names are OpenSSL 3.6.5's for every
/// attribute it knows under the X.520 (2.5.4), COSINE/LDAP
/// (0.9.2342.19200300.100.1), PKCS#9 (1.2.840.113549.1.9) and EV jurisdiction
/// (1.3.6.1.4.1.311.60.2.1) arcs.
std::string oneLineFieldName(const std::string& oid) {
  static const std::unordered_map<std::string, std::string> kShortNames = {
      {"0.9.2342.19200300.100.1.1", "UID"},
      {"0.9.2342.19200300.100.1.2", "textEncodedORAddress"},
      {"0.9.2342.19200300.100.1.3", "mail"},
      {"0.9.2342.19200300.100.1.4", "info"},
      {"0.9.2342.19200300.100.1.5", "favouriteDrink"},
      {"0.9.2342.19200300.100.1.6", "roomNumber"},
      {"0.9.2342.19200300.100.1.7", "photo"},
      {"0.9.2342.19200300.100.1.8", "userClass"},
      {"0.9.2342.19200300.100.1.9", "host"},
      {"0.9.2342.19200300.100.1.10", "manager"},
      {"0.9.2342.19200300.100.1.11", "documentIdentifier"},
      {"0.9.2342.19200300.100.1.12", "documentTitle"},
      {"0.9.2342.19200300.100.1.13", "documentVersion"},
      {"0.9.2342.19200300.100.1.14", "documentAuthor"},
      {"0.9.2342.19200300.100.1.15", "documentLocation"},
      {"0.9.2342.19200300.100.1.20", "homeTelephoneNumber"},
      {"0.9.2342.19200300.100.1.21", "secretary"},
      {"0.9.2342.19200300.100.1.22", "otherMailbox"},
      {"0.9.2342.19200300.100.1.23", "lastModifiedTime"},
      {"0.9.2342.19200300.100.1.24", "lastModifiedBy"},
      {"0.9.2342.19200300.100.1.25", "DC"},
      {"0.9.2342.19200300.100.1.26", "aRecord"},
      {"0.9.2342.19200300.100.1.27", "pilotAttributeType27"},
      {"0.9.2342.19200300.100.1.28", "mXRecord"},
      {"0.9.2342.19200300.100.1.29", "nSRecord"},
      {"0.9.2342.19200300.100.1.30", "sOARecord"},
      {"0.9.2342.19200300.100.1.31", "cNAMERecord"},
      {"0.9.2342.19200300.100.1.37", "associatedDomain"},
      {"0.9.2342.19200300.100.1.38", "associatedName"},
      {"0.9.2342.19200300.100.1.39", "homePostalAddress"},
      {"0.9.2342.19200300.100.1.40", "personalTitle"},
      {"0.9.2342.19200300.100.1.41", "mobileTelephoneNumber"},
      {"0.9.2342.19200300.100.1.42", "pagerTelephoneNumber"},
      {"0.9.2342.19200300.100.1.43", "friendlyCountryName"},
      {"0.9.2342.19200300.100.1.44", "uid"},
      {"0.9.2342.19200300.100.1.45", "organizationalStatus"},
      {"0.9.2342.19200300.100.1.46", "janetMailbox"},
      {"0.9.2342.19200300.100.1.47", "mailPreferenceOption"},
      {"0.9.2342.19200300.100.1.48", "buildingName"},
      {"0.9.2342.19200300.100.1.49", "dSAQuality"},
      {"0.9.2342.19200300.100.1.50", "singleLevelQuality"},
      {"0.9.2342.19200300.100.1.51", "subtreeMinimumQuality"},
      {"0.9.2342.19200300.100.1.52", "subtreeMaximumQuality"},
      {"0.9.2342.19200300.100.1.53", "personalSignature"},
      {"0.9.2342.19200300.100.1.54", "dITRedirect"},
      {"0.9.2342.19200300.100.1.55", "audio"},
      {"0.9.2342.19200300.100.1.56", "documentPublisher"},
      {"1.2.840.113549.1.9.1", "emailAddress"},
      {"1.2.840.113549.1.9.2", "unstructuredName"},
      {"1.2.840.113549.1.9.3", "contentType"},
      {"1.2.840.113549.1.9.4", "messageDigest"},
      {"1.2.840.113549.1.9.5", "signingTime"},
      {"1.2.840.113549.1.9.6", "countersignature"},
      {"1.2.840.113549.1.9.7", "challengePassword"},
      {"1.2.840.113549.1.9.8", "unstructuredAddress"},
      {"1.2.840.113549.1.9.9", "extendedCertificateAttributes"},
      {"1.2.840.113549.1.9.14", "extReq"},
      {"1.2.840.113549.1.9.15", "SMIME-CAPS"},
      {"1.2.840.113549.1.9.16", "SMIME"},
      {"1.2.840.113549.1.9.20", "friendlyName"},
      {"1.2.840.113549.1.9.21", "localKeyID"},
      {"1.2.840.113549.1.9.52", "id-aa-CMSAlgorithmProtection"},
      {"1.3.6.1.4.1.311.60.2.1.1", "jurisdictionL"},
      {"1.3.6.1.4.1.311.60.2.1.2", "jurisdictionST"},
      {"1.3.6.1.4.1.311.60.2.1.3", "jurisdictionC"},
      {"2.5.4.3", "CN"},
      {"2.5.4.4", "SN"},
      {"2.5.4.5", "serialNumber"},
      {"2.5.4.6", "C"},
      {"2.5.4.7", "L"},
      {"2.5.4.8", "ST"},
      {"2.5.4.9", "street"},
      {"2.5.4.10", "O"},
      {"2.5.4.11", "OU"},
      {"2.5.4.12", "title"},
      {"2.5.4.13", "description"},
      {"2.5.4.14", "searchGuide"},
      {"2.5.4.15", "businessCategory"},
      {"2.5.4.16", "postalAddress"},
      {"2.5.4.17", "postalCode"},
      {"2.5.4.18", "postOfficeBox"},
      {"2.5.4.19", "physicalDeliveryOfficeName"},
      {"2.5.4.20", "telephoneNumber"},
      {"2.5.4.21", "telexNumber"},
      {"2.5.4.22", "teletexTerminalIdentifier"},
      {"2.5.4.23", "facsimileTelephoneNumber"},
      {"2.5.4.24", "x121Address"},
      {"2.5.4.25", "internationaliSDNNumber"},
      {"2.5.4.26", "registeredAddress"},
      {"2.5.4.27", "destinationIndicator"},
      {"2.5.4.28", "preferredDeliveryMethod"},
      {"2.5.4.29", "presentationAddress"},
      {"2.5.4.30", "supportedApplicationContext"},
      {"2.5.4.31", "member"},
      {"2.5.4.32", "owner"},
      {"2.5.4.33", "roleOccupant"},
      {"2.5.4.34", "seeAlso"},
      {"2.5.4.35", "userPassword"},
      {"2.5.4.36", "userCertificate"},
      {"2.5.4.37", "cACertificate"},
      {"2.5.4.38", "authorityRevocationList"},
      {"2.5.4.39", "certificateRevocationList"},
      {"2.5.4.40", "crossCertificatePair"},
      {"2.5.4.41", "name"},
      {"2.5.4.42", "GN"},
      {"2.5.4.43", "initials"},
      {"2.5.4.44", "generationQualifier"},
      {"2.5.4.45", "x500UniqueIdentifier"},
      {"2.5.4.46", "dnQualifier"},
      {"2.5.4.47", "enhancedSearchGuide"},
      {"2.5.4.48", "protocolInformation"},
      {"2.5.4.49", "distinguishedName"},
      {"2.5.4.50", "uniqueMember"},
      {"2.5.4.51", "houseIdentifier"},
      {"2.5.4.52", "supportedAlgorithms"},
      {"2.5.4.53", "deltaRevocationList"},
      {"2.5.4.54", "dmdName"},
      {"2.5.4.65", "pseudonym"},
      {"2.5.4.72", "role"},
      {"2.5.4.97", "organizationIdentifier"},
      {"2.5.4.98", "c3"},
      {"2.5.4.99", "n3"},
      {"2.5.4.100", "dnsName"},
  };
  auto it = kShortNames.find(oid);
  return it != kShortNames.end() ? it->second : oid;
}

/// Escapes a UTF-8 attribute value the way OpenSSL's X509_NAME_print_ex does
/// with XN_FLAG_ONELINE: the value is quoted if it holds , + ; < > or starts
/// with # or a space or ends with a space, " and \ get a backslash, and control
/// characters and every byte of a non-ASCII character become \XX.
std::string escapeOneLineValue(const std::string& value) {
  std::string out;
  bool quote = false;
  for (std::size_t i = 0; i < value.size(); ++i) {
    auto const c = static_cast<unsigned char>(value[i]);
    auto const last = i + 1 == value.size();
    // OpenSSL treats a one-character value as last, not first.
    auto const first = i == 0 && !last;
    if (c < 0x20 || c >= 0x7F) {
      char hex[4];
      std::snprintf(hex, sizeof(hex), "\\%02X", c);
      out += hex;
      continue;
    }
    switch (c) {
    case ',':
    case '+':
    case ';':
    case '<':
    case '>':
      quote = true;
      break;
    case '#':
      quote = quote || first;
      break;
    case ' ':
      quote = quote || first || last;
      break;
    case '"':
    case '\\':
      out += '\\';
      break;
    default:
      break;
    }
    out += static_cast<char>(c);
  }
  return quote ? "\"" + out + "\"" : out;
}

/// A distinguished name in OpenSSL's XN_FLAG_ONELINE format, as
/// GENERAL_NAME_print writes a DirName: "C = US, O = Example, CN = test", with
/// " + " between the attributes of a multi-valued RDN. Each RDN is a list of
/// (OID, UTF-8 value) pairs.
std::string formatOneLineName(
    const std::vector<std::vector<std::pair<std::string, std::string>>>& rdns) {
  std::string out;
  for (std::size_t i = 0; i < rdns.size(); ++i) {
    if (i != 0) {
      out += ", ";
    }
    for (std::size_t j = 0; j < rdns[i].size(); ++j) {
      if (j != 0) {
        out += " + ";
      }
      out += oneLineFieldName(rdns[i][j].first) + " = " +
             escapeOneLineValue(rdns[i][j].second);
    }
  }
  return out;
}

/// A DirName alternate name in the format OpenSSL's GENERAL_NAME_print uses
/// (XN_FLAG_ONELINE), so the column reads the same across platforms.
std::string formatAltNameDirectoryName(const CERT_NAME_BLOB& name) {
  // X509_UNICODE_NAME decodes every string attribute value to UTF-16.
  unsigned long size = 0;
  auto ret = CryptDecodeObjectEx(CERT_ENCODING,
                                 X509_UNICODE_NAME,
                                 name.pbData,
                                 name.cbData,
                                 CRYPT_DECODE_NOCOPY_FLAG,
                                 nullptr,
                                 nullptr,
                                 &size);
  if ((ret == 0 && GetLastError() != ERROR_MORE_DATA) || size == 0) {
    return "";
  }

  std::vector<BYTE> buffer(size, 0);
  ret = CryptDecodeObjectEx(CERT_ENCODING,
                            X509_UNICODE_NAME,
                            name.pbData,
                            name.cbData,
                            CRYPT_DECODE_NOCOPY_FLAG,
                            nullptr,
                            buffer.data(),
                            &size);
  if (ret == 0) {
    return "";
  }

  auto nameInfo = reinterpret_cast<PCERT_NAME_INFO>(buffer.data());
  std::vector<std::vector<std::pair<std::string, std::string>>> rdns;
  for (unsigned long i = 0; i < nameInfo->cRDN; i++) {
    std::vector<std::pair<std::string, std::string>> rdn;
    const auto& rdnInfo = nameInfo->rgRDN[i];
    for (unsigned long j = 0; j < rdnInfo.cRDNAttr; j++) {
      const auto& attr = rdnInfo.rgRDNAttr[j];
      std::string value;
      if (IS_CERT_RDN_CHAR_STRING(attr.dwValueType)) {
        value = wstringToString(
            std::wstring(reinterpret_cast<const wchar_t*>(attr.Value.pbData),
                         attr.Value.cbData / sizeof(wchar_t)));
      } else {
        // OpenSSL prints a value that isn't a string as # and the hex of its
        // DER encoding; only the value's own bytes are available here.
        value = "#";
        boost::algorithm::hex(attr.Value.pbData,
                              attr.Value.pbData + attr.Value.cbData,
                              std::back_inserter(value));
      }
      rdn.emplace_back(attr.pszObjId, value);
    }
    rdns.push_back(std::move(rdn));
  }
  return formatOneLineName(rdns);
}

/// The text of a DER-encoded string of type `tag` (0x0C UTF8String or 0x16
/// IA5String), or nothing if `value` isn't exactly one such string.
std::optional<std::string> derStringContents(const CRYPT_OBJID_BLOB& value,
                                             BYTE tag) {
  const BYTE* data = value.pbData;
  std::size_t size = value.cbData;

  // Unwrap the [0] EXPLICIT tag of the otherName value, if it's present.
  if (size >= 2 && data[0] == 0xA0) {
    data += 2;
    size -= 2;
    if ((value.pbData[1] & 0x80) != 0) {
      auto count = value.pbData[1] & 0x7F;
      if (size < count) {
        return std::nullopt;
      }
      data += count;
      size -= count;
    }
  }

  if (size < 2 || data[0] != tag) {
    return std::nullopt;
  }
  std::size_t length = data[1];
  std::size_t offset = 2;
  if ((length & 0x80) != 0) {
    std::size_t count = length & 0x7F;
    if (count == 0 || count > 4 || size < 2 + count) {
      return std::nullopt;
    }
    length = 0;
    for (std::size_t i = 0; i < count; i++) {
      length = (length << 8) | data[2 + i];
    }
    offset = 2 + count;
  }
  if (offset + length != size) {
    return std::nullopt;
  }
  return std::string(reinterpret_cast<const char*>(data + offset), length);
}

/// An otherName alternate name in the format OpenSSL's GENERAL_NAME_print
/// uses: the types it knows, by name, and "othername:<unsupported>" for the
/// rest.
std::string formatAltNameOtherName(const CERT_OTHER_NAME& otherName) {
  static const std::unordered_map<std::string, std::string> kOtherNames = {
      {"1.3.6.1.5.5.7.8.9", "SmtpUTF8Mailbox"},
      {"1.3.6.1.5.5.7.8.5", "XmppAddr"},
      {"1.3.6.1.5.5.7.8.7", "SRVName"},
      {szOID_NT_PRINCIPAL_NAME, "UPN"},
      {"1.3.6.1.5.5.7.8.8", "NAIRealm"},
  };

  auto const unsupported = std::string("othername:<unsupported>");
  if (otherName.pszObjId == nullptr) {
    return unsupported;
  }
  auto it = kOtherNames.find(otherName.pszObjId);
  if (it == kOtherNames.end()) {
    return unsupported;
  }

  // As in OpenSSL, SRVName must be an IA5String and the others UTF8Strings.
  auto const tag = it->second == "SRVName" ? BYTE{0x16} : BYTE{0x0C};
  auto contents = derStringContents(otherName.Value, tag);
  if (!contents.has_value()) {
    return unsupported;
  }
  return "othername:" + it->second + ":" + *contents;
}

std::string getSubjectAltNames(const PCERT_INFO& certInfo) {
  auto extension = CertFindExtension(
      szOID_SUBJECT_ALT_NAME2, certInfo->cExtension, certInfo->rgExtension);

  if (extension == nullptr) {
    // Certificates predating RFC 3280 carry the alternate name under the
    // obsolete OID
    extension = CertFindExtension(
        szOID_SUBJECT_ALT_NAME, certInfo->cExtension, certInfo->rgExtension);
  }

  if (extension == nullptr) {
    return "";
  }

  std::vector<BYTE> buffer;
  if (!decodeCertExtension(X509_ALTERNATE_NAME, extension, buffer)) {
    return "";
  }

  auto altNameInfo = reinterpret_cast<PCERT_ALT_NAME_INFO>(buffer.data());
  std::vector<std::string> names;

  for (unsigned long i = 0; i < altNameInfo->cAltEntry; i++) {
    auto& entry = altNameInfo->rgAltEntry[i];

    switch (entry.dwAltNameChoice) {
    case CERT_ALT_NAME_DNS_NAME:
      names.push_back("DNS:" + wstringToString(entry.pwszDNSName));
      break;

    case CERT_ALT_NAME_RFC822_NAME:
      names.push_back("email:" + wstringToString(entry.pwszRfc822Name));
      break;

    case CERT_ALT_NAME_URL:
      names.push_back("URI:" + wstringToString(entry.pwszURL));
      break;

    case CERT_ALT_NAME_IP_ADDRESS: {
      auto address = formatAltNameIpAddress(entry.IPAddress);
      if (!address.empty()) {
        names.push_back("IP Address:" + address);
      }
      break;
    }

    case CERT_ALT_NAME_REGISTERED_ID:
      names.push_back(std::string("Registered ID:") + entry.pszRegisteredID);
      break;

    case CERT_ALT_NAME_DIRECTORY_NAME: {
      auto name = formatAltNameDirectoryName(entry.DirectoryName);
      if (!name.empty()) {
        names.push_back("DirName:" + name);
      }
      break;
    }

    case CERT_ALT_NAME_OTHER_NAME:
      names.push_back(entry.pOtherName != nullptr
                          ? formatAltNameOtherName(*entry.pOtherName)
                          : "othername:<unsupported>");
      break;

    // OpenSSL doesn't decode these two either.
    case CERT_ALT_NAME_X400_ADDRESS:
      names.push_back("X400Name:<unsupported>");
      break;

    case CERT_ALT_NAME_EDI_PARTY_NAME:
      names.push_back("EdiPartyName:<unsupported>");
      break;

    default:
      break;
    }
  }

  return join(names, ", ");
}

bool isCertificateAuthority(const PCERT_INFO& certInfo) {
  // A key usage that can't be decoded leaves this at 0, and so allows nothing.
  // The call fails without an error both then and when there is no key usage,
  // so look for the extension to tell them apart.
  uint32_t keyUsage = 0;
  CertGetIntendedKeyUsage(CERT_ENCODING,
                          certInfo,
                          reinterpret_cast<BYTE*>(&keyUsage),
                          sizeof(keyUsage));
  auto const hasKeyUsage = CertFindExtension(szOID_KEY_USAGE,
                                             certInfo->cExtension,
                                             certInfo->rgExtension) != nullptr;
  if (hasKeyUsage && (keyUsage & CERT_KEY_CERT_SIGN_KEY_USAGE) == 0) {
    return false;
  }

  auto extension = CertFindExtension(
      szOID_BASIC_CONSTRAINTS2, certInfo->cExtension, certInfo->rgExtension);
  if (extension != nullptr) {
    std::vector<BYTE> buffer;
    if (!decodeCertExtension(X509_BASIC_CONSTRAINTS2, extension, buffer)) {
      return false;
    }
    return reinterpret_cast<PCERT_BASIC_CONSTRAINTS2_INFO>(buffer.data())
               ->fCA != FALSE;
  }

  // Without basic constraints, OpenSSL accepts a key usage that allows signing
  // certificates, and self-signed version 1 certificates, which predate
  // extensions. Windows still ships roots of that kind.
  return hasKeyUsage ||
         (certInfo->dwVersion == CERT_V1 &&
          WTHelperCertIsSelfSigned(CERT_ENCODING, certInfo) != FALSE);
}

void getCertCtxProp(const PCCERT_CONTEXT& certContext,
                    unsigned long propId,
                    std::vector<BYTE>& dataBuff) {
  unsigned long dataBuffLen = 0;
  auto ret = CertGetCertificateContextProperty(
      certContext, propId, nullptr, &dataBuffLen);
  if (ret == 0) {
    VLOG(1) << "Failed to get certificate property structure " << propId
            << " with " << GetLastError();
    return;
  }

  dataBuff.resize(dataBuffLen, 0);
  ret = CertGetCertificateContextProperty(
      certContext, propId, dataBuff.data(), &dataBuffLen);

  if (ret == 0) {
    VLOG(1) << "Failed to get certificate property structure " << propId
            << " with " << GetLastError();
  }
}

std::string constructDisplayStoreName(const std::string& serviceNameOrUserId,
                                      const std::string& storeNameLocalized) {
  if (serviceNameOrUserId.empty()) {
    return storeNameLocalized;
  } else {
    return serviceNameOrUserId + "\\" + storeNameLocalized;
  }
}

/**
 * Given a string with the structure described in `parseSystemStoreString`
 * return the prefix, if it exists.
 */
std::string extractServiceOrUserId(LPCWSTR sysStoreW) {
  const auto& certStoreNameString = wstringToString(sysStoreW);

  // Check if there was a backslash, and parse id from start if so
  auto delimiter = certStoreNameString.find('\\');
  if (delimiter == std::string::npos) {
    return "";
  } else {
    return certStoreNameString.substr(0, delimiter);
  }
}

/**
 * Given a string with the structure described in `parseSystemStoreString`
 * return the unlocalized system store name.
 */
LPCWSTR extractStoreName(LPCWSTR sysStoreW) {
  auto* delimiter = wcschr(sysStoreW, L'\\');
  if (delimiter == nullptr) {
    return sysStoreW;
  } else {
    return delimiter + 1;
  }
}

/**
 * Convert a system store name to std::string and localize, if possible.
 */
std::string getLocalizedStoreName(LPCWSTR storeNameW) {
  auto* localizedName = CryptFindLocalizedName(storeNameW);
  if (localizedName == nullptr) {
    return wstringToString(storeNameW);
  } else {
    return wstringToString(localizedName);
  }
}

/**
 * Expects @name to be the `lpServiceStartName` from
 * `QueryServiceConfig`
 */
std::string getServiceSidFromAccountName(const std::string& name) {
  // `lpServiceStartName` has been observed to contain both uppercase
  // and lowercase versions of these values
  if (boost::iequals(name, "LocalSystem")) {
    return kLocalSystem;
  } else if (boost::iequals(name, "NT Authority\\LocalService")) {
    return kLocalService;
  } else if (boost::iequals(name, "NT Authority\\NetworkService")) {
    return kNetworkService;
  }
  return "";
}

/**
 * Convert string representation of a SID ("S-1-5-18") into the username.
 * If fails to look up SID, returns an empty string.
 */
std::string getUsernameFromSid(const std::string& sidString) {
  if (sidString.empty()) {
    return "";
  }

  PSID sid;
  auto ret = ConvertStringSidToSidA(sidString.c_str(), &sid);
  if (ret == 0) {
    VLOG(1) << "Convert SID to string failed with " << GetLastError()
            << " for sid: " << sidString;
    return "";
  }

  auto eUse = SidTypeUnknown;
  unsigned long unameSize = 0;
  unsigned long domNameSize = 1;
  // LookupAccountSid first gets the size of the username buff required.
  LookupAccountSidW(
      nullptr, sid, nullptr, &unameSize, nullptr, &domNameSize, &eUse);

  std::vector<wchar_t> uname(unameSize);
  std::vector<wchar_t> domName(domNameSize);
  ret = LookupAccountSidW(nullptr,
                          sid,
                          uname.data(),
                          &unameSize,
                          domName.data(),
                          &domNameSize,
                          &eUse);
  LocalFree(sid);
  if (ret == 0) {
    VLOG(1) << "LookupAccountSid failed with " << GetLastError()
            << " for sid: " << sidString;
    return "";
  }

  return wstringToString(uname.data());
}

bool isValidSid(const std::string& maybeSid) {
  return getUsernameFromSid(maybeSid).length() != 0;
}

/**
 * Given a string that can contain either a service name or SID: if it is
 * a service name, return the SID corresponding to the service account.
 * Otherwise simply return the input string.
 */
std::string getServiceSid(const std::string& serviceNameOrSid,
                          ServiceNameMap& service2sidCache) {
  if (isValidSid(serviceNameOrSid)) {
    return serviceNameOrSid;
  }

  const std::string& serviceName = serviceNameOrSid;
  std::string sid;

  if (service2sidCache.count(serviceName)) {
    sid = service2sidCache[serviceName];
  } else {
    auto results = SQL::selectAllFrom("services", "name", EQUALS, serviceName);

    if (results.empty()) {
      /**
       * This would be odd; we couldn't find it in the services table, even
       * though we just saw it in the results from enumerating service
       * certificates?
       */
      VLOG(1) << "Failed to look up service account for " << serviceName;
      return "";
    }

    std::string accountName = results[0]["user_account"];
    sid = getServiceSidFromAccountName(accountName);
    service2sidCache[serviceName] = sid;
  }

  return sid;
}

/**
 * Parse the given system store string whose structure is:
 * `(<prefix>\)?<unlocalized system store name>`
 * (e.g. "My")
 * (e.g. "S-1-5-18\My")
 * (e.g. "SshdBroker\My")
 *
 * <prefix> can be a SID, service name (`SshdBroker`) (for service stores), or
 * SID with `_Classes` appended (for user accounts). If it exists, it is
 * followed by a backslash.
 * <unlocalized system store name> would be something like `My`, `CA`, etc.
 *
 * @param sysStoreW System store string
 * @param storeLocation System store location containing this system store
 * @param service2sidCache Cache of service name to SID. A new cache is created
 * for every query to keep it from getting stale.
 * @param serviceNameOrUserId The prefix, if it exists. (output)
 * @param sid SID corresponding to this certificate store (or empty) (output)
 * @param storeName The (localized, if possible) name of the certificate store,
 * with no prefix of any kind. (output)
 */
void parseSystemStoreString(LPCWSTR sysStoreW,
                            const std::string& storeLocation,
                            ServiceNameMap& service2sidCache,
                            std::string& serviceNameOrUserId,
                            std::string& sid,
                            std::string& storeName) {
  LPCWSTR storeNameUnlocalizedW = extractStoreName(sysStoreW);
  storeName = getLocalizedStoreName(storeNameUnlocalizedW);
  serviceNameOrUserId = extractServiceOrUserId(sysStoreW);

  /**
   * Except for the conditions detailed below, `sid` is either empty, or a
   * SID after this assignment
   */
  sid = serviceNameOrUserId;

  if (storeLocation == "Services") {
    /**
     * If we are enumerating the "Services" store, we need to look up the
     * SID for the service
     */
    sid = getServiceSid(serviceNameOrUserId, service2sidCache);
  } else if (storeLocation == "Users") {
    /**
     * If we are enumerating the "Users" store, we need to either convert
     * the `.DEFAULT` user ID (alias for Local System), or trim a `_Classes`
     * suffix that sometimes appears.
     */

    if (serviceNameOrUserId == ".DEFAULT") {
      sid = kLocalSystem;
    }

    /**
     * There are cert store user IDs that are structured <SID>_Classes.
     * The corresponding SID is simply this string with the suffix removed.
     */
    const static std::string suffix("_Classes");
    if (boost::ends_with(serviceNameOrUserId, suffix)) {
      sid = serviceNameOrUserId.substr(
          0, serviceNameOrUserId.length() - suffix.length());
    }
  } else if (storeLocation == "CurrentUser") {
    auto currentUserInfoSmartPtr = getCurrentUserInfo();
    if (currentUserInfoSmartPtr == nullptr) {
      VLOG(1) << "Accessing current user info failed (" << GetLastError()
              << ")";
    } else {
      auto ptu = reinterpret_cast<PTOKEN_USER>(currentUserInfoSmartPtr.get());
      sid = psidToString(ptu->User.Sid);
    }
  }
}

#pragma pack(push, 1)
struct Header {
  unsigned long propid;
  unsigned long unknown;
  unsigned long size;
};
#pragma pack(pop)

/**
 * This function extracts an encoded certificate from a proprietary Windows
 * file format, which is described in the links below. Briefly, the file is
 * an array of elements where each element contains a header followed by a
 * variable length data buffer. The encoded certificate is stored in the data
 * buffer of one of these elements whose header has a specific `propid` field.
 *
 * Links:
 * https://itsme.home.xs4all.nl/projects/xda/smartphone-certificates.html
 * https://github.com/wine-mirror/wine/blob/f9301c2b66450a1cdd986e9052fcaa76535ba8b7/dlls/crypt32/crypt32_private.h#L146
 */
Status getEncodedCert(std::basic_istream<BYTE>& blob,
                      std::vector<BYTE>& encodedCert) {
  static const unsigned long CERT_CERT_PROP_ID = 0x20;

  Header hdr;

  while (true) {
    blob.read(reinterpret_cast<BYTE*>(&hdr), sizeof(hdr));
    if (!blob.good()) {
      return Status::failure("Malformed certificate blob");
    }

    if (hdr.propid != CERT_CERT_PROP_ID) {
      blob.ignore(hdr.size);
      if (!blob.good()) {
        return Status::failure("Malformed certificate blob");
      }
      continue;
    }

    encodedCert.resize(hdr.size);
    blob.read(encodedCert.data(), hdr.size);
    if (!blob.good()) {
      return Status::failure("EOF in certificate blob when reading data");
    }
    break;
  }

  return Status::success();
}

void addCertRow(PCCERT_CONTEXT certContext,
                const std::string& storeId,
                const std::string& sid,
                const std::string& storeName,
                const std::string& username,
                const std::string& storeLocation,
                QueryData& results) {
  std::vector<BYTE> fingerprintBuff;
  getCertCtxProp(certContext, CERT_HASH_PROP_ID, fingerprintBuff);
  std::string fingerprint;
  toHexStr(fingerprintBuff.begin(), fingerprintBuff.end(), fingerprint);

  Row r;
  r["sid"] = sid;
  r["username"] = username;
  r["store_id"] = storeId;
  r["sha1"] = fingerprint;
  std::vector<WCHAR> certBuff;
  certBuff.resize(256, 0);
  std::fill(certBuff.begin(), certBuff.end(), 0);
  CertGetNameString(certContext,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    nullptr,
                    certBuff.data(),
                    static_cast<unsigned long>(certBuff.size()));
  r["common_name"] = wstringToString(certBuff.data());

  // Convert a distinguished name blob to a string using the given format flag.
  // CERT_SIMPLE_NAME_STR yields only the attribute values (legacy
  // subject/issuer behavior), while CERT_X500_NAME_STR preserves the attribute
  // keys (OIDs), e.g. "CN=Example, O=Example Inc, C=US"
  auto nameBlobToString = [&](PCERT_NAME_BLOB nameBlob,
                              DWORD strType) -> std::string {
    auto size = CertNameToStr(
        certContext->dwCertEncodingType, nameBlob, strType, nullptr, 0);
    if (size == 0) {
      return ""; // defensive: CertNameToStr is documented to return >= 1
    }
    std::vector<WCHAR> nameBuff(size, 0);
    size = CertNameToStr(certContext->dwCertEncodingType,
                         nameBlob,
                         strType,
                         nameBuff.data(),
                         size);
    return size == 0 ? "" : wstringToString(nameBuff.data());
  };

  r["subject"] = nameBlobToString(&(certContext->pCertInfo->Subject),
                                  CERT_SIMPLE_NAME_STR);
  r["subject2"] =
      nameBlobToString(&(certContext->pCertInfo->Subject), CERT_X500_NAME_STR);
  r["issuer"] =
      nameBlobToString(&(certContext->pCertInfo->Issuer), CERT_SIMPLE_NAME_STR);
  r["issuer2"] =
      nameBlobToString(&(certContext->pCertInfo->Issuer), CERT_X500_NAME_STR);

  r["ca"] =
      isCertificateAuthority(certContext->pCertInfo) ? INTEGER(1) : INTEGER(0);

  r["self_signed"] =
      WTHelperCertIsSelfSigned(CERT_ENCODING, certContext->pCertInfo)
          ? INTEGER(1)
          : INTEGER(0);

  r["not_valid_before"] =
      BIGINT(filetimeToUnixtime(certContext->pCertInfo->NotBefore));

  r["not_valid_after"] =
      BIGINT(filetimeToUnixtime(certContext->pCertInfo->NotAfter));

  r["signing_algorithm"] =
      cryptOIDToString(certContext->pCertInfo->SignatureAlgorithm.pszObjId);

  r["key_algorithm"] = cryptOIDToString(
      certContext->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId);

  r["key_usage"] = getKeyUsage(certContext->pCertInfo);

  r["subject_alternative_names"] = getSubjectAltNames(certContext->pCertInfo);

  auto keyStrength = CertGetPublicKeyLength(
      CERT_ENCODING, &certContext->pCertInfo->SubjectPublicKeyInfo);
  if (keyStrength == 0) {
    VLOG(1) << "Failed to get public key length with " << GetLastError();
  } else {
    r["key_strength"] = INTEGER(keyStrength);
  }

  std::vector<BYTE> keypropBuff;
  getCertCtxProp(certContext, CERT_KEY_IDENTIFIER_PROP_ID, keypropBuff);
  std::string subjectKeyId;
  toHexStr(keypropBuff.begin(), keypropBuff.end(), subjectKeyId);
  r["subject_key_id"] = subjectKeyId;

  r["path"] =
      storeLocation + "\\" + constructDisplayStoreName(storeId, storeName);
  r["store_location"] = storeLocation;
  r["store"] = storeName;

  std::string serial;
  toHexStr(certContext->pCertInfo->SerialNumber.pbData,
           certContext->pCertInfo->SerialNumber.pbData +
               certContext->pCertInfo->SerialNumber.cbData,
           serial,
           true);
  r["serial"] = serial;

  std::string authKeyId;
  if (certContext->pCertInfo->cExtension != 0) {
    auto extension = CertFindExtension(szOID_AUTHORITY_KEY_IDENTIFIER2,
                                       certContext->pCertInfo->cExtension,
                                       certContext->pCertInfo->rgExtension);
    if (extension != nullptr) {
      unsigned long decodedBuffSize = 0;
      CryptDecodeObjectEx(CERT_ENCODING,
                          X509_AUTHORITY_KEY_ID2,
                          extension->Value.pbData,
                          extension->Value.cbData,
                          CRYPT_DECODE_NOCOPY_FLAG,
                          nullptr,
                          nullptr,
                          &decodedBuffSize);

      certBuff.resize(decodedBuffSize, 0);
      std::fill(certBuff.begin(), certBuff.end(), 0);
      auto decodeRet = CryptDecodeObjectEx(CERT_ENCODING,
                                           X509_AUTHORITY_KEY_ID2,
                                           extension->Value.pbData,
                                           extension->Value.cbData,
                                           CRYPT_DECODE_NOCOPY_FLAG,
                                           nullptr,
                                           certBuff.data(),
                                           &decodedBuffSize);
      if (decodeRet != FALSE) {
        auto authKeyIdBlob =
            reinterpret_cast<CERT_AUTHORITY_KEY_ID2_INFO*>(certBuff.data());

        toHexStr(authKeyIdBlob->KeyId.pbData,
                 authKeyIdBlob->KeyId.pbData + authKeyIdBlob->KeyId.cbData,
                 authKeyId);
      } else {
        VLOG(1) << "Failed to decode authority_key_id with (" << GetLastError()
                << ")";
      }
    }
  }
  r["authority_key_id"] = authKeyId;

  results.push_back(r);
}

Status expandEnvironmentVariables(const std::string& src, std::string& dest) {
  auto srcWstring = stringToWstring(src);
  auto srcW = srcWstring.c_str();
  auto expandedSize = ExpandEnvironmentStringsW(srcW, nullptr, 0);
  if (expandedSize == 0) {
    return Status::failure("Unable to get expanded size");
  }

  std::vector<wchar_t> buf(expandedSize);
  auto ret = ExpandEnvironmentStringsW(srcW, buf.data(), expandedSize);
  if (ret == 0) {
    return Status::failure("Environment variable expansion failed");
  } else if (ret != expandedSize) {
    return Status::failure("Partial data written");
  }

  dest = wstringToString(buf.data());
  return Status::success();
}

void findUserPersonalCertsOnDisk(const std::string& username,
                                 const std::string& storeId,
                                 const std::string& sid,
                                 const std::string& storeName,
                                 const std::string& storeLocation,
                                 QueryData& results) {
  VLOG(1) << "Checking disk for Personal certificates for user: " << username;

  std::string homeDir;
  auto homeDirUnexpanded = getUserHomeDir(sid);
  if (homeDirUnexpanded.empty()) {
    VLOG(1) << "Could not find home dir for account " << username;
    return;
  }

  // System accounts have environment variables in their paths
  auto ret = expandEnvironmentVariables(homeDirUnexpanded, homeDir);
  if (!ret.ok() || homeDir.empty()) {
    VLOG(1) << "Error getting home directory for account " << username;
    return;
  }

  std::stringstream certsPath;
  certsPath
      << homeDir
      << "\\AppData\\Roaming\\Microsoft\\SystemCertificates\\My\\Certificates";

  try {
    for (auto& file : fs::directory_iterator(fs::path(certsPath.str()))) {
      std::basic_ifstream<BYTE> inp(file.path().string(), std::ios::binary);

      std::vector<BYTE> encodedCert;
      auto ret = getEncodedCert(inp, encodedCert);
      if (!ret.ok()) {
        continue;
      }

      auto ctx = CertCreateCertificateContext(
          X509_ASN_ENCODING,
          encodedCert.data(),
          static_cast<unsigned long>(encodedCert.size()));

      if (ctx == nullptr) {
        VLOG(1) << "Failed to create certificate context with ("
                << GetLastError() << ")";
        continue;
      }

      addCertRow(
          ctx, storeId, sid, storeName, username, storeLocation, results);

      CertFreeCertificateContext(ctx);
    }
  } catch (const fs::filesystem_error& e) {
    VLOG(1) << "Error traversing " << certsPath.str() << ": " << e.what();
  }
}

/**
 * Enumerate and process a certificate store
 */
void enumerateCertStore(const HCERTSTORE& certStore,
                        LPCWSTR sysStoreW,
                        const std::string& storeLocation,
                        ServiceNameMap& service2sidCache,
                        QueryData& results) {
  std::string storeId, sid, storeName;
  parseSystemStoreString(
      sysStoreW, storeLocation, service2sidCache, storeId, sid, storeName);

  std::string username = getUsernameFromSid(sid);

  auto certContext = CertEnumCertificatesInStore(certStore, nullptr);

  if (certContext == nullptr && GetLastError() == CRYPT_E_NOT_FOUND) {
    // Personal stores for other users come back as empty, even if they are not.
    auto is_personal_store = storeName == "Personal" && !username.empty();
    // Avoid duplicate rows for personal certs we've already inserted up front
    auto not_already_added =
        storeLocation != "Users" || boost::ends_with(storeId, "_Classes");

    if (is_personal_store && not_already_added) {
      // TODO(#5654) 2: Potential future optimization
      findUserPersonalCertsOnDisk(
          username, storeId, sid, storeName, storeLocation, results);
    }

    return;
  }

  if (certContext == nullptr && GetLastError() != CRYPT_E_NOT_FOUND) {
    VLOG(1) << "Certificate store access failed:  " << storeLocation << "\\"
            << constructDisplayStoreName(storeId, storeName) << " with "
            << GetLastError();
    return;
  }

  while (certContext != nullptr) {
    addCertRow(
        certContext, storeId, sid, storeName, username, storeLocation, results);

    certContext = CertEnumCertificatesInStore(certStore, certContext);
  }
}

/**
 * Windows API callback for processing a system cert store
 *
 * This function returns TRUE, even when error handling, because returning
 * FALSE stops enumeration.
 *
 * @systemStore: Could include a SID at the start ("SID-1234-blah-1001\MY")
 * instead of only being the system store name ("MY")
 */
BOOL WINAPI certEnumSystemStoreCallback(const void* systemStore,
                                        unsigned long flags,
                                        PCERT_SYSTEM_STORE_INFO storeInfo,
                                        void* reserved,
                                        void* arg) {
  auto* storeArg = static_cast<ENUM_ARG*>(arg);
  auto* sysStoreW = static_cast<LPCWSTR>(systemStore);

  auto systemStoreLocation = flags & CERT_SYSTEM_STORE_LOCATION_MASK;

  auto certHandle = CertOpenStore(
      CERT_STORE_PROV_SYSTEM, 0, NULL, systemStoreLocation, sysStoreW);

  if (certHandle == nullptr) {
    VLOG(1) << "Failed to open cert store " << wstringToString(sysStoreW)
            << " with " << GetLastError();
    return TRUE;
  }

  enumerateCertStore(certHandle,
                     sysStoreW,
                     storeArg->storeLocation,
                     storeArg->service2sidCache,
                     *storeArg->results);

  auto ret = CertCloseStore(certHandle, 0);
  if (ret != TRUE) {
    VLOG(1) << "Closing cert store failed with " << GetLastError();
    return TRUE;
  }
  return TRUE;
}

/**
 * Windows API callback for processing a system cert store location
 */
BOOL WINAPI certEnumSystemStoreLocationsCallback(LPCWSTR storeLocation,
                                                 unsigned long flags,
                                                 void* reserved,
                                                 void* arg) {
  auto enumArg = static_cast<PENUM_ARG>(arg);
  enumArg->storeLocation = wstringToString(storeLocation);
  flags &= CERT_SYSTEM_STORE_MASK;
  flags |= enumArg->dwFlags & ~CERT_SYSTEM_STORE_LOCATION_MASK;

  VLOG(1) << "Enumerating cert store location: " << enumArg->storeLocation;

  auto ret =
      CertEnumSystemStore(flags,
                          const_cast<void*>(enumArg->pvStoreLocationPara),
                          enumArg,
                          certEnumSystemStoreCallback);

  if (ret != 1) {
    VLOG(1) << "Failed to enumerate " << enumArg->storeLocation
            << " store with " << GetLastError();
    return FALSE;
  }
  return TRUE;
}

/**
 * A user's `Personal` certs are stored on disk and not in the registry.
 * Furthermore, when using the enumeration APIs, other users' Personal certs
 * are not visible. This function proactively retrieves these certs from
 * disk so that the table is guaranteed to, at the very least, list any
 * existing Personal certs for all local users, regardless of whether those
 * users' registry hives are currently mounted.
 */
void genPersonalCertsFromDisk(QueryData& results) {
  SQL sql("SELECT uuid, username FROM users");
  if (!sql.ok()) {
    VLOG(1) << sql.getStatus().getMessage();
    return;
  }

  for (const auto& row : sql.rows()) {
    auto sid = row.at("uuid");
    auto username = row.at("username");

    findUserPersonalCertsOnDisk(
        username, sid, sid, "Personal", "Users", results);
  }
}

/**
 * Use the standard enumeration APIs to retrieve certificates.
 */
void genNonPersonalCerts(QueryData& results) {
  ENUM_ARG enumArg;

  unsigned long flags = 0;
  unsigned long locationId = CERT_SYSTEM_STORE_CURRENT_USER_ID;

  enumArg.dwFlags = flags;
  enumArg.pvStoreLocationPara = nullptr;
  enumArg.results = &results;

  flags &= ~CERT_SYSTEM_STORE_LOCATION_MASK;
  flags |= (locationId << CERT_SYSTEM_STORE_LOCATION_SHIFT) &
           CERT_SYSTEM_STORE_LOCATION_MASK;

  auto ret = CertEnumSystemStoreLocation(
      flags, &enumArg, certEnumSystemStoreLocationsCallback);

  if (ret != 1) {
    VLOG(1) << "Failed to enumerate system store locations with "
            << GetLastError();
  }
}

QueryData genCerts(QueryContext& context) {
  QueryData results;

  genPersonalCertsFromDisk(results);
  genNonPersonalCerts(results);

  return results;
}

} // namespace tables
} // namespace osquery
