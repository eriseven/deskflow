/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "windows_dns_query.h"

#include <algorithm>
#include <memory>
#include <string_view>

namespace deskflow::arch {
namespace {

std::wstring_view withoutRootDot(std::wstring_view name)
{
  if (name.ends_with(L'.')) {
    name.remove_suffix(1);
  }
  return name;
}

bool equalDnsNames(std::wstring_view first, std::wstring_view second)
{
  first = withoutRootDot(first);
  second = withoutRootDot(second);
  return first.size() == second.size() &&
         CompareStringOrdinal(
             first.data(), static_cast<int>(first.size()), second.data(), static_cast<int>(second.size()), TRUE
         ) == CSTR_EQUAL;
}

} // namespace

LocalDnsResult
queryLocalIPv4(const std::string &name, int winsockError, decltype(&DnsQuery_W) query, decltype(&DnsFree) freeRecords)
{
  LocalDnsResult result;
  if (winsockError != WSAHOST_NOT_FOUND && winsockError != WSANO_DATA && winsockError != WSATRY_AGAIN &&
      winsockError != WSANO_RECOVERY) {
    return result;
  }

  const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.c_str(), -1, nullptr, 0);
  if (length == 0) {
    return result;
  }
  std::wstring wideName(length, L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.c_str(), -1, wideName.data(), length);
  wideName.resize(length - 1);
  const auto normalized = withoutRootDot(wideName);
  constexpr std::wstring_view LocalSuffix = L".local";
  if (normalized.size() <= LocalSuffix.size() ||
      !equalDnsNames(normalized.substr(normalized.size() - LocalSuffix.size()), LocalSuffix)) {
    return result;
  }

  result.attempted = true;
  PDNS_RECORD pRecords = nullptr;
  // Bypass a negative resolver cache entry and do not append DNS search suffixes.
  // Use the DNS client's normal query policy, including its .local/mDNS support.
  result.status = query(
      wideName.c_str(), DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE | DNS_QUERY_TREAT_AS_FQDN, nullptr, &pRecords, nullptr
  );
  const auto deleter = [freeRecords](PDNS_RECORD pRecord) { freeRecords(pRecord, DnsFreeRecordList); };
  const std::unique_ptr<DNS_RECORD, decltype(deleter)> owner(pRecords, deleter);
  if (result.status != ERROR_SUCCESS) {
    return result;
  }

  for (auto pRecord = pRecords; pRecord != nullptr; pRecord = pRecord->pNext) {
    // A response can include records for other hosts, e.g. additional records.
    // DnsQuery_W returns wide names even when this file is built without UNICODE.
    const auto pRecordName = reinterpret_cast<const wchar_t *>(pRecord->pName);
    if (pRecord->wType != DNS_TYPE_A || pRecord->wDataLength < sizeof(DNS_A_DATA) || pRecordName == nullptr ||
        !equalDnsNames(pRecordName, wideName)) {
      continue;
    }
    const auto address = pRecord->Data.A.IpAddress;
    if (std::find(result.addresses.begin(), result.addresses.end(), address) == result.addresses.end()) {
      result.addresses.push_back(address);
    }
  }
  return result;
}

} // namespace deskflow::arch
