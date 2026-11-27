/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include <WinSock2.h>
#include <windns.h>

#include <string>
#include <vector>

namespace deskflow::arch {

struct LocalDnsResult
{
  bool attempted = false;
  DNS_STATUS status = ERROR_SUCCESS;
  std::vector<IP4_ADDRESS> addresses;
};

/**
 * Resolve a .local hostname through the DNS API after a Winsock lookup failure.
 * Other names and non-resolution errors do not trigger a query. An unsuccessful
 * query returns no addresses and preserves the DNS status for diagnostics.
 * Only IPv4 is returned because DNS AAAA records do not carry the interface
 * scope required to connect to link-local IPv6 addresses.
 */
LocalDnsResult queryLocalIPv4(
    const std::string &name, int winsockError, decltype(&DnsQuery_W) query = &DnsQuery_W,
    decltype(&DnsFree) freeRecords = &DnsFree
);

} // namespace deskflow::arch
