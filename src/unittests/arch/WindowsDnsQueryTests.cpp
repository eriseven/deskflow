/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "arch/win32/windows_dns_query.h"

#include <QTest>

#include <array>

namespace {

struct QueryState
{
  int calls = 0;
  int frees = 0;
  QString name;
  WORD type = 0;
  DWORD options = 0;
  DNS_STATUS status = ERROR_SUCCESS;
  PDNS_RECORD records = nullptr;
  PVOID freed = nullptr;
  DNS_FREE_TYPE freeType = DnsFreeFlat;
} s_queryState;

DNS_STATUS WINAPI query(PCWSTR name, WORD type, DWORD options, PVOID, PDNS_RECORD *records, PVOID *)
{
  ++s_queryState.calls;
  s_queryState.name = QString::fromWCharArray(name);
  s_queryState.type = type;
  s_queryState.options = options;
  *records = s_queryState.records;
  return s_queryState.status;
}

void WINAPI freeRecords(PVOID records, DNS_FREE_TYPE type)
{
  ++s_queryState.frees;
  s_queryState.freed = records;
  s_queryState.freeType = type;
}

DNS_RECORD addressRecord(const wchar_t *name, IP4_ADDRESS address)
{
  DNS_RECORD record{};
  record.pName = reinterpret_cast<decltype(record.pName)>(const_cast<wchar_t *>(name));
  record.wType = DNS_TYPE_A;
  record.wDataLength = sizeof(DNS_A_DATA);
  record.Data.A.IpAddress = address;
  return record;
}

} // namespace

class WindowsDnsQueryTests : public QObject
{
  Q_OBJECT

private Q_SLOTS:
  void init()
  {
    s_queryState = {};
  }

  void queryLocalIPv4_failedWinsockLookup_usesFreshDnsQuery_data()
  {
    QTest::addColumn<QString>("name");
    QTest::addColumn<int>("error");
    QTest::newRow("not-found") << QStringLiteral("mac.local") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("no-data") << QStringLiteral("mac.local") << int(WSANO_DATA);
    QTest::newRow("temporary-error") << QStringLiteral("mac.local") << int(WSATRY_AGAIN);
    QTest::newRow("resolver-error") << QStringLiteral("mac.local") << int(WSANO_RECOVERY);
    QTest::newRow("mixed-case") << QStringLiteral("Mac.LOCAL") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("absolute-name") << QStringLiteral("mac.local.") << int(WSAHOST_NOT_FOUND);
  }

  void queryLocalIPv4_failedWinsockLookup_usesFreshDnsQuery()
  {
    QFETCH(QString, name);
    QFETCH(int, error);
    auto record = addressRecord(L"MAC.local.", 0x4701a8c0);
    s_queryState.records = &record;

    const auto result = deskflow::arch::queryLocalIPv4(name.toStdString(), error, query, freeRecords);

    QVERIFY(result.attempted);
    QCOMPARE(result.status, ERROR_SUCCESS);
    QCOMPARE(s_queryState.calls, 1);
    QCOMPARE(s_queryState.name, name);
    QCOMPARE(s_queryState.type, DNS_TYPE_A);
    QCOMPARE(s_queryState.options, DWORD(DNS_QUERY_BYPASS_CACHE | DNS_QUERY_TREAT_AS_FQDN));
    QCOMPARE(result.addresses.size(), size_t(1));
    QCOMPARE(result.addresses.front(), IP4_ADDRESS(0x4701a8c0));
    QCOMPARE(s_queryState.frees, 1);
    QCOMPARE(s_queryState.freed, static_cast<PVOID>(&record));
    QCOMPARE(s_queryState.freeType, DnsFreeRecordList);
  }

  void queryLocalIPv4_unrelatedLookup_doesNotQuery_data()
  {
    QTest::addColumn<QString>("name");
    QTest::addColumn<int>("error");
    QTest::newRow("successful-winsock") << QStringLiteral("mac.local") << 0;
    QTest::newRow("socket-not-initialized") << QStringLiteral("mac.local") << int(WSANOTINITIALISED);
    QTest::newRow("out-of-memory") << QStringLiteral("mac.local") << int(WSA_NOT_ENOUGH_MEMORY);
    QTest::newRow("ordinary-dns") << QStringLiteral("mac.example.com") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("short-name") << QStringLiteral("mac") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("ipv4") << QStringLiteral("192.0.2.1") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("ipv6") << QStringLiteral("fe80::1%4") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("suffix-not-at-end") << QStringLiteral("mac.local.example.com") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("missing-label") << QStringLiteral(".local") << int(WSAHOST_NOT_FOUND);
    QTest::newRow("empty") << QStringLiteral("") << int(WSAHOST_NOT_FOUND);
  }

  void queryLocalIPv4_unrelatedLookup_doesNotQuery()
  {
    QFETCH(QString, name);
    QFETCH(int, error);
    const auto result = deskflow::arch::queryLocalIPv4(name.toStdString(), error, query, freeRecords);
    QVERIFY(!result.attempted);
    QVERIFY(result.addresses.empty());
    QCOMPARE(s_queryState.calls, 0);
    QCOMPARE(s_queryState.frees, 0);
  }

  void queryLocalIPv4_mixedRecords_returnsUniqueMatchingIPv4Addresses()
  {
    std::array records{addressRecord(L"mac.local", 1), addressRecord(L"other.local", 2), addressRecord(L"mac.local", 1),
                       addressRecord(L"mac.local", 3), addressRecord(L"mac.local", 4),   addressRecord(nullptr, 5),
                       addressRecord(L"mac.local", 6)};
    records[3].wType = DNS_TYPE_AAAA;
    records[6].wDataLength = 0;
    for (size_t i = 1; i < records.size(); ++i) {
      records[i - 1].pNext = &records[i];
    }
    s_queryState.records = records.data();

    const auto result = deskflow::arch::queryLocalIPv4("mac.local", WSAHOST_NOT_FOUND, query, freeRecords);

    QCOMPARE(result.addresses, (std::vector<IP4_ADDRESS>{1, 4}));
    QCOMPARE(s_queryState.frees, 1);
  }

  void queryLocalIPv4_failedQuery_freesRecordsAndDoesNotUseThem()
  {
    auto record = addressRecord(L"mac.local", 1);
    s_queryState.records = &record;
    s_queryState.status = DNS_ERROR_RCODE_NAME_ERROR;
    const auto result = deskflow::arch::queryLocalIPv4("mac.local", WSAHOST_NOT_FOUND, query, freeRecords);
    QVERIFY(result.attempted);
    QCOMPARE(result.status, DNS_ERROR_RCODE_NAME_ERROR);
    QVERIFY(result.addresses.empty());
    QCOMPARE(s_queryState.frees, 1);
  }

  void queryLocalIPv4_emptyResponse_doesNotInventAnAddress()
  {
    const auto result = deskflow::arch::queryLocalIPv4("mac.local", WSAHOST_NOT_FOUND, query, freeRecords);
    QVERIFY(result.attempted);
    QVERIFY(result.addresses.empty());
    QCOMPARE(s_queryState.frees, 0);
  }
};

QTEST_GUILESS_MAIN(WindowsDnsQueryTests)
#include "WindowsDnsQueryTests.moc"
