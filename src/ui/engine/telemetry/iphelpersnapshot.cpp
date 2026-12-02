#include "iphelpersnapshot.h"

#include <QFileInfo>
#include <QHash>
#include <QHostAddress>
#include <QSet>
#include <QtEndian>

#include <algorithm>
#include <cstring>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>

#include <iphlpapi.h>
#include <tlhelp32.h>

#include <util/processinfo.h>

namespace {

constexpr quint8 IpProtoTcp = 6;
constexpr quint8 IpProtoUdp = 17;

void collectTcp4(QVector<SnapshotFlow> &out)
{
    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0)
        return;

    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
            != NO_ERROR)
        return;

    const auto *tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID *>(buf.data());
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        const MIB_TCPROW_OWNER_PID &row = tbl->table[i];
        if (row.dwState != MIB_TCP_STATE_ESTAB || row.dwOwningPid == 0)
            continue;

        SnapshotFlow f;
        f.isIPv6 = false;
        f.ipProto = IpProtoTcp;
        f.pid = row.dwOwningPid;
        f.localIp.v4 = qFromBigEndian<quint32>(row.dwLocalAddr);
        f.remoteIp.v4 = qFromBigEndian<quint32>(row.dwRemoteAddr);
        f.localPort = qFromBigEndian<quint16>(quint16(row.dwLocalPort));
        f.remotePort = qFromBigEndian<quint16>(quint16(row.dwRemotePort));
        out.append(f);
    }
}

void collectTcp6(QVector<SnapshotFlow> &out)
{
    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0)
        return;

    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
            != NO_ERROR)
        return;

    const auto *tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID *>(buf.data());
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        const MIB_TCP6ROW_OWNER_PID &row = tbl->table[i];
        if (row.dwState != MIB_TCP_STATE_ESTAB || row.dwOwningPid == 0)
            continue;

        SnapshotFlow f;
        f.isIPv6 = true;
        f.ipProto = IpProtoTcp;
        f.pid = row.dwOwningPid;
        std::memcpy(f.localIp.v6.data, row.ucLocalAddr, 16);
        std::memcpy(f.remoteIp.v6.data, row.ucRemoteAddr, 16);
        f.localPort = qFromBigEndian<quint16>(quint16(row.dwLocalPort));
        f.remotePort = qFromBigEndian<quint16>(quint16(row.dwRemotePort));
        out.append(f);
    }
}

void collectUdp4(QVector<SnapshotFlow> &out)
{
    ULONG size = 0;
    GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (size == 0)
        return;

    std::vector<BYTE> buf(size);
    if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR)
        return;

    const auto *tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID *>(buf.data());
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        const MIB_UDPROW_OWNER_PID &row = tbl->table[i];
        if (row.dwOwningPid == 0)
            continue;

        SnapshotFlow f;
        f.isIPv6 = false;
        f.ipProto = IpProtoUdp;
        f.pid = row.dwOwningPid;
        f.localIp.v4 = qFromBigEndian<quint32>(row.dwLocalAddr);
        f.localPort = qFromBigEndian<quint16>(quint16(row.dwLocalPort));
        out.append(f);
    }
}

} // namespace

QVector<SnapshotProcess> IpHelperSnapshot::enumerateProcesses()
{
    QVector<SnapshotProcess> list;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return list;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0)
                continue;

            SnapshotProcess p;
            p.pid = pe.th32ProcessID;
            p.parentPid = pe.th32ParentProcessID;

            ProcessInfo pi(p.pid);
            if (pi.isValid()) {
                p.exePath = pi.path();
            }

            list.append(std::move(p));
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return list;
}

QVector<SnapshotFlow> IpHelperSnapshot::enumerateFlows()
{
    QVector<SnapshotFlow> flows;
    collectTcp4(flows);
    collectTcp6(flows);
    collectUdp4(flows);
    return flows;
}

QVector<SnapshotListeningPort> IpHelperSnapshot::enumerateListeningPorts()
{
    QHash<quint32, QPair<QString, QString>> procCache;
    const auto resolveProc = [&](quint32 pid) -> QPair<QString, QString> {
        auto it = procCache.constFind(pid);
        if (it != procCache.constEnd())
            return *it;

        QString exePath;
        QString procName;
        if (pid == 4) {
            procName = QStringLiteral("System");
            exePath = QStringLiteral("System");
        } else if (pid > 0) {
            ProcessInfo pi(pid);
            if (pi.isValid()) {
                exePath = pi.path();
                procName = QFileInfo(exePath).fileName();
            }
            if (procName.isEmpty()) {
                procName = QStringLiteral("PID %1").arg(pid);
            }
        }
        const auto pair = qMakePair(exePath, procName);
        procCache.insert(pid, pair);
        return pair;
    };

    QVector<SnapshotListeningPort> result;
    QSet<QString> seen;

    const auto pushPort = [&](bool isV6, quint8 proto, const QString &addr, quint16 port,
                                  quint32 pid) {
        if (port == 0)
            return;
        const QString key = QStringLiteral("%1|%2|%3|%4").arg(proto).arg(addr).arg(port).arg(pid);
        if (seen.contains(key))
            return;
        seen.insert(key);

        SnapshotListeningPort item;
        item.isIPv6 = isV6;
        item.ipProto = proto;
        item.localPort = port;
        item.pid = pid;
        item.localAddress = addr;
        const auto proc = resolveProc(pid);
        item.exePath = proc.first;
        item.processName = proc.second;
        result.append(std::move(item));
    };

    // 1. TCP IPv4 listeners
    {
        ULONG size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (size > 0) {
            std::vector<BYTE> buf(size);
            if (GetExtendedTcpTable(
                        buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
                    == NO_ERROR) {
                const auto *tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const MIB_TCPROW_OWNER_PID &row = tbl->table[i];
                    const quint32 ip4 = qFromBigEndian<quint32>(row.dwLocalAddr);
                    const quint16 port = qFromBigEndian<quint16>(quint16(row.dwLocalPort));
                    pushPort(false, IpProtoTcp, QHostAddress(ip4).toString(), port, row.dwOwningPid);
                }
            }
        }
    }

    // 2. TCP IPv6 listeners
    {
        ULONG size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (size > 0) {
            std::vector<BYTE> buf(size);
            if (GetExtendedTcpTable(
                        buf.data(), &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0)
                    == NO_ERROR) {
                const auto *tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const MIB_TCP6ROW_OWNER_PID &row = tbl->table[i];
                    Q_IPV6ADDR a6;
                    std::memcpy(a6.c, row.ucLocalAddr, 16);
                    const quint16 port = qFromBigEndian<quint16>(quint16(row.dwLocalPort));
                    pushPort(true, IpProtoTcp, QHostAddress(a6).toString(), port, row.dwOwningPid);
                }
            }
        }
    }

    // 3. UDP IPv4 bound ports
    {
        ULONG size = 0;
        GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (size > 0) {
            std::vector<BYTE> buf(size);
            if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0)
                    == NO_ERROR) {
                const auto *tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const MIB_UDPROW_OWNER_PID &row = tbl->table[i];
                    const quint32 ip4 = qFromBigEndian<quint32>(row.dwLocalAddr);
                    const quint16 port = qFromBigEndian<quint16>(quint16(row.dwLocalPort));
                    pushPort(false, IpProtoUdp, QHostAddress(ip4).toString(), port, row.dwOwningPid);
                }
            }
        }
    }

    // 4. UDP IPv6 bound ports
    {
        ULONG size = 0;
        GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        if (size > 0) {
            std::vector<BYTE> buf(size);
            if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0)
                    == NO_ERROR) {
                const auto *tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const MIB_UDP6ROW_OWNER_PID &row = tbl->table[i];
                    Q_IPV6ADDR a6;
                    std::memcpy(a6.c, row.ucLocalAddr, 16);
                    const quint16 port = qFromBigEndian<quint16>(quint16(row.dwLocalPort));
                    pushPort(true, IpProtoUdp, QHostAddress(a6).toString(), port, row.dwOwningPid);
                }
            }
        }
    }

    std::sort(result.begin(), result.end(),
            [](const SnapshotListeningPort &a, const SnapshotListeningPort &b) {
                if (a.localPort != b.localPort)
                    return a.localPort < b.localPort;
                if (a.ipProto != b.ipProto)
                    return a.ipProto < b.ipProto;
                return a.pid < b.pid;
            });

    return result;
}
