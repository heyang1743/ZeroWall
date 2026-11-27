#ifndef WFPFILTERSPEC_H
#define WFPFILTERSPEC_H

#include <QByteArray>
#include <QCryptographicHash>
#include <QString>
#include <QVector>

#include <array>

#include <common/fortdef.h>

enum class WfpLayer : qint8 {
    ConnectV4 = 0,
    ConnectV6,
    AcceptV4,
    AcceptV6,
};

enum class WfpAction : qint8 {
    Permit = 0,
    Block,
};

struct WfpIp4Range
{
    quint32 from = 0; // host byte order
    quint32 to = 0; // host byte order

    bool operator==(const WfpIp4Range &o) const = default;
};

struct WfpIp6Range
{
    std::array<quint8, 16> from = {}; // network byte order
    std::array<quint8, 16> to = {}; // network byte order

    bool operator==(const WfpIp6Range &o) const = default;
};

struct WfpPortRange
{
    quint16 from = 0;
    quint16 to = 0;

    bool operator==(const WfpPortRange &o) const = default;
};

struct WfpFilterMeta
{
    bool ask : 1 = false;
    bool killProcess : 1 = false;
    bool alerted : 1 = false;
    bool terminated : 1 = false;
    bool appAsked : 1 = false;

    quint8 reason = FORT_CONN_REASON_UNKNOWN;
    quint8 zoneId = 0;
    quint16 ruleId = 0;
    quint32 appId = 0;

    bool operator==(const WfpFilterMeta &o) const = default;
};

struct WfpFilterSpec
{
    bool hardAction : 1 = false;
    bool loopbackOnly : 1 = false;
    bool nonLoopbackOnly : 1 = false;
    bool negateRemoteIps : 1 = false;
    bool negateLocalIps : 1 = false;
    bool negateRemotePorts : 1 = false;
    bool negateLocalPorts : 1 = false;
    bool negateProto : 1 = false;

    WfpLayer layer = WfpLayer::ConnectV4;
    WfpAction action = WfpAction::Block;
    quint8 ipProto = 0; // 0 = any

    quint64 weight = 0;

    WfpFilterMeta meta;

    QString tag;
    QString name;
    QString appPath; // exact Win32 path (e.g. C:\Windows\System32\curl.exe)
    QString serviceName; // Windows service name for SvcHost SID matching

    QVector<WfpIp4Range> localIps4;
    QVector<WfpIp4Range> remoteIps4;
    QVector<WfpIp6Range> localIps6;
    QVector<WfpIp6Range> remoteIps6;
    QVector<WfpPortRange> localPorts;
    QVector<WfpPortRange> remotePorts;

    bool isIPv6() const { return layer == WfpLayer::ConnectV6 || layer == WfpLayer::AcceptV6; }

    QByteArray fingerprint() const
    {
        QCryptographicHash hash(QCryptographicHash::Sha256);

        const auto addPod = [&](const auto &v) {
            hash.addData(QByteArrayView(reinterpret_cast<const char *>(&v), sizeof(v)));
        };

        const quint8 flagsByte = (hardAction ? 1 : 0) | (loopbackOnly ? 2 : 0)
                | (nonLoopbackOnly ? 4 : 0) | (negateRemoteIps ? 8 : 0) | (negateLocalIps ? 16 : 0)
                | (negateRemotePorts ? 32 : 0) | (negateLocalPorts ? 64 : 0)
                | (negateProto ? 128 : 0);
        addPod(flagsByte);
        addPod(layer);
        addPod(action);
        addPod(ipProto);
        addPod(weight);
        addPod(meta.reason);
        addPod(meta.zoneId);
        addPod(meta.ruleId);
        addPod(meta.appId);

        const auto addStr = [&](const QString &s) {
            const QByteArray utf8 = s.toUtf8();
            const quint32 len = quint32(utf8.size());
            addPod(len);
            hash.addData(utf8);
        };
        addStr(appPath);
        addStr(serviceName);

        const auto addVec = [&](const auto &vec) {
            const quint32 n = quint32(vec.size());
            addPod(n);
            if (n > 0) {
                hash.addData(QByteArrayView(
                        reinterpret_cast<const char *>(vec.constData()), n * sizeof(vec[0])));
            }
        };
        addVec(localIps4);
        addVec(remoteIps4);
        addVec(localIps6);
        addVec(remoteIps6);
        addVec(localPorts);
        addVec(remotePorts);

        return hash.result();
    }
};

#endif // WFPFILTERSPEC_H
