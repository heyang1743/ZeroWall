#ifndef HOSTIPTABLE_H
#define HOSTIPTABLE_H

#include <QHash>
#include <QMutex>
#include <QVector>

#include <array>

#include <common/common_types.h>

#include "wfpfilterspec.h"

class HostIpTable
{
public:
    static constexpr int MaxEntries = 65535;
    static constexpr qint64 ReauthGraceSeconds = 24 * 60 * 60;

    void clear();

    bool addFromBuffer(const QByteArray &buf, qint64 nowUnixTime);

    void addHostIps(quint32 zonesMask, const QVector<quint64> &nameIds, const QVector<quint32> &ip4s,
            const QVector<ip6_addr_t> &ip6s, quint32 ttlSeconds, qint64 nowUnixTime);

    void setValidZonesMask(quint32 zonesMask);
    void purgeExpired(qint64 nowUnixTime);

    void ipsForZonesMask(quint32 zonesMask, QVector<WfpIp4Range> &outIp4,
            QVector<WfpIp6Range> &outIp6, qint64 nowUnixTime) const;

    void ipsForNameIds(const QVector<quint64> &nameIds, QVector<WfpIp4Range> &outIp4,
            QVector<WfpIp6Range> &outIp6, qint64 nowUnixTime) const;

    quint32 hostZonesMaskForIp4(quint32 ip, qint64 nowUnixTime) const;
    quint32 hostZonesMaskForIp6(const ip6_addr_t &ip, qint64 nowUnixTime) const;

    QVector<quint64> hostNameIdsForIp4(quint32 ip, qint64 nowUnixTime) const;
    QVector<quint64> hostNameIdsForIp6(const ip6_addr_t &ip, qint64 nowUnixTime) const;

    int entryCount() const;

private:
    struct IpKey
    {
        bool isIPv6 = false;
        quint32 v4 = 0;
        std::array<quint8, 16> v6 = {};

        bool operator==(const IpKey &o) const = default;
    };

    friend size_t qHash(const IpKey &k, size_t seed) noexcept;

    struct IpEntry
    {
        quint32 zonesMask = 0;
        qint64 zonesExpireAt = 0;
        QHash<quint64, qint64> nameExpires; // nameId -> expireAt
    };

    static IpKey makeKey4(quint32 ip);
    static IpKey makeKey6(const ip6_addr_t &ip);

    void addKey(const IpKey &key, quint32 zonesMask, const QVector<quint64> &nameIds,
            qint64 expireAt, qint64 nowUnixTime);
    void purgeExpiredLocked(qint64 nowUnixTime);

private:
    mutable QMutex m_mutex;
    QHash<IpKey, IpEntry> m_entries;
};

#endif // HOSTIPTABLE_H
