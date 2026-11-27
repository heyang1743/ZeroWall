#include "hostiptable.h"

#include <cstring>

#include <common/fortconf.h>

size_t qHash(const HostIpTable::IpKey &k, size_t seed) noexcept
{
    if (!k.isIPv6) {
        return qHash(k.v4, seed);
    }

    return qHashBits(k.v6.data(), k.v6.size(), seed ^ 0x9e3779b9U);
}

HostIpTable::IpKey HostIpTable::makeKey4(quint32 ip)
{
    IpKey key;
    key.isIPv6 = false;
    key.v4 = ip;
    return key;
}

HostIpTable::IpKey HostIpTable::makeKey6(const ip6_addr_t &ip)
{
    IpKey key;
    key.isIPv6 = true;
    std::memcpy(key.v6.data(), ip.data, 16);
    return key;
}

void HostIpTable::clear()
{
    QMutexLocker locker(&m_mutex);
    m_entries.clear();
}

bool HostIpTable::addFromBuffer(const QByteArray &buf, qint64 nowUnixTime)
{
    if (buf.size() < int(FORT_CONF_HOST_IPS_DATA_OFF))
        return false;

    const auto *hdr = reinterpret_cast<const FORT_CONF_HOST_IPS *>(buf.constData());
    const qsizetype expectedSize =
            qsizetype(FORT_CONF_HOST_IPS_SIZE(hdr->name_n, hdr->ip4_n, hdr->ip6_n));
    if (buf.size() < expectedSize)
        return false;

    const char *p = hdr->data;

    QVector<quint64> nameIds;
    nameIds.reserve(hdr->name_n);
    for (quint16 i = 0; i < hdr->name_n; ++i) {
        quint64 id = 0;
        std::memcpy(&id, p, sizeof(id));
        nameIds.append(id);
        p += sizeof(id);
    }

    QVector<quint32> ip4s;
    ip4s.reserve(hdr->ip4_n);
    for (quint16 i = 0; i < hdr->ip4_n; ++i) {
        quint32 ip = 0;
        std::memcpy(&ip, p, sizeof(ip));
        ip4s.append(ip);
        p += sizeof(ip);
    }

    QVector<ip6_addr_t> ip6s;
    ip6s.reserve(hdr->ip6_n);
    for (quint16 i = 0; i < hdr->ip6_n; ++i) {
        ip6_addr_t ip = {};
        std::memcpy(ip.data, p, sizeof(ip.data));
        ip6s.append(ip);
        p += sizeof(ip.data);
    }

    addHostIps(hdr->zones_mask, nameIds, ip4s, ip6s, hdr->ttl, nowUnixTime);
    return true;
}

void HostIpTable::addHostIps(quint32 zonesMask, const QVector<quint64> &nameIds,
        const QVector<quint32> &ip4s, const QVector<ip6_addr_t> &ip6s, quint32 ttlSeconds,
        qint64 nowUnixTime)
{
    if (zonesMask == 0 && nameIds.isEmpty())
        return;

    const qint64 expireAt = nowUnixTime + qint64(ttlSeconds);

    QMutexLocker locker(&m_mutex);

    if (m_entries.size() >= MaxEntries) {
        purgeExpiredLocked(nowUnixTime);
    }

    for (const quint32 ip : ip4s) {
        addKey(makeKey4(ip), zonesMask, nameIds, expireAt, nowUnixTime);
    }

    for (const ip6_addr_t &ip : ip6s) {
        addKey(makeKey6(ip), zonesMask, nameIds, expireAt, nowUnixTime);
    }
}

void HostIpTable::addKey(const IpKey &key, quint32 zonesMask, const QVector<quint64> &nameIds,
        qint64 expireAt, qint64 nowUnixTime)
{
    if (!m_entries.contains(key) && m_entries.size() >= MaxEntries)
        return;

    IpEntry &entry = m_entries[key];

    if (zonesMask != 0) {
        if (entry.zonesExpireAt + ReauthGraceSeconds <= nowUnixTime) {
            entry.zonesMask = 0;
        }
        entry.zonesMask |= zonesMask;
        entry.zonesExpireAt = qMax(entry.zonesExpireAt, expireAt);
    }

    for (const quint64 nameId : nameIds) {
        qint64 &curExpire = entry.nameExpires[nameId];
        curExpire = qMax(curExpire, expireAt);
    }
}

void HostIpTable::setValidZonesMask(quint32 zonesMask)
{
    QMutexLocker locker(&m_mutex);

    for (auto it = m_entries.begin(); it != m_entries.end();) {
        it->zonesMask &= zonesMask;
        if (it->zonesMask == 0 && it->nameExpires.isEmpty()) {
            it = m_entries.erase(it);
        } else {
            ++it;
        }
    }
}

void HostIpTable::purgeExpired(qint64 nowUnixTime)
{
    QMutexLocker locker(&m_mutex);
    purgeExpiredLocked(nowUnixTime);
}

void HostIpTable::purgeExpiredLocked(qint64 nowUnixTime)
{
    for (auto it = m_entries.begin(); it != m_entries.end();) {
        if (it->zonesMask != 0 && it->zonesExpireAt <= nowUnixTime) {
            it->zonesMask = 0;
        }

        for (auto nit = it->nameExpires.begin(); nit != it->nameExpires.end();) {
            if (nit.value() <= nowUnixTime) {
                nit = it->nameExpires.erase(nit);
            } else {
                ++nit;
            }
        }

        if (it->zonesMask == 0 && it->nameExpires.isEmpty()) {
            it = m_entries.erase(it);
        } else {
            ++it;
        }
    }
}

void HostIpTable::ipsForZonesMask(quint32 zonesMask, QVector<WfpIp4Range> &outIp4,
        QVector<WfpIp6Range> &outIp6, qint64 nowUnixTime) const
{
    if (zonesMask == 0)
        return;

    QMutexLocker locker(&m_mutex);

    for (auto it = m_entries.constBegin(); it != m_entries.constEnd(); ++it) {
        if ((it->zonesMask & zonesMask) == 0 || it->zonesExpireAt <= nowUnixTime)
            continue;

        if (!it.key().isIPv6) {
            outIp4.append({ it.key().v4, it.key().v4 });
        } else {
            outIp6.append({ it.key().v6, it.key().v6 });
        }
    }
}

void HostIpTable::ipsForNameIds(const QVector<quint64> &nameIds, QVector<WfpIp4Range> &outIp4,
        QVector<WfpIp6Range> &outIp6, qint64 nowUnixTime) const
{
    if (nameIds.isEmpty())
        return;

    QMutexLocker locker(&m_mutex);

    for (auto it = m_entries.constBegin(); it != m_entries.constEnd(); ++it) {
        bool matched = false;
        for (const quint64 nameId : nameIds) {
            const auto nit = it->nameExpires.constFind(nameId);
            if (nit != it->nameExpires.constEnd() && nit.value() > nowUnixTime) {
                matched = true;
                break;
            }
        }
        if (!matched)
            continue;

        if (!it.key().isIPv6) {
            outIp4.append({ it.key().v4, it.key().v4 });
        } else {
            outIp6.append({ it.key().v6, it.key().v6 });
        }
    }
}

quint32 HostIpTable::hostZonesMaskForIp4(quint32 ip, qint64 nowUnixTime) const
{
    QMutexLocker locker(&m_mutex);
    const auto it = m_entries.constFind(makeKey4(ip));
    if (it == m_entries.constEnd() || it->zonesExpireAt <= nowUnixTime)
        return 0;

    return it->zonesMask;
}

quint32 HostIpTable::hostZonesMaskForIp6(const ip6_addr_t &ip, qint64 nowUnixTime) const
{
    QMutexLocker locker(&m_mutex);
    const auto it = m_entries.constFind(makeKey6(ip));
    if (it == m_entries.constEnd() || it->zonesExpireAt <= nowUnixTime)
        return 0;

    return it->zonesMask;
}

QVector<quint64> HostIpTable::hostNameIdsForIp4(quint32 ip, qint64 nowUnixTime) const
{
    QMutexLocker locker(&m_mutex);
    QVector<quint64> result;

    const auto it = m_entries.constFind(makeKey4(ip));
    if (it == m_entries.constEnd())
        return result;

    for (auto nit = it->nameExpires.constBegin(); nit != it->nameExpires.constEnd(); ++nit) {
        if (nit.value() > nowUnixTime) {
            result.append(nit.key());
        }
    }
    return result;
}

QVector<quint64> HostIpTable::hostNameIdsForIp6(const ip6_addr_t &ip, qint64 nowUnixTime) const
{
    QMutexLocker locker(&m_mutex);
    QVector<quint64> result;

    const auto it = m_entries.constFind(makeKey6(ip));
    if (it == m_entries.constEnd())
        return result;

    for (auto nit = it->nameExpires.constBegin(); nit != it->nameExpires.constEnd(); ++nit) {
        if (nit.value() > nowUnixTime) {
            result.append(nit.key());
        }
    }
    return result;
}

int HostIpTable::entryCount() const
{
    QMutexLocker locker(&m_mutex);
    return m_entries.size();
}
