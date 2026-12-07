#include "networkprofilemanager.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLoggingCategory>
#include <QSaveFile>
#include <QtEndian>

#include <algorithm>
#include <cstring>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <conf/confmanager.h>
#include <conf/firewallconf.h>
#include <util/ioc/ioccontainer.h>

namespace {

const QLoggingCategory LC("engine.network.profile");

QString classifyAdapterKind(ULONG ifType, const QString &friendly, const QString &desc)
{
    const QString lower = (friendly + QLatin1Char(' ') + desc).toLower();
    if (ifType == IF_TYPE_PPP || ifType == IF_TYPE_TUNNEL || lower.contains(QLatin1String("vpn"))
            || lower.contains(QLatin1String("wireguard"))
            || lower.contains(QLatin1String("wintun")) || lower.contains(QLatin1String("tap-"))
            || lower.contains(QLatin1String("clash")) || lower.contains(QLatin1String("tailscale"))
            || lower.contains(QLatin1String("zerotier"))) {
        return QStringLiteral("vpn");
    }
    if (ifType == IF_TYPE_IEEE80211 || lower.contains(QLatin1String("wi-fi"))
            || lower.contains(QLatin1String("wifi")) || lower.contains(QLatin1String("wlan"))
            || lower.contains(QLatin1String("wireless"))) {
        return QStringLiteral("wifi");
    }
    if (ifType == IF_TYPE_ETHERNET_CSMACD || ifType == IF_TYPE_GIGABITETHERNET) {
        return QStringLiteral("ethernet");
    }
    return QStringLiteral("other");
}

QString formatIpv4Cidr(quint32 hostIp, quint8 prefixLen)
{
    if (prefixLen > 32)
        prefixLen = 32;
    const quint32 mask = (prefixLen == 0) ? 0u : (~0u << (32 - prefixLen));
    const quint32 net = hostIp & mask;
    return QStringLiteral("%1/%2").arg(QHostAddress(net).toString()).arg(prefixLen);
}

QVector<NetworkAdapterInfo> queryWindowsAdapters()
{
    QVector<NetworkAdapterInfo> result;

    ULONG bufSize = 32 * 1024;
    std::vector<BYTE> buf(bufSize);
    const ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

    ULONG ret = GetAdaptersAddresses(
            AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufSize);
    if (ret == ERROR_BUFFER_OVERFLOW && bufSize > 0) {
        buf.resize(bufSize);
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufSize);
    }
    if (ret != NO_ERROR) {
        return result;
    }

    for (auto *aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr;
            aa = aa->Next) {
        if (aa->OperStatus != IfOperStatusUp)
            continue;
        if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;

        NetworkAdapterInfo info;
        info.id = aa->AdapterName ? QString::fromLatin1(aa->AdapterName) : QString();
        info.friendlyName = aa->FriendlyName ? QString::fromWCharArray(aa->FriendlyName) : info.id;
        info.description = aa->Description ? QString::fromWCharArray(aa->Description) : QString();
        info.kind = classifyAdapterKind(aa->IfType, info.friendlyName, info.description);

        for (auto *ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr)
                continue;
            const int family = ua->Address.lpSockaddr->sa_family;
            if (family == AF_INET && info.ipv4.isEmpty()) {
                const auto *sin = reinterpret_cast<const sockaddr_in *>(ua->Address.lpSockaddr);
                const quint32 ip4 = qFromBigEndian<quint32>(sin->sin_addr.s_addr);
                // Ignore link-local 169.254.x.x if another address exists
                if ((ip4 & 0xFFFF0000u) == 0xA9FE0000u)
                    continue;
                info.ipv4 = QHostAddress(ip4).toString();
                info.subnetCidr = formatIpv4Cidr(ip4, ua->OnLinkPrefixLength);
            } else if (family == AF_INET6 && info.ipv6.isEmpty()) {
                const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(ua->Address.lpSockaddr);
                Q_IPV6ADDR a6;
                std::memcpy(a6.c, sin6->sin6_addr.u.Byte, 16);
                const QHostAddress addr(a6);
                if (!addr.isLinkLocal() && !addr.isLoopback()) {
                    info.ipv6 = addr.toString();
                }
            }
        }

        for (auto *gw = aa->FirstGatewayAddress; gw != nullptr; gw = gw->Next) {
            if (!gw->Address.lpSockaddr)
                continue;
            if (gw->Address.lpSockaddr->sa_family == AF_INET && info.gateway.isEmpty()) {
                const auto *sin = reinterpret_cast<const sockaddr_in *>(gw->Address.lpSockaddr);
                const quint32 gw4 = qFromBigEndian<quint32>(sin->sin_addr.s_addr);
                if (gw4 != 0) {
                    info.gateway = QHostAddress(gw4).toString();
                    info.hasGateway = true;
                }
            }
        }

        if (info.ipv4.isEmpty() && info.ipv6.isEmpty())
            continue;

        result.append(std::move(info));
    }

    // Sort so physical interfaces with a default gateway come first
    std::sort(result.begin(), result.end(),
            [](const NetworkAdapterInfo &a, const NetworkAdapterInfo &b) {
                if (a.hasGateway != b.hasGateway)
                    return a.hasGateway > b.hasGateway;
                const auto rank = [](const QString &k) {
                    if (k == QLatin1String("ethernet"))
                        return 0;
                    if (k == QLatin1String("wifi"))
                        return 1;
                    if (k == QLatin1String("vpn"))
                        return 2;
                    return 3;
                };
                if (rank(a.kind) != rank(b.kind))
                    return rank(a.kind) < rank(b.kind);
                return a.friendlyName < b.friendlyName;
            });

    if (!result.isEmpty()) {
        result[0].isPrimary = true;
    }

    return result;
}

QString buildNetworkKey(const NetworkAdapterInfo &adapter)
{
    if (!adapter.subnetCidr.isEmpty() && !adapter.gateway.isEmpty()) {
        return adapter.subnetCidr + QLatin1Char('|') + adapter.gateway;
    }
    if (!adapter.subnetCidr.isEmpty()) {
        return adapter.subnetCidr;
    }
    if (!adapter.friendlyName.isEmpty()) {
        return adapter.friendlyName;
    }
    return QStringLiteral("default");
}

} // namespace

NetworkProfileManager::NetworkProfileManager(const QString &filePath, QObject *parent) :
    QObject(parent), m_filePath(filePath)
{
    m_pollTimer.setInterval(15000);
    connect(&m_pollTimer, &QTimer::timeout, this, &NetworkProfileManager::refreshAdapters);
}

void NetworkProfileManager::setUp()
{
    loadFromDisk();
    refreshAdapters();
    m_pollTimer.start();
}

void NetworkProfileManager::tearDown()
{
    m_pollTimer.stop();
}

bool NetworkProfileManager::isValidProfileName(const QString &profile)
{
    return profile == QLatin1String("home") || profile == QLatin1String("work")
            || profile == QLatin1String("public");
}

bool NetworkProfileManager::parseCidrV4(const QString &cidr, WfpIp4Range &outRange)
{
    const QString s = cidr.trimmed();
    if (s.isEmpty())
        return false;

    const QStringList parts = s.split(QLatin1Char('/'));
    if (parts.size() > 2)
        return false;

    QHostAddress addr;
    if (!addr.setAddress(parts[0].trimmed()) || addr.protocol() != QAbstractSocket::IPv4Protocol)
        return false;

    int prefix = 32;
    if (parts.size() == 2) {
        bool ok = false;
        prefix = parts[1].trimmed().toInt(&ok);
        if (!ok || prefix < 0 || prefix > 32)
            return false;
    }

    const quint32 ip = addr.toIPv4Address();
    const quint32 mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
    outRange.from = ip & mask;
    outRange.to = outRange.from | (~mask);
    return true;
}

bool NetworkProfileManager::parseCidrV6(const QString &cidr, WfpIp6Range &outRange)
{
    const QString s = cidr.trimmed();
    if (s.isEmpty())
        return false;

    const QStringList parts = s.split(QLatin1Char('/'));
    if (parts.size() > 2)
        return false;

    QHostAddress addr;
    if (!addr.setAddress(parts[0].trimmed()) || addr.protocol() != QAbstractSocket::IPv6Protocol)
        return false;

    int prefix = 128;
    if (parts.size() == 2) {
        bool ok = false;
        prefix = parts[1].trimmed().toInt(&ok);
        if (!ok || prefix < 0 || prefix > 128)
            return false;
    }

    const Q_IPV6ADDR a6 = addr.toIPv6Address();
    for (int i = 0; i < 16; ++i) {
        const int rem = prefix - i * 8;
        quint8 mask = 0;
        if (rem >= 8) {
            mask = 0xFF;
        } else if (rem > 0) {
            mask = quint8(0xFFu << (8 - rem));
        }
        outRange.from[size_t(i)] = a6.c[i] & mask;
        outRange.to[size_t(i)] = a6.c[i] | quint8(~mask);
    }
    return true;
}

bool NetworkProfileManager::isValidSubnetCidr(const QString &cidr)
{
    WfpIp4Range r4;
    if (parseCidrV4(cidr, r4))
        return true;
    WfpIp6Range r6;
    return parseCidrV6(cidr, r6);
}

bool NetworkProfileManager::refreshAdapters()
{
    const QVector<NetworkAdapterInfo> fresh = queryWindowsAdapters();

    bool stateChanged = false;
    bool profileChanged = false;
    QString newProfile;
    bool autoStealthOnPublic = false;

    {
        QMutexLocker locker(&m_mutex);

        const QString oldKey = m_activeNetworkKey;
        const QString oldProfile = m_effectiveProfile;
        const int oldCount = m_adapters.size();

        m_adapters = fresh;
        m_primaryAdapter = fresh.isEmpty() ? NetworkAdapterInfo {} : fresh[0];
        m_activeNetworkKey = fresh.isEmpty() ? QString() : buildNetworkKey(m_primaryAdapter);

        if (!m_activeNetworkKey.isEmpty()) {
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            const QString niceLabel = m_primaryAdapter.subnetCidr.isEmpty()
                    ? m_primaryAdapter.friendlyName
                    : QStringLiteral("%1 (%2)")
                              .arg(m_primaryAdapter.friendlyName, m_primaryAdapter.subnetCidr);

            bool found = false;
            for (auto &kn : m_knownNetworks) {
                if (kn.key == m_activeNetworkKey) {
                    kn.lastSeenAt = now;
                    if (kn.label.isEmpty()) {
                        kn.label = niceLabel;
                    }
                    found = true;
                    break;
                }
            }
            if (!found) {
                KnownNetworkProfile kn;
                kn.key = m_activeNetworkKey;
                kn.label = niceLabel;
                kn.profile = m_policy.fallbackProfile;
                kn.lastSeenAt = now;
                m_knownNetworks.prepend(std::move(kn));
                if (m_knownNetworks.size() > 64) {
                    m_knownNetworks.resize(64);
                }
                saveToDiskLocked();
            }
        }

        newProfile = computeEffectiveProfileLocked();
        m_effectiveProfile = newProfile;
        autoStealthOnPublic = m_policy.autoStealthOnPublic;

        stateChanged = (oldKey != m_activeNetworkKey) || (oldCount != m_adapters.size());
        profileChanged = (oldProfile != newProfile);
    }

    // Must run outside m_mutex: saveFlags() synchronously emits confChanged() -> handleStatusGet()
    // which re-enters activeProfile() on the same thread.
    if (profileChanged) {
        applyStealthAutoSync(newProfile, autoStealthOnPublic);
    }

    if (stateChanged || profileChanged) {
        emit networkStateChanged();
    }
    if (profileChanged) {
        emit policyChanged();
    }
    return true;
}

QVector<NetworkAdapterInfo> NetworkProfileManager::adapters() const
{
    QMutexLocker locker(&m_mutex);
    return m_adapters;
}

NetworkAdapterInfo NetworkProfileManager::primaryAdapter() const
{
    QMutexLocker locker(&m_mutex);
    return m_primaryAdapter;
}

QVector<KnownNetworkProfile> NetworkProfileManager::knownNetworks() const
{
    QMutexLocker locker(&m_mutex);
    return m_knownNetworks;
}

NetworkProfilePolicy NetworkProfileManager::policy() const
{
    QMutexLocker locker(&m_mutex);
    return m_policy;
}

QString NetworkProfileManager::activeNetworkKey() const
{
    QMutexLocker locker(&m_mutex);
    return m_activeNetworkKey;
}

QString NetworkProfileManager::activeProfile() const
{
    QMutexLocker locker(&m_mutex);
    return m_effectiveProfile;
}

bool NetworkProfileManager::effectiveBlockInbound() const
{
    QMutexLocker locker(&m_mutex);
    return m_effectiveProfile == QLatin1String("public") && m_policy.blockInboundOnPublic;
}

bool NetworkProfileManager::effectiveAutoStealth() const
{
    QMutexLocker locker(&m_mutex);
    return m_effectiveProfile == QLatin1String("public") && m_policy.autoStealthOnPublic;
}

void NetworkProfileManager::effectiveTrustedLanRanges(
        QVector<WfpIp4Range> &outIp4, QVector<WfpIp6Range> &outIp6) const
{
    outIp4.clear();
    outIp6.clear();

    const auto addCidr = [&](const QString &cidr) {
        WfpIp4Range r4;
        if (parseCidrV4(cidr, r4)) {
            if (!outIp4.contains(r4))
                outIp4.append(r4);
            return;
        }
        WfpIp6Range r6;
        if (parseCidrV6(cidr, r6)) {
            if (!outIp6.contains(r6))
                outIp6.append(r6);
        }
    };

    // Standard RFC1918 + link-local + loopback LAN ranges
    addCidr(QStringLiteral("127.0.0.0/8"));
    addCidr(QStringLiteral("10.0.0.0/8"));
    addCidr(QStringLiteral("172.16.0.0/12"));
    addCidr(QStringLiteral("192.168.0.0/16"));
    addCidr(QStringLiteral("169.254.0.0/16"));
    addCidr(QStringLiteral("::1/128"));
    addCidr(QStringLiteral("fe80::/10"));
    addCidr(QStringLiteral("fc00::/7"));

    QMutexLocker locker(&m_mutex);
    if (m_effectiveProfile != QLatin1String("public") && !m_primaryAdapter.subnetCidr.isEmpty()) {
        addCidr(m_primaryAdapter.subnetCidr);
    }
    for (const QString &cidr : m_policy.trustedSubnets) {
        addCidr(cidr);
    }
}

bool NetworkProfileManager::setProfileForNetwork(
        const QString &networkKey, const QString &profile, const QString &label, QString *errorOut)
{
    const QString normProfile = profile.trimmed().toLower();
    if (!isValidProfileName(normProfile)) {
        if (errorOut)
            *errorOut = QStringLiteral("Invalid network profile (expected home, work, or public)");
        return false;
    }

    QString newEffective;
    bool autoStealthOnPublic = false;
    {
        QMutexLocker locker(&m_mutex);

        const QString targetKey =
                networkKey.trimmed().isEmpty() ? m_activeNetworkKey : networkKey.trimmed();

        if (!m_policy.autoFollowNetwork || targetKey.isEmpty()) {
            m_policy.fallbackProfile = normProfile;
        }

        if (!targetKey.isEmpty()) {
            bool found = false;
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            for (auto &kn : m_knownNetworks) {
                if (kn.key == targetKey) {
                    kn.profile = normProfile;
                    if (!label.trimmed().isEmpty()) {
                        kn.label = label.trimmed();
                    }
                    kn.lastSeenAt = now;
                    found = true;
                    break;
                }
            }
            if (!found) {
                KnownNetworkProfile kn;
                kn.key = targetKey;
                kn.label = label.trimmed().isEmpty() ? targetKey : label.trimmed();
                kn.profile = normProfile;
                kn.lastSeenAt = now;
                m_knownNetworks.prepend(std::move(kn));
            }
        }

        newEffective = computeEffectiveProfileLocked();
        m_effectiveProfile = newEffective;
        autoStealthOnPublic = m_policy.autoStealthOnPublic;
        saveToDiskLocked();
    }

    applyStealthAutoSync(newEffective, autoStealthOnPublic);
    emit networkStateChanged();
    emit policyChanged();
    return true;
}

bool NetworkProfileManager::setPolicy(
        bool autoFollowNetwork, bool autoStealthOnPublic, bool blockInboundOnPublic)
{
    QString newEffective;
    {
        QMutexLocker locker(&m_mutex);
        m_policy.autoFollowNetwork = autoFollowNetwork;
        m_policy.autoStealthOnPublic = autoStealthOnPublic;
        m_policy.blockInboundOnPublic = blockInboundOnPublic;

        newEffective = computeEffectiveProfileLocked();
        m_effectiveProfile = newEffective;
        saveToDiskLocked();
    }

    applyStealthAutoSync(newEffective, autoStealthOnPublic);
    emit networkStateChanged();
    emit policyChanged();
    return true;
}

bool NetworkProfileManager::addTrustedSubnet(const QString &cidr, QString &errorOut)
{
    const QString cleaned = cidr.trimmed();
    if (!isValidSubnetCidr(cleaned)) {
        errorOut = QStringLiteral("Invalid IP/CIDR subnet (example: 192.168.10.0/24)");
        return false;
    }

    {
        QMutexLocker locker(&m_mutex);
        if (!m_policy.trustedSubnets.contains(cleaned, Qt::CaseInsensitive)) {
            m_policy.trustedSubnets.append(cleaned);
            saveToDiskLocked();
        }
    }

    emit networkStateChanged();
    emit policyChanged();
    return true;
}

bool NetworkProfileManager::removeTrustedSubnet(const QString &cidr)
{
    const QString cleaned = cidr.trimmed();
    bool removed = false;
    {
        QMutexLocker locker(&m_mutex);
        for (int i = m_policy.trustedSubnets.size() - 1; i >= 0; --i) {
            if (m_policy.trustedSubnets[i].compare(cleaned, Qt::CaseInsensitive) == 0) {
                m_policy.trustedSubnets.removeAt(i);
                removed = true;
            }
        }
        if (removed) {
            saveToDiskLocked();
        }
    }

    if (removed) {
        emit networkStateChanged();
        emit policyChanged();
    }
    return removed;
}

QString NetworkProfileManager::computeEffectiveProfileLocked() const
{
    if (!m_policy.autoFollowNetwork || m_activeNetworkKey.isEmpty()) {
        return isValidProfileName(m_policy.fallbackProfile) ? m_policy.fallbackProfile
                                                            : QStringLiteral("home");
    }
    for (const auto &kn : m_knownNetworks) {
        if (kn.key == m_activeNetworkKey && isValidProfileName(kn.profile)) {
            return kn.profile;
        }
    }
    return isValidProfileName(m_policy.fallbackProfile) ? m_policy.fallbackProfile
                                                        : QStringLiteral("home");
}

void NetworkProfileManager::applyStealthAutoSync(
        const QString &newProfile, bool autoStealthOnPublic)
{
    auto *ioc = IoCPinned();
    if (!ioc)
        return;
    auto *confManager = ioc->resolve<ConfManager>();
    if (!confManager)
        return;

    FirewallConf &conf = confManager->conf();
    const bool wantAutoStealth = (newProfile == QLatin1String("public") && autoStealthOnPublic);
    bool needSave = false;
    bool targetStealth = conf.stealthMode();

    {
        QMutexLocker locker(&m_mutex);
        if (wantAutoStealth) {
            if (!m_stealthOverriddenByPublic) {
                m_stealthBeforePublic = conf.stealthMode();
                m_stealthOverriddenByPublic = true;
            }
            if (!conf.stealthMode()) {
                targetStealth = true;
                needSave = true;
            }
        } else if (m_stealthOverriddenByPublic) {
            m_stealthOverriddenByPublic = false;
            if (conf.stealthMode() != m_stealthBeforePublic) {
                targetStealth = m_stealthBeforePublic;
                needSave = true;
            }
        }
    }

    // Never hold m_mutex while calling saveFlags() — it emits confChanged() synchronously.
    if (needSave) {
        conf.setStealthMode(targetStealth);
        conf.setFlagsEdited(FirewallConf::AllFlagGroups);
        confManager->saveFlags();
    }
}

QJsonObject NetworkProfileManager::exportConfigJson() const
{
    QMutexLocker locker(&m_mutex);

    QJsonObject root;
    root.insert(QStringLiteral("version"), 1);
    root.insert(QStringLiteral("autoFollowNetwork"), m_policy.autoFollowNetwork);
    root.insert(QStringLiteral("autoStealthOnPublic"), m_policy.autoStealthOnPublic);
    root.insert(QStringLiteral("blockInboundOnPublic"), m_policy.blockInboundOnPublic);
    root.insert(QStringLiteral("fallbackProfile"), m_policy.fallbackProfile);

    QJsonArray subnets;
    for (const QString &s : m_policy.trustedSubnets) {
        subnets.append(s);
    }
    root.insert(QStringLiteral("trustedSubnets"), subnets);

    QJsonArray known;
    for (const auto &kn : m_knownNetworks) {
        QJsonObject o;
        o.insert(QStringLiteral("key"), kn.key);
        o.insert(QStringLiteral("label"), kn.label);
        o.insert(QStringLiteral("profile"), kn.profile);
        o.insert(QStringLiteral("lastSeenAt"), kn.lastSeenAt);
        known.append(o);
    }
    root.insert(QStringLiteral("knownNetworks"), known);
    return root;
}

bool NetworkProfileManager::importConfigJson(const QJsonObject &obj, QString &errorOut)
{
    if (obj.isEmpty()) {
        errorOut = QStringLiteral("Empty network profile configuration");
        return false;
    }

    NetworkProfilePolicy nextPolicy;
    nextPolicy.autoFollowNetwork = obj.value(QStringLiteral("autoFollowNetwork")).toBool(true);
    nextPolicy.autoStealthOnPublic = obj.value(QStringLiteral("autoStealthOnPublic")).toBool(true);
    nextPolicy.blockInboundOnPublic =
            obj.value(QStringLiteral("blockInboundOnPublic")).toBool(true);
    const QString fb = obj.value(QStringLiteral("fallbackProfile")).toString(QStringLiteral("home"));
    nextPolicy.fallbackProfile = isValidProfileName(fb) ? fb : QStringLiteral("home");

    const QJsonArray subnets = obj.value(QStringLiteral("trustedSubnets")).toArray();
    for (const QJsonValue &v : subnets) {
        const QString cidr = v.toString().trimmed();
        if (isValidSubnetCidr(cidr)
                && !nextPolicy.trustedSubnets.contains(cidr, Qt::CaseInsensitive)) {
            nextPolicy.trustedSubnets.append(cidr);
        }
    }

    QVector<KnownNetworkProfile> nextKnown;
    const QJsonArray knownArr = obj.value(QStringLiteral("knownNetworks")).toArray();
    for (const QJsonValue &v : knownArr) {
        const QJsonObject o = v.toObject();
        const QString key = o.value(QStringLiteral("key")).toString().trimmed();
        const QString prof = o.value(QStringLiteral("profile")).toString().trimmed().toLower();
        if (key.isEmpty() || !isValidProfileName(prof))
            continue;
        KnownNetworkProfile kn;
        kn.key = key;
        kn.label = o.value(QStringLiteral("label")).toString(key);
        kn.profile = prof;
        kn.lastSeenAt = qint64(o.value(QStringLiteral("lastSeenAt")).toDouble(0));
        nextKnown.append(std::move(kn));
    }

    QString newEffective;
    bool autoStealthOnPublic = false;
    {
        QMutexLocker locker(&m_mutex);
        m_policy = std::move(nextPolicy);
        m_knownNetworks = std::move(nextKnown);
        newEffective = computeEffectiveProfileLocked();
        m_effectiveProfile = newEffective;
        autoStealthOnPublic = m_policy.autoStealthOnPublic;
        saveToDiskLocked();
    }

    applyStealthAutoSync(newEffective, autoStealthOnPublic);
    emit networkStateChanged();
    emit policyChanged();
    return true;
}

bool NetworkProfileManager::loadFromDisk()
{
    if (m_filePath.isEmpty())
        return false;

    QFile f(m_filePath);
    if (!f.exists() || !f.open(QIODevice::ReadOnly))
        return false;

    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject())
        return false;

    QString err;
    return importConfigJson(doc.object(), err);
}

bool NetworkProfileManager::saveToDiskLocked() const
{
    if (m_filePath.isEmpty())
        return false;

    QDir().mkpath(QFileInfo(m_filePath).absolutePath());

    QJsonObject root;
    root.insert(QStringLiteral("version"), 1);
    root.insert(QStringLiteral("autoFollowNetwork"), m_policy.autoFollowNetwork);
    root.insert(QStringLiteral("autoStealthOnPublic"), m_policy.autoStealthOnPublic);
    root.insert(QStringLiteral("blockInboundOnPublic"), m_policy.blockInboundOnPublic);
    root.insert(QStringLiteral("fallbackProfile"), m_policy.fallbackProfile);

    QJsonArray subnets;
    for (const QString &s : m_policy.trustedSubnets) {
        subnets.append(s);
    }
    root.insert(QStringLiteral("trustedSubnets"), subnets);

    QJsonArray known;
    for (const auto &kn : m_knownNetworks) {
        QJsonObject o;
        o.insert(QStringLiteral("key"), kn.key);
        o.insert(QStringLiteral("label"), kn.label);
        o.insert(QStringLiteral("profile"), kn.profile);
        o.insert(QStringLiteral("lastSeenAt"), kn.lastSeenAt);
        known.append(o);
    }
    root.insert(QStringLiteral("knownNetworks"), known);

    QSaveFile sf(m_filePath);
    if (!sf.open(QIODevice::WriteOnly)) {
        qCWarning(LC) << "Cannot write network profiles:" << m_filePath;
        return false;
    }
    sf.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return sf.commit();
}
