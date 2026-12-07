#ifndef NETWORKPROFILEMANAGER_H
#define NETWORKPROFILEMANAGER_H

#include <QJsonObject>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVector>

#include <engine/wfp/wfpfilterspec.h>
#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

struct NetworkAdapterInfo
{
    QString id;
    QString friendlyName;
    QString description;
    QString kind; // "wifi" | "ethernet" | "vpn" | "other"
    QString ipv4;
    QString ipv6;
    QString gateway;
    QString subnetCidr;
    bool hasGateway = false;
    bool isPrimary = false;
};

struct KnownNetworkProfile
{
    QString key;
    QString label;
    QString profile; // "home" | "work" | "public"
    qint64 lastSeenAt = 0;
};

struct NetworkProfilePolicy
{
    bool autoFollowNetwork = true;
    bool autoStealthOnPublic = true;
    bool blockInboundOnPublic = true;
    QString fallbackProfile = QStringLiteral("home");
    QStringList trustedSubnets;
};

class NetworkProfileManager : public QObject, public IocService
{
    Q_OBJECT

public:
    explicit NetworkProfileManager(const QString &filePath = QString(), QObject *parent = nullptr);
    ~NetworkProfileManager() override = default;
    CLASS_DELETE_COPY_MOVE(NetworkProfileManager)

    void setUp() override;
    void tearDown() override;

    QString filePath() const { return m_filePath; }

    // Refresh live Windows adapters via IP Helper (GetAdaptersAddresses)
    bool refreshAdapters();

    QVector<NetworkAdapterInfo> adapters() const;
    NetworkAdapterInfo primaryAdapter() const;
    QVector<KnownNetworkProfile> knownNetworks() const;
    NetworkProfilePolicy policy() const;

    QString activeNetworkKey() const;
    QString activeProfile() const; // "home" | "work" | "public"

    bool effectiveBlockInbound() const;
    bool effectiveAutoStealth() const;

    void effectiveTrustedLanRanges(
            QVector<WfpIp4Range> &outIp4, QVector<WfpIp6Range> &outIp6) const;

    bool setProfileForNetwork(const QString &networkKey, const QString &profile,
            const QString &label = QString(), QString *errorOut = nullptr);
    bool setPolicy(bool autoFollowNetwork, bool autoStealthOnPublic, bool blockInboundOnPublic);
    bool addTrustedSubnet(const QString &cidr, QString &errorOut);
    bool removeTrustedSubnet(const QString &cidr);

    // Pure helpers for CIDR parsing & validation (unit-testable)
    static bool isValidProfileName(const QString &profile);
    static bool parseCidrV4(const QString &cidr, WfpIp4Range &outRange);
    static bool parseCidrV6(const QString &cidr, WfpIp6Range &outRange);
    static bool isValidSubnetCidr(const QString &cidr);

    QJsonObject exportConfigJson() const;
    bool importConfigJson(const QJsonObject &obj, QString &errorOut);

signals:
    void networkStateChanged();
    void policyChanged();

private:
    bool loadFromDisk();
    bool saveToDiskLocked() const;
    QString computeEffectiveProfileLocked() const;
    void applyStealthAutoSync(const QString &newProfile, bool autoStealthOnPublic);

private:
    QString m_filePath;
    mutable QMutex m_mutex;
    QTimer m_pollTimer;

    QVector<NetworkAdapterInfo> m_adapters;
    NetworkAdapterInfo m_primaryAdapter;
    QString m_activeNetworkKey;
    QString m_effectiveProfile = QStringLiteral("home");

    QVector<KnownNetworkProfile> m_knownNetworks;
    NetworkProfilePolicy m_policy;

    bool m_stealthOverriddenByPublic = false;
    bool m_stealthBeforePublic = false;
};

#endif // NETWORKPROFILEMANAGER_H
