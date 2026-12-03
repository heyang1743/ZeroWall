#ifndef DOMAINFILTERMANAGER_H
#define DOMAINFILTERMANAGER_H

#include <QHash>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVector>

#include <array>

#include <common/common_types.h>
#include <engine/wfp/wfpfilterspec.h>
#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

class QNetworkAccessManager;
class QUrl;

struct DomainRule
{
    QString domain;
    bool blocked = true; // false = Allow (Anti-false-positive protection), true = Block
    bool enabled = true;
    bool auditOnly = false; // Observe hits & resolved IPs without blocking in WFP
    QString notes;
    QString presetId; // Empty for custom rules; preset category id if imported from preset

    int hitCount = 0;
    qint64 lastHitTime = 0;
};

struct DomainPresetCategory
{
    QString id;
    QString name;
    QString nameZh;
    QString description;
    QString descriptionZh;
    bool recommendedProtect = false;
    QStringList domains;
};

struct AppliedPresetInfo
{
    bool blocked = false;
    bool auditOnly = false;
};

struct PresetUpdateStatus
{
    int presetVersion = 0;
    QString updatedAt;
    int intervalDays = 7; // 0 = manual, 1/3/7/30
    qint64 lastUpdateTime = 0;
    bool updating = false;
    int lastAddedCount = 0;
    QString lastError;
};

struct DnsRecentEvent
{
    qint64 timestamp = 0;
    quint32 pid = 0;
    QString processName;
    QString domain;
    QString ipsText;
    QString matchedAction; // "", "allow", "block", "audit"
};

// Pure user-mode, zero-NRPT passive domain filtering engine powered by Windows
// Microsoft-Windows-DNS-Client ETW events. Includes built-in offline website presets with
// scheduled incremental online updates that never overwrite or delete user rules.
class DomainFilterManager : public QObject, public IocService
{
    Q_OBJECT

public:
    static constexpr qint64 DefaultIpTtlSeconds = 60 * 60; // 1 hour
    static constexpr int MaxRecentEvents = 150;

    explicit DomainFilterManager(const QString &filePath = QString(), QObject *parent = nullptr);
    CLASS_DELETE_COPY_MOVE(DomainFilterManager)

    void setUp() override;
    void tearDown() override;

    static QString normalizeDomain(const QString &input);
    static bool domainMatchesRule(const QString &queryDomain, const QString &ruleDomain);
    static QString defaultPresetsUpdateUrl();
    static bool isAllowedPresetsUrl(const QUrl &url);

    bool load();
    bool save() const;

    bool isEtwActive() const;

    QVector<DomainRule> rules() const;
    QStringList resolvedIpsForRule(const QString &domain, qint64 nowUnixTime = 0) const;

    bool upsertRule(const DomainRule &rule, bool triggerLookup = true);
    bool setRuleEnabled(const QString &domain, bool enabled);
    bool setRuleAuditOnly(const QString &domain, bool auditOnly);
    bool removeRule(const QString &domain);

    // Offline built-in presets & incremental updates
    QVector<DomainPresetCategory> presetCategories() const;
    QHash<QString, AppliedPresetInfo> appliedPresets() const;
    PresetUpdateStatus presetUpdateStatus() const;

    int applyPresetCategory(const QString &categoryId, bool blocked, bool auditOnly,
            bool triggerLookup = true);
    int removePresetCategory(const QString &categoryId);
    bool setPresetUpdateIntervalDays(int days);
    void updatePresetsNow();

    // Pure incremental merge used by online updater & unit tests: never removes or resets user rules!
    bool mergePresetsJson(const QByteArray &jsonData, bool saveCache, int &outAddedRules,
            QString &outError);

    QVector<DnsRecentEvent> recentDnsEvents(int limit = 100) const;

    QString handleDnsAnswer(quint32 pid, const QString &rawDomain, const QVector<quint32> &ip4s,
            const QVector<ip6_addr_t> &ip6s, qint64 nowUnixTime = 0);

    void computeEffectiveWfpIps(QVector<WfpIp4Range> &allow4, QVector<WfpIp6Range> &allow6,
            QVector<WfpIp4Range> &block4, QVector<WfpIp6Range> &block6,
            qint64 nowUnixTime = 0) const;

    void syncToWfp();

signals:
    void rulesChanged();
    void presetsUpdated();

private slots:
    void onDnsAnswerObserved(quint32 pid, const QString &name, const QVector<quint32> &ip4s,
            const QVector<ip6_addr_t> &ip6s);
    void onPurgeTimer();
    void onPresetScheduleTimer();

private:
    struct TimedIp4
    {
        quint32 ip = 0;
        qint64 expireAt = 0;
    };

    struct TimedIp6
    {
        std::array<quint8, 16> ip = {};
        qint64 expireAt = 0;
    };

    struct RuleIpCache
    {
        QVector<TimedIp4> ip4s;
        QVector<TimedIp6> ip6s;
    };

    QString presetsCacheFilePath() const;
    void loadPresetsCatalog();
    static bool parsePresetsCatalogJson(const QByteArray &jsonData, int &outVersion,
            QString &outUpdatedAt, QVector<DomainPresetCategory> &outCategories, QString &outError);

    void scheduleLookupForDomain(const QString &domain);
    void recordIpsLocked(const QString &ruleDomain, const QVector<quint32> &ip4s,
            const QVector<ip6_addr_t> &ip6s, qint64 expireAt, qint64 nowUnixTime, bool &changed);
    const DomainRule *matchBestRuleLocked(const QString &normDomain) const;
    int findRuleIndexLocked(const QString &normDomain) const;

private:
    QString m_filePath;
    mutable QMutex m_mutex;
    QVector<DomainRule> m_rules;
    QHash<QString, AppliedPresetInfo> m_appliedPresets;
    QVector<DomainPresetCategory> m_presetCatalog;
    PresetUpdateStatus m_presetStatus;
    QString m_presetUpdateUrl;

    QHash<QString, RuleIpCache> m_ipCache; // rule.domain -> timed IPs
    QVector<DnsRecentEvent> m_recentEvents;
    QTimer m_purgeTimer;
    QTimer m_presetScheduleTimer;
    QNetworkAccessManager *m_nam = nullptr;
};

#endif // DOMAINFILTERMANAGER_H
