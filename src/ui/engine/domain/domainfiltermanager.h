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

struct DomainRule
{
    QString domain;
    bool blocked = true; // false = Allow (Anti-false-positive protection), true = Block
    bool enabled = true;
    bool auditOnly = false; // Observe hits & resolved IPs without blocking in WFP
    QString notes;

    int hitCount = 0;
    qint64 lastHitTime = 0;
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
// Microsoft-Windows-DNS-Client ETW events. Never modifies system NRPT registry or binds port 53,
// staying 100% compatible with proxies/VPNs while dynamically syncing matched domain IPs into WFP.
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

    bool load();
    bool save() const;

    bool isEtwActive() const;

    QVector<DomainRule> rules() const;
    QStringList resolvedIpsForRule(const QString &domain, qint64 nowUnixTime = 0) const;

    bool upsertRule(const DomainRule &rule, bool triggerLookup = true);
    bool setRuleEnabled(const QString &domain, bool enabled);
    bool setRuleAuditOnly(const QString &domain, bool auditOnly);
    bool removeRule(const QString &domain);

    QVector<DnsRecentEvent> recentDnsEvents(int limit = 100) const;

    // Evaluates a DNS resolution from ETW (or unit test) and updates hit stats & WFP IPs.
    // Returns matched action: "", "allow", "block", or "audit".
    QString handleDnsAnswer(quint32 pid, const QString &rawDomain, const QVector<quint32> &ip4s,
            const QVector<ip6_addr_t> &ip6s, qint64 nowUnixTime = 0);

    // Computes effective WFP allow/block IP ranges. Allow rules always override block rules,
    // including shared CDN IPs (prevents collateral website breakage).
    void computeEffectiveWfpIps(QVector<WfpIp4Range> &allow4, QVector<WfpIp6Range> &allow6,
            QVector<WfpIp4Range> &block4, QVector<WfpIp6Range> &block6,
            qint64 nowUnixTime = 0) const;

    void syncToWfp();

signals:
    void rulesChanged();

private slots:
    void onDnsAnswerObserved(quint32 pid, const QString &name, const QVector<quint32> &ip4s,
            const QVector<ip6_addr_t> &ip6s);
    void onPurgeTimer();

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

    void scheduleLookupForDomain(const QString &domain);
    void recordIpsLocked(const QString &ruleDomain, const QVector<quint32> &ip4s,
            const QVector<ip6_addr_t> &ip6s, qint64 expireAt, qint64 nowUnixTime, bool &changed);
    const DomainRule *matchBestRuleLocked(const QString &normDomain) const;
    int findRuleIndexLocked(const QString &normDomain) const;

private:
    QString m_filePath;
    mutable QMutex m_mutex;
    QVector<DomainRule> m_rules;
    QHash<QString, RuleIpCache> m_ipCache; // rule.domain -> timed IPs
    QVector<DnsRecentEvent> m_recentEvents;
    QTimer m_purgeTimer;
};

#endif // DOMAINFILTERMANAGER_H
