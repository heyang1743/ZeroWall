#ifndef PORTSERVICEMANAGER_H
#define PORTSERVICEMANAGER_H

#include <QJsonObject>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QVector>

#include <engine/wfp/wfpfilterspec.h>
#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

struct PortServiceRule
{
    QString id;
    QString name;
    QString nameZh;
    QString description;
    QString descriptionZh;
    QString riskLevel; // "high" | "medium" | "low"
    QString protocol; // "tcp" | "udp" | "both"
    QString ports; // e.g. "445, 137-139"
    QString direction; // "in" | "out" | "both"
    QString action; // "allow" | "lan_only" | "block"
    bool builtin = false;
    bool enabled = false;
};

struct WfpPortServiceRule
{
    QString id;
    QString name;
    quint8 protoMask = 0; // bit 0 = TCP (6), bit 1 = UDP (17)
    bool inbound = true;
    bool outbound = false;
    QString action; // "allow" | "lan_only" | "block"
    QVector<WfpPortRange> ports;
};

class PortServiceManager : public QObject, public IocService
{
    Q_OBJECT

public:
    explicit PortServiceManager(const QString &filePath = QString(), QObject *parent = nullptr);
    ~PortServiceManager() override = default;
    CLASS_DELETE_COPY_MOVE(PortServiceManager)

    void setUp() override;
    void tearDown() override;

    QString filePath() const { return m_filePath; }

    QVector<PortServiceRule> rules() const;
    QVector<WfpPortServiceRule> compiledActiveRules() const;

    bool upsertRule(const PortServiceRule &rule, QString &errorOut);
    bool toggleRule(const QString &id, bool enabled, const QString &action, QString &errorOut);
    bool deleteRule(const QString &id, QString &errorOut);

    // Log noise port filter (e.g. NetBIOS 137-139, SSDP 1900, mDNS 5353, LLMNR 5355)
    bool noiseIgnoreEnabled() const;
    QString noisePortsSpec() const;
    bool setNoiseFilter(bool enabled, const QString &portsSpec, QString &errorOut);
    bool isNoisePort(quint16 port) const;

    // Pure helpers (unit-testable)
    static QVector<WfpPortRange> parsePortSpecs(const QString &spec, bool *allValid = nullptr);
    static bool isValidAction(const QString &action);
    static bool isValidProtocol(const QString &proto);
    static bool isValidDirection(const QString &dir);
    static QVector<PortServiceRule> builtinPresets();

    QJsonObject exportConfigJson() const;
    bool importConfigJson(const QJsonObject &obj, QString &errorOut);

signals:
    void rulesChanged();
    void noiseFilterChanged();

private:
    void ensureBuiltinPresetsLocked();
    bool loadFromDisk();
    bool saveToDiskLocked() const;
    void rebuildNoiseRangesLocked();

private:
    QString m_filePath;
    mutable QMutex m_mutex;

    QVector<PortServiceRule> m_rules;

    bool m_noiseIgnoreEnabled = true;
    QString m_noisePortsSpec = QStringLiteral("137-139, 1900, 5353, 5355");
    QVector<WfpPortRange> m_noiseRanges;
};

#endif // PORTSERVICEMANAGER_H
