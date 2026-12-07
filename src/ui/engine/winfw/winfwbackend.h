#ifndef WINFWBACKEND_H
#define WINFWBACKEND_H

#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QString>
#include <QVector>

#include <platform/ifirewallengine.h>

struct WinFwRuleSpec
{
    bool inbound : 1 = false;
    bool block : 1 = true;

    QString name;
    QString appPath;

    bool operator==(const WinFwRuleSpec &o) const = default;
};

class WinFwBackend : public ISecondaryFirewallSync
{
public:
    static constexpr const char *RuleGroupName = "ZeroWall";
    static constexpr const char *RuleNamePrefix = "ZeroWall_";

    WinFwBackend() = default;
    ~WinFwBackend() override;

    QString name() const override { return QStringLiteral("Windows Defender Firewall"); }

    bool isOpen() const override { return m_enabled; }
    quint32 errorCode() const override { return m_lastError; }

    bool open() override;
    void close() override;
    bool syncAll() override;

    bool updateConf(const QByteArray &confBuf) override;

    // Removes all rules in wf.msc belonging strictly to Grouping == "ZeroWall"
    static bool clearAllFortRules();

    // Pure testable mapper: maps ZeroWall binary conf into Windows Defender Firewall rule specs
    static QVector<WinFwRuleSpec> mapRulesFromConf(const QByteArray &confBuf);

private:
    bool syncRulesLocked();

private:
    bool m_enabled = false;
    quint32 m_lastError = 0;

    mutable QMutex m_mutex;
    QByteArray m_confBuf;
    QHash<QString, WinFwRuleSpec> m_syncedRules;
};

#endif // WINFWBACKEND_H
