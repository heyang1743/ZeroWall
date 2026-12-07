#ifndef QOSPOLICYMANAGER_H
#define QOSPOLICYMANAGER_H

#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QString>
#include <QVector>

#include <platform/ifirewallengine.h>

struct QosPolicySpec
{
    quint8 limitId = 0;
    quint32 appId = 0;
    quint64 bitsPerSecond = 0;
    QString name;
    QString appPath;

    bool operator==(const QosPolicySpec &o) const = default;
};

class QosPolicyManager : public IQosPolicyEngine
{
public:
    static constexpr const char *PolicyNamePrefix = "ZeroWall_";

    QosPolicyManager() = default;
    ~QosPolicyManager() override;

    QosPolicyManager(const QosPolicyManager &) = delete;
    QosPolicyManager &operator=(const QosPolicyManager &) = delete;

    QString backendName() const override { return QStringLiteral("Windows Policy-based QoS (WMI)"); }

    bool updateConf(const QByteArray &confBuf) override;
    bool updateSpeedLimits(const QByteArray &buf, bool onlyFlags) override;

    bool syncPolicies() override;
    void clearAllPolicies() override;

    int activePolicyCount() const override;

    // Pure testable mapper: computes active outbound QoS policies from binary conf buffers
    static QVector<QosPolicySpec> computeDesiredPolicies(
            const QByteArray &confBuf, const QByteArray &speedLimitsBuf);

private:
    bool applyPoliciesWmi(const QVector<QosPolicySpec> &desired);

private:
    mutable QMutex m_mutex;
    QByteArray m_confBuf;
    QByteArray m_speedLimitsBuf;
    QHash<QString, QosPolicySpec> m_activePolicies;
};

#endif // QOSPOLICYMANAGER_H
