#ifndef QOSPOLICYMANAGER_H
#define QOSPOLICYMANAGER_H

#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QString>
#include <QVector>

struct QosPolicySpec
{
    quint8 limitId = 0;
    quint32 appId = 0;
    quint64 bitsPerSecond = 0;
    QString name;
    QString appPath;

    bool operator==(const QosPolicySpec &o) const = default;
};

class QosPolicyManager
{
public:
    static constexpr const char *PolicyNamePrefix = "ZeroWall_";

    QosPolicyManager() = default;
    ~QosPolicyManager();

    QosPolicyManager(const QosPolicyManager &) = delete;
    QosPolicyManager &operator=(const QosPolicyManager &) = delete;

    bool updateConf(const QByteArray &confBuf);
    bool updateSpeedLimits(const QByteArray &buf, bool onlyFlags);

    bool syncPolicies();
    void clearAllPolicies();

    int activePolicyCount() const;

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
