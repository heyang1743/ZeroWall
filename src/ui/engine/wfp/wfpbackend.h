#ifndef WFPBACKEND_H
#define WFPBACKEND_H

#include <QByteArray>
#include <QMutex>
#include <QSet>
#include <QString>
#include <QVector>

#include <common/fortconf.h>
#include <driver/drivercommon.h>
#include <platform/ifirewallengine.h>

#include "hostiptable.h"
#include "wfprulecompiler.h"
#include "wfpsession.h"

class WfpBackend : public IFirewallEngine
{
public:
    WfpBackend() = default;
    ~WfpBackend() override;

    QString name() const override { return QStringLiteral("WFP"); }

    bool isOpen() const override { return m_session.isOpen(); }
    quint32 errorCode() const override { return m_session.lastError(); }
    bool isTamperGuardActive() const override { return m_session.isTamperGuardActive(); }

    void *engineHandle() const { return m_session.engineHandle(); }
    void *nativeEngineHandle() const override { return m_session.engineHandle(); }

    bool open() override;
    void close() override;
    bool syncAll() override;
    int verifyIntegrityAndHeal() override;

    bool updateConf(const QByteArray &buf, bool onlyFlags) override;
    bool updateApp(const QByteArray &buf, bool remove) override;
    bool updateZones(const QByteArray &buf, bool onlyFlags) override;
    bool updateHostIps(const QByteArray &buf) override;
    bool updateRules(const QByteArray &buf, bool onlyFlags) override;
    bool updateGroups(const QByteArray &buf, bool onlyFlags) override;
    bool updatePeriods(const QByteArray &buf) override;
    bool updateServices(const QByteArray &buf) override;

    bool addTempAllow(const WfpTempAllow &allow) override;
    bool removeTempAllowsForProcess(quint32 processId) override;
    bool removeTempAllowsForFlowIds(const QVector<quint64> &flowIds) override;

    bool addDynamicApp(const WfpDynamicApp &dynApp) override;
    bool removeDynamicAppsForProcess(quint32 processId) override;

    bool updateDomainIps(const QVector<WfpIp4Range> &allow4, const QVector<WfpIp6Range> &allow6,
            const QVector<WfpIp4Range> &block4, const QVector<WfpIp6Range> &block6) override;

    bool updateNetworkPolicies(const QVector<WfpPortServiceRule> &portRules,
            const QVector<WfpIp4Range> &trustedLan4, const QVector<WfpIp6Range> &trustedLan6,
            bool publicBlockInbound) override;

    void purgeExpired() override;

    bool findMetaByFilterId(quint64 filterId, WfpFilterMeta &outMeta) const override;

    // Evaluates a connection against the live compiled buffers using the shared C evaluator
    DriverCommon::ConnFilterResult evaluateConn(
            PFORT_CONF_META_CONN conn, const QString &appPath) const override;

    bool findAppForPath(const QString &appPath, FORT_CONF_APP_FIND_RESULT &outApp) const override;

    const QByteArray &confBuffer() const override { return m_confBuf; }
    const QByteArray &zonesBuffer() const override { return m_zonesBuf; }
    const QByteArray &rulesBuffer() const override { return m_rulesBuf; }
    const QByteArray &groupsBuffer() const override { return m_groupsBuf; }

private:
    bool syncAllLocked();
    WfpCompileInput buildCompileInputLocked(qint64 nowUnixTime) const;

private:
    mutable QMutex m_stateMutex;

    QByteArray m_confBuf;
    QByteArray m_zonesBuf;
    QByteArray m_rulesBuf;
    QByteArray m_groupsBuf;
    QByteArray m_servicesBuf;

    HostIpTable m_hostIpTable;
    QVector<WfpTempAllow> m_tempAllows;
    QVector<WfpDynamicApp> m_dynamicApps;
    QSet<QString> m_removedAppKeys;

    QVector<WfpIp4Range> m_domainAllowIp4;
    QVector<WfpIp6Range> m_domainAllowIp6;
    QVector<WfpIp4Range> m_domainBlockIp4;
    QVector<WfpIp6Range> m_domainBlockIp6;

    QVector<WfpPortServiceRule> m_portServiceRules;
    QVector<WfpIp4Range> m_trustedLanIp4;
    QVector<WfpIp6Range> m_trustedLanIp6;
    bool m_publicBlockInbound = false;

    WfpSession m_session;
};

#endif // WFPBACKEND_H
