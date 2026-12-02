#ifndef WFPBACKEND_H
#define WFPBACKEND_H

#include <QByteArray>
#include <QMutex>
#include <QSet>
#include <QString>
#include <QVector>

#include <common/fortconf.h>
#include <driver/drivercommon.h>
#include <engine/ifirewallbackend.h>

#include "hostiptable.h"
#include "wfprulecompiler.h"
#include "wfpsession.h"

class WfpBackend : public IFirewallBackend
{
public:
    WfpBackend() = default;
    ~WfpBackend() override;

    QString name() const override { return QStringLiteral("WFP"); }

    bool isOpen() const override { return m_session.isOpen(); }
    quint32 errorCode() const override { return m_session.lastError(); }
    bool isTamperGuardActive() const { return m_session.isTamperGuardActive(); }

    void *engineHandle() const { return m_session.engineHandle(); }

    bool open() override;
    void close() override;
    bool syncAll() override;
    int verifyIntegrityAndHeal();

    bool updateConf(const QByteArray &buf, bool onlyFlags);
    bool updateApp(const QByteArray &buf, bool remove);
    bool updateZones(const QByteArray &buf, bool onlyFlags);
    bool updateHostIps(const QByteArray &buf);
    bool updateRules(const QByteArray &buf, bool onlyFlags);
    bool updateGroups(const QByteArray &buf, bool onlyFlags);
    bool updatePeriods(const QByteArray &buf);
    bool updateServices(const QByteArray &buf);

    bool addTempAllow(const WfpTempAllow &allow);
    bool removeTempAllowsForProcess(quint32 processId);
    bool removeTempAllowsForFlowIds(const QVector<quint64> &flowIds);

    bool addDynamicApp(const WfpDynamicApp &dynApp);
    bool removeDynamicAppsForProcess(quint32 processId);

    bool updateDomainIps(const QVector<WfpIp4Range> &allow4, const QVector<WfpIp6Range> &allow6,
            const QVector<WfpIp4Range> &block4, const QVector<WfpIp6Range> &block6);

    bool updateNetworkPolicies(const QVector<WfpPortServiceRule> &portRules,
            const QVector<WfpIp4Range> &trustedLan4, const QVector<WfpIp6Range> &trustedLan6,
            bool publicBlockInbound);

    void purgeExpired();

    bool findMetaByFilterId(quint64 filterId, WfpFilterMeta &outMeta) const;

    // Evaluates a connection against the live compiled buffers using the shared C evaluator
    DriverCommon::ConnFilterResult evaluateConn(
            PFORT_CONF_META_CONN conn, const QString &appPath) const;

    bool findAppForPath(const QString &appPath, FORT_CONF_APP_FIND_RESULT &outApp) const;

    const QByteArray &confBuffer() const { return m_confBuf; }
    const QByteArray &zonesBuffer() const { return m_zonesBuf; }
    const QByteArray &rulesBuffer() const { return m_rulesBuf; }
    const QByteArray &groupsBuffer() const { return m_groupsBuf; }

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
