#ifndef ZEROWALL_PLATFORM_IFIREWALLENGINE_H
#define ZEROWALL_PLATFORM_IFIREWALLENGINE_H

#include <QByteArray>
#include <QString>
#include <QVector>

#include <common/fortconf.h>
#include <driver/drivercommon.h>
#include <engine/ifirewallbackend.h>
#include <engine/wfp/wfpfilterspec.h>
#include <engine/wfp/wfprulecompiler.h>

// Primary OS-level firewall engine abstraction.
// Windows: user-mode WFP Management API (WfpBackend).
// Future macOS: NEFilterDataProvider + pf tables.
// Future Linux: nftables + eBPF / NFQUEUE.
class IFirewallEngine : public IFirewallBackend
{
public:
    ~IFirewallEngine() override = default;

    virtual bool isTamperGuardActive() const { return false; }
    virtual int verifyIntegrityAndHeal() { return 0; }

    // Opaque OS-specific handle (e.g. Windows WFP HANDLE) for native telemetry hooks.
    virtual void *nativeEngineHandle() const { return nullptr; }

    virtual bool updateConf(const QByteArray &buf, bool onlyFlags) = 0;
    virtual bool updateApp(const QByteArray &buf, bool remove) = 0;
    virtual bool updateZones(const QByteArray &buf, bool onlyFlags) = 0;
    virtual bool updateHostIps(const QByteArray &buf) = 0;
    virtual bool updateRules(const QByteArray &buf, bool onlyFlags) = 0;
    virtual bool updateGroups(const QByteArray &buf, bool onlyFlags) = 0;
    virtual bool updatePeriods(const QByteArray &buf) = 0;
    virtual bool updateServices(const QByteArray &buf) = 0;

    virtual bool addTempAllow(const WfpTempAllow &allow) = 0;
    virtual bool removeTempAllowsForProcess(quint32 processId) = 0;
    virtual bool removeTempAllowsForFlowIds(const QVector<quint64> &flowIds) = 0;

    virtual bool addDynamicApp(const WfpDynamicApp &dynApp) = 0;
    virtual bool removeDynamicAppsForProcess(quint32 processId) = 0;

    virtual bool updateDomainIps(const QVector<WfpIp4Range> &allow4,
            const QVector<WfpIp6Range> &allow6, const QVector<WfpIp4Range> &block4,
            const QVector<WfpIp6Range> &block6) = 0;

    virtual bool updateNetworkPolicies(const QVector<WfpPortServiceRule> &portRules,
            const QVector<WfpIp4Range> &trustedLan4, const QVector<WfpIp6Range> &trustedLan6,
            bool publicBlockInbound) = 0;

    virtual void purgeExpired() = 0;

    virtual bool findMetaByFilterId(quint64 filterId, WfpFilterMeta &outMeta) const = 0;

    virtual DriverCommon::ConnFilterResult evaluateConn(
            PFORT_CONF_META_CONN conn, const QString &appPath) const = 0;

    virtual bool findAppForPath(const QString &appPath, FORT_CONF_APP_FIND_RESULT &outApp) const = 0;

    virtual const QByteArray &confBuffer() const = 0;
    virtual const QByteArray &zonesBuffer() const = 0;
    virtual const QByteArray &rulesBuffer() const = 0;
    virtual const QByteArray &groupsBuffer() const = 0;
};

// Optional secondary system firewall synchronization (e.g. Windows Defender Firewall).
class ISecondaryFirewallSync : public IFirewallBackend
{
public:
    ~ISecondaryFirewallSync() override = default;

    virtual bool updateConf(const QByteArray &confBuf) = 0;
};

// Platform-neutral per-process bandwidth throttling / QoS policy abstraction.
class IQosPolicyEngine
{
public:
    virtual ~IQosPolicyEngine() = default;

    virtual QString backendName() const = 0;
    virtual bool updateConf(const QByteArray &confBuf) = 0;
    virtual bool updateSpeedLimits(const QByteArray &buf, bool onlyFlags) = 0;
    virtual bool syncPolicies() = 0;
    virtual void clearAllPolicies() = 0;
    virtual int activePolicyCount() const = 0;
};

#endif // ZEROWALL_PLATFORM_IFIREWALLENGINE_H
