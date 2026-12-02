#ifndef WFPRULECOMPILER_H
#define WFPRULECOMPILER_H

#include <QByteArray>
#include <QSet>
#include <QString>
#include <QVector>

#include <common/common_types.h>
#include <common/fortconf.h>
#include <engine/network/portservicemanager.h>

#include "hostiptable.h"
#include "wfpfilterspec.h"

struct WfpTempAllow
{
    bool isProcessOnly : 1 = false;
    bool inbound : 1 = false;
    bool isIPv6 : 1 = false;

    quint8 ipProto = 0;
    quint16 remotePort = 0;

    quint32 processId = 0;
    quint64 flowId = 0;
    qint64 expireAt = 0; // 0 = until process exit

    ip_addr_t remoteIp = {};
    QString appPath;
};

struct WfpDynamicApp
{
    quint32 processId = 0;
    QString exePath;
    QString serviceName;
    FORT_APP_DATA appData = {};
    QByteArray ruleData;
};

struct WfpCompileInput
{
    const void *drvConfIo = nullptr;
    const void *drvZones = nullptr;
    const void *drvRules = nullptr;
    const void *drvGroups = nullptr;

    const HostIpTable *hostIpTable = nullptr;
    qint64 nowUnixTime = 0;

    QString fortServiceExePath;

    QVector<WfpTempAllow> tempAllows;
    QVector<WfpDynamicApp> dynamicApps;
    QSet<QString> removedAppKeys;

    QVector<WfpIp4Range> domainAllowIp4;
    QVector<WfpIp6Range> domainAllowIp6;
    QVector<WfpIp4Range> domainBlockIp4;
    QVector<WfpIp6Range> domainBlockIp6;

    QVector<WfpPortServiceRule> portServiceRules;
    QVector<WfpIp4Range> trustedLanIp4;
    QVector<WfpIp6Range> trustedLanIp6;
    bool publicBlockInbound = false;
};

class WfpRuleCompiler
{
public:
    static constexpr int MaxIpsPerFilter = 256;

    static QVector<WfpFilterSpec> compile(const WfpCompileInput &input);

    static void extractAddrList(
            PCFORT_CONF_ADDR_LIST addrList, QVector<WfpIp4Range> &ip4s, QVector<WfpIp6Range> &ip6s);

    static void extractZonesIps(PCFORT_CONF_ZONES zones, const HostIpTable *hostIpTable,
            quint32 zonesMask, qint64 nowUnixTime, QVector<WfpIp4Range> &ip4s,
            QVector<WfpIp6Range> &ip6s);
};

#endif // WFPRULECOMPILER_H
