#include "wfpbackend.h"

#include <QCoreApplication>
#include <QLoggingCategory>
#include <QMetaObject>

#include <cstring>

#include <engine/security/securitymanager.h>
#include <util/dateutil.h>
#include <util/fileutil.h>
#include <util/ioc/ioccontainer.h>

namespace {

const QLoggingCategory LC("engine.wfp.backend");

QString makeAppOverrideKey(const QString &exePath, const QString &serviceName)
{
    if (!serviceName.isEmpty())
        return QStringLiteral("svc:") + serviceName.toLower();

    if (!exePath.isEmpty())
        return QStringLiteral("exe:") + FileUtil::toNativeSeparators(exePath).toLower();

    return {};
}

}

WfpBackend::~WfpBackend()
{
    close();
}

bool WfpBackend::open()
{
    m_session.setTamperCallback([this](const QString &detail) {
        qCWarning(LC) << "WFP tamper detected:" << detail;
        if (auto *app = QCoreApplication::instance()) {
            QMetaObject::invokeMethod(
                    app,
                    [this, detail] {
                        auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr;
                        if (!sm || sm->isTamperProtectionEnabled()) {
                            syncAll();
                            if (sm) {
                                sm->noteWfpTamperHealed(detail);
                            }
                        }
                    },
                    Qt::QueuedConnection);
        }
    });

    const bool ok = m_session.open(/*bootFilter=*/false);
    if (ok) {
        if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
            sm->noteWfpTamperGuardActive(m_session.isTamperGuardActive());
        }
    }
    return ok;
}

void WfpBackend::close()
{
    m_session.setTamperCallback({});
    m_session.close();

    if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
        sm->noteWfpTamperGuardActive(false);
    }

    QMutexLocker locker(&m_stateMutex);
    m_tempAllows.clear();
    m_dynamicApps.clear();
    m_removedAppKeys.clear();
}

int WfpBackend::verifyIntegrityAndHeal()
{
    if (!m_session.isOpen())
        return 0;

    const int missing = m_session.verifyActiveFiltersIntegrity();
    if (missing > 0) {
        syncAll();
        if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
            sm->noteWfpTamperHealed(
                    QStringLiteral("Watchdog restored %1 externally deleted WFP filter(s)")
                            .arg(missing));
        }
    }
    return missing;
}

bool WfpBackend::syncAll()
{
    QMutexLocker locker(&m_stateMutex);
    return syncAllLocked();
}

WfpCompileInput WfpBackend::buildCompileInputLocked(qint64 nowUnixTime) const
{
    WfpCompileInput input;
    input.drvConfIo = m_confBuf.isEmpty() ? nullptr : m_confBuf.constData();
    input.drvZones = m_zonesBuf.isEmpty() ? nullptr : m_zonesBuf.constData();
    input.drvRules = m_rulesBuf.isEmpty() ? nullptr : m_rulesBuf.constData();
    input.drvGroups = m_groupsBuf.isEmpty() ? nullptr : m_groupsBuf.constData();
    input.hostIpTable = &m_hostIpTable;
    input.nowUnixTime = nowUnixTime;
    input.fortServiceExePath = FileUtil::toNativeSeparators(FileUtil::nativeAppFilePath());
    input.tempAllows = m_tempAllows;
    input.dynamicApps = m_dynamicApps;
    input.removedAppKeys = m_removedAppKeys;
    input.domainAllowIp4 = m_domainAllowIp4;
    input.domainAllowIp6 = m_domainAllowIp6;
    input.domainBlockIp4 = m_domainBlockIp4;
    input.domainBlockIp6 = m_domainBlockIp6;
    input.portServiceRules = m_portServiceRules;
    input.trustedLanIp4 = m_trustedLanIp4;
    input.trustedLanIp6 = m_trustedLanIp6;
    input.publicBlockInbound = m_publicBlockInbound;
    return input;
}

bool WfpBackend::syncAllLocked()
{
    if (!m_session.isOpen() || m_confBuf.isEmpty())
        return true;

    const auto *confIo = reinterpret_cast<PCFORT_CONF_IO>(m_confBuf.constData());
    m_session.setBootFilter(confIo->conf.flags.boot_filter != 0);

    const qint64 now = DateUtil::getUnixTime();
    const WfpCompileInput input = buildCompileInputLocked(now);
    const QVector<WfpFilterSpec> specs = WfpRuleCompiler::compile(input);

    return m_session.applySpecs(specs);
}

bool WfpBackend::updateConf(const QByteArray &buf, bool onlyFlags)
{
    QMutexLocker locker(&m_stateMutex);

    if (onlyFlags) {
        if (buf.size() < int(sizeof(FORT_CONF_FLAGS)) || m_confBuf.size() < int(sizeof(FORT_CONF_IO)))
            return false;

        auto *confIo = reinterpret_cast<PFORT_CONF_IO>(m_confBuf.data());
        std::memcpy(&confIo->conf.flags, buf.constData(), sizeof(FORT_CONF_FLAGS));
    } else {
        if (!DriverCommon::confIoValid(buf.constData(), quint32(buf.size())))
            return false;

        m_confBuf = buf;
        m_removedAppKeys.clear();
        m_dynamicApps.removeIf([](const WfpDynamicApp &d) { return d.processId == 0; });
    }

    return syncAllLocked();
}

bool WfpBackend::updateApp(const QByteArray &buf, bool remove)
{
    if (!DriverCommon::confAppEntryValid(buf.constData(), quint32(buf.size())))
        return false;

    const auto *entry = reinterpret_cast<PCFORT_APP_ENTRY>(buf.constData());
    const QString rawPath =
            QString::fromWCharArray(entry->path, int(entry->path_len / sizeof(WCHAR)));

    QString exePath;
    QString serviceName;
    if (!FileUtil::isSvcHostService(rawPath, serviceName)) {
        if (FileUtil::isSystemApp(rawPath)) {
            exePath = QStringLiteral("System");
        } else {
            exePath = FileUtil::toNativeSeparators(FileUtil::kernelPathToPath(rawPath));
        }
    }

    const QString key = makeAppOverrideKey(exePath, serviceName);
    if (key.isEmpty())
        return false;

    QMutexLocker locker(&m_stateMutex);

    // Update or remove dynamic override for immediate single-app response
    for (auto it = m_dynamicApps.begin(); it != m_dynamicApps.end();) {
        if (it->processId == 0 && makeAppOverrideKey(it->exePath, it->serviceName) == key) {
            it = m_dynamicApps.erase(it);
        } else {
            ++it;
        }
    }

    if (remove) {
        m_removedAppKeys.insert(key);
    } else {
        m_removedAppKeys.remove(key);

        WfpDynamicApp dyn;
        dyn.processId = 0;
        dyn.exePath = exePath;
        dyn.serviceName = serviceName;
        dyn.appData = entry->app_data;
        if (entry->rule_size > 0) {
            const char *rulePtr = buf.constData() + FORT_CONF_APP_ENTRY_RULE_OFF(entry->path_len);
            dyn.ruleData = QByteArray(rulePtr, int(entry->rule_size));
        }
        m_dynamicApps.append(std::move(dyn));
    }

    return syncAllLocked();
}

bool WfpBackend::updateZones(const QByteArray &buf, bool onlyFlags)
{
    QMutexLocker locker(&m_stateMutex);

    if (onlyFlags) {
        if (buf.size() < int(sizeof(FORT_CONF_ZONE_FLAG))
                || m_zonesBuf.size() < int(FORT_CONF_ZONES_DATA_OFF))
            return false;

        const auto *zf = reinterpret_cast<PCFORT_CONF_ZONE_FLAG>(buf.constData());
        auto *zones = reinterpret_cast<PFORT_CONF_ZONES>(m_zonesBuf.data());
        const quint32 bit = 1u << (zf->zone_id - 1);
        if (zf->enabled) {
            zones->enabled_mask |= bit;
        } else {
            zones->enabled_mask &= ~bit;
        }
    } else {
        if (!DriverCommon::confZonesValid(buf.constData(), quint32(buf.size())))
            return false;

        m_zonesBuf = buf;
        const auto *zones = reinterpret_cast<PCFORT_CONF_ZONES>(m_zonesBuf.constData());
        m_hostIpTable.setValidZonesMask(zones->mask);
    }

    return syncAllLocked();
}

bool WfpBackend::updateHostIps(const QByteArray &buf)
{
    const qint64 now = DateUtil::getUnixTime();
    if (!m_hostIpTable.addFromBuffer(buf, now))
        return false;

    QMutexLocker locker(&m_stateMutex);
    return syncAllLocked();
}

bool WfpBackend::updateRules(const QByteArray &buf, bool onlyFlags)
{
    QMutexLocker locker(&m_stateMutex);

    if (onlyFlags) {
        if (buf.size() < int(sizeof(FORT_CONF_RULE_FLAG))
                || m_rulesBuf.size() < int(FORT_CONF_RULES_DATA_OFF))
            return false;

        const auto *rf = reinterpret_cast<PCFORT_CONF_RULE_FLAG>(buf.constData());
        const auto *rules = reinterpret_cast<PCFORT_CONF_RULES>(m_rulesBuf.constData());
        const FORT_CONF_RULES_RT rt = fort_conf_rules_rt_make(rules, nullptr, 0);
        if (fort_conf_rules_rt_rule_exists(&rt, rf->rule_id)) {
            PFORT_CONF_RULE rule = fort_conf_rules_rt_rule(&rt, rf->rule_id);
            rule->enabled = rf->enabled ? 1 : 0;
        }
    } else {
        if (!DriverCommon::confRulesValid(buf.constData(), quint32(buf.size())))
            return false;

        m_rulesBuf = buf;
    }

    return syncAllLocked();
}

bool WfpBackend::updateGroups(const QByteArray &buf, bool onlyFlags)
{
    QMutexLocker locker(&m_stateMutex);

    if (onlyFlags) {
        if (buf.size() < int(sizeof(FORT_CONF_GROUP_FLAGS))
                || m_groupsBuf.size() < int(sizeof(FORT_CONF_GROUPS)))
            return false;

        const auto *gf = reinterpret_cast<PCFORT_CONF_GROUP_FLAGS>(buf.constData());
        auto *groups = reinterpret_cast<PFORT_CONF_GROUPS>(m_groupsBuf.data());
        groups->enabled_mask = gf->enabled_mask;
    } else {
        if (buf.size() < int(sizeof(FORT_CONF_GROUPS)))
            return false;

        m_groupsBuf = buf;
    }

    return syncAllLocked();
}

bool WfpBackend::updatePeriods(const QByteArray &buf)
{
    if (buf.size() < int(sizeof(FORT_CONF_PERIODS)))
        return false;

    QMutexLocker locker(&m_stateMutex);
    if (m_confBuf.size() < int(sizeof(FORT_CONF_IO)))
        return true;

    auto *confIo = reinterpret_cast<PFORT_CONF_IO>(m_confBuf.data());
    std::memcpy(&confIo->periods, buf.constData(), sizeof(FORT_CONF_PERIODS));

    return syncAllLocked();
}

bool WfpBackend::updateServices(const QByteArray &buf)
{
    QMutexLocker locker(&m_stateMutex);
    m_servicesBuf = buf;
    return true;
}

bool WfpBackend::addTempAllow(const WfpTempAllow &allow)
{
    QMutexLocker locker(&m_stateMutex);
    m_tempAllows.append(allow);
    return syncAllLocked();
}

bool WfpBackend::removeTempAllowsForProcess(quint32 processId)
{
    QMutexLocker locker(&m_stateMutex);
    const qsizetype before = m_tempAllows.size();
    m_tempAllows.removeIf([processId](const WfpTempAllow &a) { return a.processId == processId; });
    if (m_tempAllows.size() == before)
        return true;

    return syncAllLocked();
}

bool WfpBackend::removeTempAllowsForFlowIds(const QVector<quint64> &flowIds)
{
    if (flowIds.isEmpty())
        return true;

    QMutexLocker locker(&m_stateMutex);
    const qsizetype before = m_tempAllows.size();
    m_tempAllows.removeIf(
            [&flowIds](const WfpTempAllow &a) { return !a.isProcessOnly && flowIds.contains(a.flowId); });
    if (m_tempAllows.size() == before)
        return true;

    return syncAllLocked();
}

bool WfpBackend::updateDomainIps(const QVector<WfpIp4Range> &allow4,
        const QVector<WfpIp6Range> &allow6, const QVector<WfpIp4Range> &block4,
        const QVector<WfpIp6Range> &block6)
{
    QMutexLocker locker(&m_stateMutex);
    m_domainAllowIp4 = allow4;
    m_domainAllowIp6 = allow6;
    m_domainBlockIp4 = block4;
    m_domainBlockIp6 = block6;
    return syncAllLocked();
}

bool WfpBackend::updateNetworkPolicies(const QVector<WfpPortServiceRule> &portRules,
        const QVector<WfpIp4Range> &trustedLan4, const QVector<WfpIp6Range> &trustedLan6,
        bool publicBlockInbound)
{
    QMutexLocker locker(&m_stateMutex);
    m_portServiceRules = portRules;
    m_trustedLanIp4 = trustedLan4;
    m_trustedLanIp6 = trustedLan6;
    m_publicBlockInbound = publicBlockInbound;
    return syncAllLocked();
}

bool WfpBackend::addDynamicApp(const WfpDynamicApp &dynApp)
{
    QMutexLocker locker(&m_stateMutex);
    const QString key = makeAppOverrideKey(dynApp.exePath, dynApp.serviceName);
    for (WfpDynamicApp &existing : m_dynamicApps) {
        if (existing.processId == dynApp.processId
                && makeAppOverrideKey(existing.exePath, existing.serviceName) == key) {
            if (std::memcmp(&existing.appData, &dynApp.appData, sizeof(FORT_APP_DATA)) == 0
                    && existing.ruleData == dynApp.ruleData) {
                return true;
            }
            existing = dynApp;
            return syncAllLocked();
        }
    }
    m_dynamicApps.append(dynApp);
    return syncAllLocked();
}

bool WfpBackend::removeDynamicAppsForProcess(quint32 processId)
{
    QMutexLocker locker(&m_stateMutex);
    const qsizetype before = m_dynamicApps.size();
    m_dynamicApps.removeIf([processId](const WfpDynamicApp &d) { return d.processId == processId; });
    if (m_dynamicApps.size() == before)
        return true;

    return syncAllLocked();
}

void WfpBackend::purgeExpired()
{
    const qint64 now = DateUtil::getUnixTime();
    m_hostIpTable.purgeExpired(now);

    QMutexLocker locker(&m_stateMutex);
    const qsizetype before = m_tempAllows.size();
    m_tempAllows.removeIf(
            [now](const WfpTempAllow &a) { return a.expireAt != 0 && a.expireAt <= now; });
    if (m_tempAllows.size() != before) {
        syncAllLocked();
    }
}

bool WfpBackend::findMetaByFilterId(quint64 filterId, WfpFilterMeta &outMeta) const
{
    return m_session.findMetaByFilterId(filterId, outMeta);
}

bool WfpBackend::findAppForPath(const QString &appPath, FORT_CONF_APP_FIND_RESULT &outApp) const
{
    QMutexLocker locker(&m_stateMutex);
    if (m_confBuf.size() < int(sizeof(FORT_CONF_IO)))
        return false;

    const char *drvConf = m_confBuf.constData() + DriverCommon::confIoConfOff();
    outApp = DriverCommon::confAppFind(drvConf, appPath);
    return outApp.data.flags.found != 0;
}

DriverCommon::ConnFilterResult WfpBackend::evaluateConn(
        PFORT_CONF_META_CONN conn, const QString &appPath) const
{
    QMutexLocker locker(&m_stateMutex);
    if (m_confBuf.size() < int(sizeof(FORT_CONF_IO)))
        return DriverCommon::ConnFilterAllowed;

    const qint64 now = DateUtil::getUnixTime();
    QVector<quint64> hostNameIds;
    if (conn->isIPv6) {
        conn->host_zones_mask = m_hostIpTable.hostZonesMaskForIp6(conn->remote_ip.v6, now);
        hostNameIds = m_hostIpTable.hostNameIdsForIp6(conn->remote_ip.v6, now);
    } else {
        conn->host_zones_mask = m_hostIpTable.hostZonesMaskForIp4(conn->remote_ip.v4, now);
        hostNameIds = m_hostIpTable.hostNameIdsForIp4(conn->remote_ip.v4, now);
    }

    const DriverCommon::ConnFilterConf cf = {
        .drvConfIo = m_confBuf.constData(),
        .drvZones = m_zonesBuf.isEmpty() ? nullptr : m_zonesBuf.constData(),
        .drvRules = m_rulesBuf.isEmpty() ? nullptr : m_rulesBuf.constData(),
        .drvGroups = m_groupsBuf.isEmpty() ? nullptr : m_groupsBuf.constData(),
        .hostNameIds = hostNameIds.isEmpty() ? nullptr : &hostNameIds,
    };

    const char *drvConf = m_confBuf.constData() + DriverCommon::confIoConfOff();
    const FORT_CONF_APP_FIND_RESULT app = DriverCommon::confAppFind(drvConf, appPath);

    return DriverCommon::confConnFilter(cf, conn, app);
}
