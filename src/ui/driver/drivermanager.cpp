#include "drivermanager.h"

#include <QLoggingCategory>

#include <driver/drivercommon.h>
#include <engine/network/networkprofilemanager.h>
#include <engine/network/portservicemanager.h>
#include <platform/ifirewallengine.h>
#include <platform/itelemetryprovider.h>
#include <platform/platformfactory.h>
#include <util/dateutil.h>
#include <util/fileutil.h>
#include <util/ioc/ioccontainer.h>
#include <util/osutil.h>
#include <util/processinfo.h>

namespace {

const QLoggingCategory LC("engine.manager");

inline constexpr int PurgeIntervalMs = 30 * 1000;

}

DriverManager::DriverManager(QObject *parent, bool useEngine) :
    DriverManager(PlatformFactory::createFirewallEngine(),
            PlatformFactory::createSecondaryFirewallSync(),
            PlatformFactory::createQosPolicyEngine(), nullptr, parent)
{
    m_useEngine = useEngine;
    if (useEngine && m_firewallEngine) {
        m_telemetry = PlatformFactory::createTelemetryProvider(m_firewallEngine.get(), this);
    }
}

DriverManager::DriverManager(std::unique_ptr<IFirewallEngine> firewallEngine,
        std::unique_ptr<ISecondaryFirewallSync> secondaryFirewall,
        std::unique_ptr<IQosPolicyEngine> qosEngine,
        std::unique_ptr<ITelemetryProvider> telemetryProvider, QObject *parent) :
    QObject(parent),
    m_useEngine(firewallEngine != nullptr),
    m_firewallEngine(std::move(firewallEngine)),
    m_secondaryFirewall(std::move(secondaryFirewall)),
    m_qosEngine(std::move(qosEngine)),
    m_telemetry(std::move(telemetryProvider))
{
    m_purgeTimer.setInterval(PurgeIntervalMs);
    connect(&m_purgeTimer, &QTimer::timeout, this, [this] {
        if (m_isOpened && m_firewallEngine) {
            m_firewallEngine->purgeExpired();
        }
    });
}

DriverManager::~DriverManager()
{
    closeDevice();
}

QString DriverManager::errorMessage() const
{
    return (errorCode() == 0) ? QString() : OsUtil::errorMessage(errorCode());
}

void DriverManager::setErrorCode(quint32 v)
{
    if (m_errorCode != v) {
        m_errorCode = v;
        emit errorCodeChanged();
    }
}

void DriverManager::setOpened(bool opened)
{
    if (m_isOpened != opened) {
        m_isOpened = opened;
        emit isDeviceOpenedChanged();
    }
}

void DriverManager::updateBackendError(bool ok)
{
    setErrorCode((ok || !m_firewallEngine) ? 0 : m_firewallEngine->errorCode());
}

bool DriverManager::isDeviceError() const
{
    return errorCode() != 0 && errorCode() != DriverCommon::userErrorCode();
}

bool DriverManager::isDeviceOpened() const
{
    return m_isOpened;
}

void DriverManager::setUp()
{
    if (auto *ioc = IoCPinned()) {
        if (auto *npm = ioc->resolve<NetworkProfileManager>()) {
            connect(npm, &NetworkProfileManager::policyChanged, this,
                    &DriverManager::syncNetworkPolicies);
        }
        if (auto *psm = ioc->resolve<PortServiceManager>()) {
            connect(psm, &PortServiceManager::rulesChanged, this,
                    &DriverManager::syncNetworkPolicies);
        }
    }
}

bool DriverManager::syncNetworkPolicies()
{
    if (!m_firewallEngine)
        return false;

    QVector<WfpPortServiceRule> portRules;
    QVector<WfpIp4Range> trustedLan4;
    QVector<WfpIp6Range> trustedLan6;
    bool publicBlockInbound = false;

    if (auto *ioc = IoCPinned()) {
        if (auto *psm = ioc->resolve<PortServiceManager>()) {
            portRules = psm->compiledActiveRules();
        }
        if (auto *npm = ioc->resolve<NetworkProfileManager>()) {
            npm->effectiveTrustedLanRanges(trustedLan4, trustedLan6);
            publicBlockInbound = npm->effectiveBlockInbound();
        }
    }

    return m_firewallEngine->updateNetworkPolicies(
            portRules, trustedLan4, trustedLan6, publicBlockInbound);
}

void DriverManager::tearDown()
{
    closeDevice();
}

bool DriverManager::openDevice()
{
    if (!m_useEngine || !m_firewallEngine)
        return false;

    if (m_isOpened)
        return true;

    const bool ok = m_firewallEngine->open();
    updateBackendError(ok);
    setOpened(ok);

    if (ok) {
        syncNetworkPolicies();
        if (m_telemetry) {
            m_telemetry->start();
        }
        m_purgeTimer.start();
        qCInfo(LC) << "Firewall engine opened successfully:" << m_firewallEngine->name();
    }

    return ok;
}

bool DriverManager::closeDevice()
{
    m_purgeTimer.stop();
    if (m_telemetry) {
        m_telemetry->stop();
    }
    if (m_qosEngine) {
        m_qosEngine->clearAllPolicies();
    }
    if (m_secondaryFirewall) {
        m_secondaryFirewall->close();
    }

    if (!m_isOpened)
        return true;

    if (m_firewallEngine) {
        m_firewallEngine->close();
    }
    setErrorCode(0);
    setOpened(false);
    return true;
}

bool DriverManager::validate(QByteArray &buf)
{
    Q_UNUSED(buf);
    return isDeviceOpened();
}

bool DriverManager::writeServices(QByteArray &buf)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updateServices(buf);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeConf(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updateConf(buf, onlyFlags);
    updateBackendError(ok);

    if (ok) {
        const QByteArray &liveConf = m_firewallEngine->confBuffer();
        if (m_qosEngine) {
            m_qosEngine->updateConf(liveConf);
        }
        if (m_secondaryFirewall) {
            m_secondaryFirewall->updateConf(liveConf);
        }
        if (!onlyFlags && m_telemetry) {
            m_telemetry->refreshRunningDynamicApps();
        }
    }

    return ok;
}

bool DriverManager::writeApp(QByteArray &buf, bool remove)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updateApp(buf, remove);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeZones(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updateZones(buf, onlyFlags);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeHostIps(QByteArray &buf)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updateHostIps(buf);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeRules(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updateRules(buf, onlyFlags);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeGroups(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updateGroups(buf, onlyFlags);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeSpeedLimits(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened())
        return true;

    if (m_qosEngine) {
        m_qosEngine->updateSpeedLimits(buf, onlyFlags);
    }
    return true;
}

bool DriverManager::writePeriods(QByteArray &buf)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->updatePeriods(buf);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::blockPendingFlows(const QVector<quint64> &flowIds)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    if (m_telemetry) {
        m_telemetry->discardPendingFlowTemplates(flowIds);
    }

    const bool ok = m_firewallEngine->removeTempAllowsForFlowIds(flowIds);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::allowPendingFlows(const QVector<quint64> &flowIds)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    bool allOk = true;
    for (const quint64 flowId : flowIds) {
        WfpTempAllow allow;
        if (m_telemetry && m_telemetry->takePendingFlowTemplate(flowId, allow)) {
            if (!m_firewallEngine->addTempAllow(allow)) {
                allOk = false;
            }
        }
    }

    updateBackendError(allOk);
    return allOk;
}

bool DriverManager::allowPendingFlow(const WfpTempAllow &allow)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->addTempAllow(allow);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::reauthPendingFlows(const QVector<quint64> &flowIds)
{
    Q_UNUSED(flowIds);
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    const bool ok = m_firewallEngine->syncAll();
    updateBackendError(ok);
    return ok;
}

bool DriverManager::allowProcess(quint32 processId, quint32 seconds)
{
    if (!isDeviceOpened() || !m_firewallEngine)
        return true;

    ProcessInfo pi(processId);
    const QString exePath = FileUtil::toNativeSeparators(pi.path());
    if (exePath.isEmpty())
        return false;

    WfpTempAllow allow;
    allow.isProcessOnly = true;
    allow.processId = processId;
    allow.appPath = exePath;
    allow.expireAt = (seconds > 0) ? (DateUtil::getUnixTime() + qint64(seconds)) : 0;

    const bool ok = m_firewallEngine->addTempAllow(allow);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::setWinFirewallEnabled(bool enabled)
{
    if (!m_secondaryFirewall)
        return false;

    if (enabled) {
        if (m_firewallEngine) {
            m_secondaryFirewall->updateConf(m_firewallEngine->confBuffer());
        }
        return m_secondaryFirewall->open();
    }

    m_secondaryFirewall->close();
    return true;
}

bool DriverManager::readSpeedLimitStatus(QByteArray &buf)
{
    if (!isDeviceOpened())
        return false;

    buf.fill(0, DriverCommon::speedLimitsStatusSize());
    return true;
}
