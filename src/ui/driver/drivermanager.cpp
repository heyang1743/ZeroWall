#include "drivermanager.h"

#include <QLoggingCategory>

#include <driver/drivercommon.h>
#include <engine/network/networkprofilemanager.h>
#include <engine/network/portservicemanager.h>
#include <engine/qos/qospolicymanager.h>
#include <engine/telemetry/telemetrymanager.h>
#include <engine/wfp/wfpbackend.h>
#include <engine/winfw/winfwbackend.h>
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
    QObject(parent),
    m_useEngine(useEngine),
    m_wfpBackend(std::make_unique<WfpBackend>()),
    m_winFwBackend(std::make_unique<WinFwBackend>()),
    m_qosManager(std::make_unique<QosPolicyManager>()),
    m_telemetry(useEngine ? std::make_unique<TelemetryManager>(m_wfpBackend.get()) : nullptr)
{
    m_purgeTimer.setInterval(PurgeIntervalMs);
    connect(&m_purgeTimer, &QTimer::timeout, this, [this] {
        if (m_isOpened && m_wfpBackend) {
            m_wfpBackend->purgeExpired();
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
    setErrorCode(ok ? 0 : m_wfpBackend->errorCode());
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
    if (!m_wfpBackend)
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

    return m_wfpBackend->updateNetworkPolicies(
            portRules, trustedLan4, trustedLan6, publicBlockInbound);
}

void DriverManager::tearDown()
{
    closeDevice();
}

bool DriverManager::openDevice()
{
    if (!m_useEngine)
        return false;

    if (m_isOpened)
        return true;

    const bool ok = m_wfpBackend->open();
    updateBackendError(ok);
    setOpened(ok);

    if (ok) {
        syncNetworkPolicies();
        if (m_telemetry) {
            m_telemetry->start();
        }
        m_purgeTimer.start();
        qCInfo(LC) << "User-mode WFP engine opened successfully";
    }

    return ok;
}

bool DriverManager::closeDevice()
{
    m_purgeTimer.stop();
    if (m_telemetry) {
        m_telemetry->stop();
    }
    if (m_qosManager) {
        m_qosManager->clearAllPolicies();
    }
    if (m_winFwBackend) {
        m_winFwBackend->close();
    }

    if (!m_isOpened)
        return true;

    m_wfpBackend->close();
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
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updateServices(buf);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeConf(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updateConf(buf, onlyFlags);
    updateBackendError(ok);

    if (ok) {
        const QByteArray &liveConf = m_wfpBackend->confBuffer();
        if (m_qosManager) {
            m_qosManager->updateConf(liveConf);
        }
        if (m_winFwBackend) {
            m_winFwBackend->updateConf(liveConf);
        }
        if (!onlyFlags && m_telemetry) {
            m_telemetry->refreshRunningDynamicApps();
        }
    }

    return ok;
}

bool DriverManager::writeApp(QByteArray &buf, bool remove)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updateApp(buf, remove);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeZones(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updateZones(buf, onlyFlags);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeHostIps(QByteArray &buf)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updateHostIps(buf);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeRules(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updateRules(buf, onlyFlags);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeGroups(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updateGroups(buf, onlyFlags);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::writeSpeedLimits(QByteArray &buf, bool onlyFlags)
{
    if (!isDeviceOpened())
        return true;

    if (m_qosManager) {
        m_qosManager->updateSpeedLimits(buf, onlyFlags);
    }
    return true;
}

bool DriverManager::writePeriods(QByteArray &buf)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->updatePeriods(buf);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::blockPendingFlows(const QVector<quint64> &flowIds)
{
    if (!isDeviceOpened())
        return true;

    if (m_telemetry) {
        m_telemetry->discardPendingFlowTemplates(flowIds);
    }

    const bool ok = m_wfpBackend->removeTempAllowsForFlowIds(flowIds);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::allowPendingFlows(const QVector<quint64> &flowIds)
{
    if (!isDeviceOpened())
        return true;

    bool allOk = true;
    for (const quint64 flowId : flowIds) {
        WfpTempAllow allow;
        if (m_telemetry && m_telemetry->takePendingFlowTemplate(flowId, allow)) {
            if (!m_wfpBackend->addTempAllow(allow)) {
                allOk = false;
            }
        }
    }

    updateBackendError(allOk);
    return allOk;
}

bool DriverManager::allowPendingFlow(const WfpTempAllow &allow)
{
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->addTempAllow(allow);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::reauthPendingFlows(const QVector<quint64> &flowIds)
{
    Q_UNUSED(flowIds);
    if (!isDeviceOpened())
        return true;

    const bool ok = m_wfpBackend->syncAll();
    updateBackendError(ok);
    return ok;
}

bool DriverManager::allowProcess(quint32 processId, quint32 seconds)
{
    if (!isDeviceOpened())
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

    const bool ok = m_wfpBackend->addTempAllow(allow);
    updateBackendError(ok);
    return ok;
}

bool DriverManager::setWinFirewallEnabled(bool enabled)
{
    if (!m_winFwBackend)
        return false;

    if (enabled) {
        if (m_wfpBackend) {
            m_winFwBackend->updateConf(m_wfpBackend->confBuffer());
        }
        return m_winFwBackend->open();
    }

    m_winFwBackend->close();
    return true;
}

bool DriverManager::readSpeedLimitStatus(QByteArray &buf)
{
    if (!isDeviceOpened())
        return false;

    buf.fill(0, DriverCommon::speedLimitsStatusSize());
    return true;
}
