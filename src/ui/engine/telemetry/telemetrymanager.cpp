#include "telemetrymanager.h"

#include <QLoggingCategory>

#include <common/fortconf.h>
#include <common/fortlog.h>
#include <conf/confmanager.h>
#include <conf/firewallconf.h>
#include <driver/drivercommon.h>
#include <platform/ifirewallengine.h>
#include <engine/whitelist/whitelistmanager.h>
#include <fortglobal.h>
#include <log/logentryapp.h>
#include <log/logentryconn.h>
#include <log/logentryflowclosed.h>
#include <log/logentryflowtraf.h>
#include <log/logentryprocexit.h>
#include <log/logentryprockill.h>
#include <log/logentryprocnew.h>
#include <log/logentryprocstart.h>
#include <log/logentrystattraf.h>
#include <log/logentrytime.h>
#include <log/logmanager.h>
#include <util/dateutil.h>
#include <util/fileutil.h>
#include <util/processinfo.h>

#include "iphelpersnapshot.h"

using namespace Fort;

namespace {

const QLoggingCategory LC("engine.telemetry");

inline constexpr int FlushPeriodMs = 500; // Matches FORT_LOG_TIMER_PERIOD

} // namespace

TelemetryManager::TelemetryManager(IFirewallEngine *firewallEngine, QObject *parent) :
    QObject(parent), m_wfpBackend(firewallEngine)
{
    m_flushTimer.setInterval(FlushPeriodMs);

    connect(&m_wfpEvents, &WfpEventListener::netEventReceived, this, &TelemetryManager::onNetEvent,
            Qt::QueuedConnection);
    connect(&m_etwMonitor, &EtwMonitor::processStarted, this, &TelemetryManager::onProcessStarted,
            Qt::QueuedConnection);
    connect(&m_etwMonitor, &EtwMonitor::processExited, this, &TelemetryManager::onProcessExited,
            Qt::QueuedConnection);
    connect(&m_flushTimer, &QTimer::timeout, this, &TelemetryManager::onFlushTick);
}

TelemetryManager::~TelemetryManager()
{
    stop();
}

bool TelemetryManager::start()
{
    if (m_running)
        return true;

    m_running = true;

    if (m_wfpBackend && m_wfpBackend->nativeEngineHandle()) {
        if (!m_wfpEvents.start(m_wfpBackend->nativeEngineHandle())) {
            qCWarning(LC) << "WFP NetEvent subscription unavailable (requires elevated privileges)";
        }
    }

    if (!m_etwMonitor.start()) {
        qCWarning(LC) << "ETW telemetry session unavailable (requires elevated privileges)";
    }

    seedInitialSnapshot();
    m_flushTimer.start();
    return true;
}

void TelemetryManager::stop()
{
    if (!m_running)
        return;

    m_running = false;
    m_flushTimer.stop();
    m_wfpEvents.stop();
    m_etwMonitor.stop();

    m_procPaths.clear();
    m_procParents.clear();
    m_loggedStatProcs.clear();
    m_autoLearnedPaths.clear();
    m_pendingFlowTemplates.clear();
}

bool TelemetryManager::takePendingFlowTemplate(quint64 flowId, WfpTempAllow &outAllow)
{
    auto it = m_pendingFlowTemplates.find(flowId);
    if (it == m_pendingFlowTemplates.end())
        return false;

    outAllow = it.value();
    m_pendingFlowTemplates.erase(it);
    return true;
}

void TelemetryManager::discardPendingFlowTemplates(const QVector<quint64> &flowIds)
{
    for (const quint64 id : flowIds) {
        m_pendingFlowTemplates.remove(id);
    }
}

void TelemetryManager::seedInitialSnapshot()
{
    auto *lm = logManager();
    if (!lm)
        return;

    const auto procs = IpHelperSnapshot::enumerateProcesses();
    for (const SnapshotProcess &p : procs) {
        m_procParents.insert(p.pid, p.parentPid);
        if (!p.exePath.isEmpty()) {
            m_procPaths.insert(p.pid, p.exePath);
        }

        LogEntryProcStart ps;
        ps.setPid(p.pid);
        ps.setParentPid(p.parentPid);
        ps.setCreateTime(p.createTime);
        ps.setKernelPath(FileUtil::pathToKernelPath(p.exePath));
        lm->dispatchProcStart(ps);
    }

    refreshRunningDynamicApps();

    const auto flows = IpHelperSnapshot::enumerateFlows();
    for (const SnapshotFlow &f : flows) {
        EtwFlowKey key;
        key.isIPv6 = f.isIPv6;
        key.ipProto = f.ipProto;
        key.localPort = f.localPort;
        key.remotePort = f.remotePort;
        key.pid = f.pid;
        key.localIp = f.localIp;
        key.remoteIp = f.remoteIp;
        m_etwMonitor.recordTraffic(key, /*bytes=*/0, /*inbound=*/false, /*isConnect=*/true,
                /*isDisconnect=*/false);
    }

    lm->commitActivityChanges();
}

QString TelemetryManager::resolveProcessPath(quint32 pid)
{
    const auto it = m_procPaths.constFind(pid);
    if (it != m_procPaths.constEnd() && !it.value().isEmpty())
        return it.value();

    ProcessInfo pi(pid);
    if (pi.isValid()) {
        const QString path = pi.path();
        if (!path.isEmpty()) {
            m_procPaths.insert(pid, path);
            return path;
        }
    }
    return {};
}

void TelemetryManager::ensureProcessLogged(quint32 pid, const QString &exePath)
{
    if (pid == 0 || m_loggedStatProcs.contains(pid))
        return;

    auto *lm = logManager();
    if (!lm)
        return;

    m_loggedStatProcs.insert(pid);

    LogEntryProcNew pn;
    pn.setPid(pid);
    pn.setKernelPath(FileUtil::pathToKernelPath(exePath));

    FORT_CONF_APP_FIND_RESULT appRes = {};
    if (m_wfpBackend && m_wfpBackend->findAppForPath(exePath, appRes)) {
        pn.setAppId(appRes.data.app_id);
    }

    lm->dispatchProcNew(pn);
}

void TelemetryManager::checkDynamicWildcardOrInherit(
        quint32 pid, quint32 parentPid, const QString &exePath)
{
    if (!m_wfpBackend || exePath.isEmpty())
        return;

    FORT_CONF_APP_FIND_RESULT appRes = {};
    if (m_wfpBackend->findAppForPath(exePath, appRes)) {
        if (appRes.data.flags.kill_process) {
            if (auto *lm = logManager()) {
                LogEntryProcKill pk;
                pk.setPid(pid);
                lm->dispatchProcKill(pk);
            }
            return;
        }
        if (appRes.data.flags.has_wildcard_app) {
            WfpDynamicApp dyn;
            dyn.processId = pid;
            dyn.exePath = exePath;
            dyn.appData = appRes.data;
            m_wfpBackend->addDynamicApp(dyn);
            return;
        }
    }

    // Check parent process inheritance (apply_child / apply_spec_child / kill_child)
    if (parentPid != 0) {
        const QString parentPath = resolveProcessPath(parentPid);
        FORT_CONF_APP_FIND_RESULT parentRes = {};
        if (!parentPath.isEmpty() && m_wfpBackend->findAppForPath(parentPath, parentRes)) {
            if (parentRes.data.flags.kill_child) {
                if (auto *lm = logManager()) {
                    LogEntryProcKill pk;
                    pk.setPid(pid);
                    lm->dispatchProcKill(pk);
                }
                return;
            }
            if (parentRes.data.flags.apply_child || parentRes.data.flags.apply_spec_child) {
                WfpDynamicApp dyn;
                dyn.processId = pid;
                dyn.exePath = exePath;
                dyn.appData = parentRes.data;
                m_wfpBackend->addDynamicApp(dyn);
            }
        }
    }
}

void TelemetryManager::refreshRunningDynamicApps()
{
    if (!m_wfpBackend)
        return;

    for (auto it = m_procPaths.constBegin(); it != m_procPaths.constEnd(); ++it) {
        const quint32 pid = it.key();
        checkDynamicWildcardOrInherit(pid, m_procParents.value(pid, 0), it.value());
    }
}

bool TelemetryManager::evaluateAndRegisterUnknownApp(const QString &winPath,
        const QString &kernelPath, const ProcessRiskContext &riskCtx, bool isDropEvent)
{
    auto *lm = logManager();
    if (!lm || kernelPath.isEmpty())
        return false;

    const QString lowerPath = kernelPath.toLower();
    if (m_autoLearnedPaths.contains(lowerPath))
        return false;

    const auto &c = conf();
    const auto &iniOpt = ini();
    const bool smartRisk = iniOpt.progSmartRiskGuard();
    const bool trustAllSigned = iniOpt.progTrustAllValidSigned();
    const bool trustMs = iniOpt.progTrustMicrosoftSigned();
    const bool trustPub = iniOpt.progTrustSignedPublishers();

    if (smartRisk) {
        const ProcessRiskReport report = ProcessRiskAnalyzer::analyze(riskCtx);

        if (report.level == RiskLevel::Suspicious) {
            m_autoLearnedPaths.insert(lowerPath);
            LogEntryApp appEntry;
            appEntry.setKernelPath(kernelPath);
            appEntry.setBlocked(true);
            appEntry.setAlerted(true);
            appEntry.setNotes(report.summaryNote());
            lm->dispatchApp(appEntry);
            return false;
        }

        const bool autoTrusted = (report.level == RiskLevel::Trusted
                && (trustAllSigned || WhitelistManager::isAutoTrustedBySignature(
                                              winPath, trustMs, trustPub)));

        if (autoTrusted) {
            m_autoLearnedPaths.insert(lowerPath);
            LogEntryApp appEntry;
            appEntry.setKernelPath(kernelPath);
            appEntry.setBlocked(false);
            appEntry.setAlerted(false);
            appEntry.setNotes(report.summaryNote());
            lm->dispatchApp(appEntry);

            if (isDropEvent && m_wfpBackend) {
                WfpTempAllow ta;
                ta.isProcessOnly = true;
                ta.appPath = FileUtil::toNativeSeparators(winPath);
                ta.expireAt = DateUtil::getUnixTime() + 60;
                m_wfpBackend->addTempAllow(ta);
            }
            return true;
        }

        // Low-risk unsigned executable: quiet allow in Allow/Auto-Learn; ask in Ask-to-Connect
        if (!isDropEvent && (c.allowAllNew() || c.appAllowAll())) {
            m_autoLearnedPaths.insert(lowerPath);
            LogEntryApp appEntry;
            appEntry.setKernelPath(kernelPath);
            appEntry.setBlocked(false);
            appEntry.setAlerted(false);
            appEntry.setNotes(report.summaryNote());
            lm->dispatchApp(appEntry);
            return true;
        }

        if (c.logApp()) {
            m_autoLearnedPaths.insert(lowerPath);
            LogEntryApp appEntry;
            appEntry.setKernelPath(kernelPath);
            appEntry.setBlocked(isDropEvent);
            appEntry.setAlerted(true);
            appEntry.setNotes(report.summaryNote());
            lm->dispatchApp(appEntry);
        }
        return false;
    }

    // Legacy non-Smart-Risk path
    if (WhitelistManager::isAutoTrustedBySignature(winPath, trustMs, trustPub)) {
        m_autoLearnedPaths.insert(lowerPath);
        LogEntryApp appEntry;
        appEntry.setKernelPath(kernelPath);
        appEntry.setBlocked(false);
        appEntry.setAlerted(false);
        lm->dispatchApp(appEntry);
        if (isDropEvent && m_wfpBackend) {
            WfpTempAllow ta;
            ta.isProcessOnly = true;
            ta.appPath = FileUtil::toNativeSeparators(winPath);
            ta.expireAt = DateUtil::getUnixTime() + 60;
            m_wfpBackend->addTempAllow(ta);
        }
        return true;
    }

    if (c.logApp() && (isDropEvent || c.allowAllNew())) {
        m_autoLearnedPaths.insert(lowerPath);
        LogEntryApp appEntry;
        appEntry.setKernelPath(kernelPath);
        appEntry.setBlocked(isDropEvent);
        appEntry.setAlerted(true);
        lm->dispatchApp(appEntry);
    }
    return false;
}

void TelemetryManager::onNetEvent(const WfpNetEventData &ev)
{
    auto *lm = logManager();
    if (!lm || !lm->isActive() || !m_wfpBackend)
        return;

    WfpFilterMeta meta;
    const bool isFortFilter = m_wfpBackend->findMetaByFilterId(ev.filterId, meta);
    if (!isFortFilter)
        return;

    const QString winPath = FileUtil::kernelPathToPath(ev.kernelAppPath);

    FORT_CONF_META_CONN evalConn = {};
    evalConn.inbound = ev.inbound ? 1 : 0;
    evalConn.isIPv6 = ev.isIPv6 ? 1 : 0;
    evalConn.is_loopback = ev.isLoopback ? 1 : 0;
    evalConn.ip_proto = ev.ipProto;
    evalConn.local_port = ev.localPort;
    evalConn.remote_port = ev.remotePort;
    evalConn.local_ip = ev.localIp;
    evalConn.remote_ip = ev.remoteIp;

    const auto evalResult = m_wfpBackend->evaluateConn(&evalConn, winPath);

    // Evaluate unknown apps via Smart Risk Guard / signature trust
    const auto &c = conf();
    if (evalConn.app.data.flags.found == 0 && !ev.kernelAppPath.isEmpty()) {
        ProcessRiskContext rctx;
        rctx.inbound = ev.inbound;
        rctx.isLoopback = ev.isLoopback;
        rctx.isLocalNet = (evalConn.is_local_net != 0);
        rctx.hitThreatZone = (evalConn.zones_rejected != 0
                || meta.reason == FORT_CONN_REASON_ZONE
                || meta.reason == FORT_CONN_REASON_IP_BLOCK_INET);
        rctx.ipProto = ev.ipProto;
        rctx.remotePort = ev.remotePort;
        rctx.localPort = ev.localPort;
        rctx.exePath = winPath;

        if (evaluateAndRegisterUnknownApp(winPath, ev.kernelAppPath, rctx, ev.isDrop))
            return;
    }

    const bool logThisConn =
            ev.isDrop ? (c.logBlockedConn() || meta.ask) : c.logAllowedConn();
    if (!logThisConn)
        return;

    LogEntryConn connEntry;
    connEntry.setBlocked(ev.isDrop);
    connEntry.setInbound(ev.inbound);
    connEntry.setIsIPv6(ev.isIPv6);
    connEntry.setLoopback(ev.isLoopback);
    connEntry.setLocalNet(evalConn.is_local_net != 0);
    connEntry.setIpProto(ev.ipProto);
    connEntry.setLocalPort(ev.localPort);
    connEntry.setRemotePort(ev.remotePort);
    connEntry.setLocalIp(ev.localIp);
    connEntry.setRemoteIp(ev.remoteIp);
    connEntry.setKernelPath(ev.kernelAppPath);
    connEntry.setAppId(meta.appId != 0 ? meta.appId : evalConn.app.data.app_id);
    connEntry.setRuleId(meta.ruleId != 0 ? meta.ruleId : evalConn.rule_id);
    connEntry.setZoneId(meta.zoneId != 0 ? meta.zoneId : evalConn.act.zone_id);
    connEntry.setTerminated(meta.terminated || evalConn.act.terminated != 0);
    connEntry.setAlerted(meta.alerted || evalConn.act.conn_alert != 0);

    const bool isAsk = ev.isDrop && (meta.ask || evalResult == DriverCommon::ConnFilterAsk);
    connEntry.setReason(isAsk ? FORT_CONN_REASON_ASK_PENDING
                              : (meta.reason != FORT_CONN_REASON_UNKNOWN ? meta.reason
                                                                         : evalConn.reason));
    connEntry.setAppAsked(meta.appAsked || evalConn.app_asked != 0);

    if (isAsk) {
        const quint64 pendingFlowId = m_nextPendingFlowId++;
        connEntry.setFlowId(pendingFlowId);

        WfpTempAllow tmpl;
        tmpl.isProcessOnly = false;
        tmpl.inbound = ev.inbound;
        tmpl.isIPv6 = ev.isIPv6;
        tmpl.ipProto = ev.ipProto;
        tmpl.remotePort = ev.remotePort;
        tmpl.remoteIp = ev.remoteIp;
        tmpl.flowId = pendingFlowId;
        tmpl.appPath = FileUtil::toNativeSeparators(winPath);
        tmpl.expireAt = DateUtil::getUnixTime() + qMax<qint64>(60, c.askToConnectSeconds());
        m_pendingFlowTemplates.insert(pendingFlowId, tmpl);
    }

    lm->dispatchConn(connEntry);
    lm->commitActivityChanges();
}

void TelemetryManager::onProcessStarted(
        quint32 pid, quint32 parentPid, qint64 createTime, const QString &imagePath)
{
    m_procParents.insert(pid, parentPid);

    QString winPath = FileUtil::kernelPathToPath(imagePath);
    if (winPath.isEmpty()) {
        winPath = resolveProcessPath(pid);
    } else {
        m_procPaths.insert(pid, winPath);
    }

    checkDynamicWildcardOrInherit(pid, parentPid, winPath);

    auto *lm = logManager();
    if (!lm)
        return;

    LogEntryProcStart ps;
    ps.setPid(pid);
    ps.setParentPid(parentPid);
    ps.setCreateTime(createTime);
    ps.setKernelPath(imagePath.isEmpty() ? FileUtil::pathToKernelPath(winPath) : imagePath);

    lm->dispatchProcStart(ps);
    lm->commitActivityChanges();
}

void TelemetryManager::onProcessExited(quint32 pid)
{
    m_procPaths.remove(pid);
    m_procParents.remove(pid);
    m_loggedStatProcs.remove(pid);

    if (m_wfpBackend) {
        m_wfpBackend->removeDynamicAppsForProcess(pid);
        m_wfpBackend->removeTempAllowsForProcess(pid);
    }

    auto *lm = logManager();
    if (!lm)
        return;

    LogEntryProcExit pe;
    pe.setPid(pid);
    lm->dispatchProcExit(pe);
    lm->commitActivityChanges();
}

void TelemetryManager::onFlushTick()
{
    auto *lm = logManager();
    if (!lm || !lm->isActive())
        return;

    const EtwTrafficSnapshot snap = m_etwMonitor.takeTrafficSnapshot();
    const bool hasAnyData = !snap.procDeltas.isEmpty() || !snap.flowDeltas.isEmpty()
            || !snap.closedFlows.isEmpty() || m_hadFlowSpeeds;
    if (!hasAnyData)
        return;

    lm->dispatchTime(LogEntryTime(DateUtil::getUnixTime()));

    // 1. Announce newly observed flows to ActivityManager (and evaluate unknown apps)
    const auto &c = conf();
    const bool checkUnknown = c.logApp() && (c.allowAllNew() || ini().progSmartRiskGuard());

    for (const EtwFlowDelta &fd : snap.flowDeltas) {
        const QString exePath = resolveProcessPath(fd.pid);
        ensureProcessLogged(fd.pid, exePath);

        if (fd.isNew) {
            const QString kernelPath = FileUtil::pathToKernelPath(exePath);
            FORT_CONF_APP_FIND_RESULT appRes = {};
            const bool appFound = m_wfpBackend && !exePath.isEmpty()
                    && m_wfpBackend->findAppForPath(exePath, appRes);

            if (checkUnknown && !appFound && !kernelPath.isEmpty()) {
                ProcessRiskContext rctx;
                rctx.inbound = false;
                rctx.isLoopback = (!fd.key.isIPv6
                        && (fd.key.remoteIp.v4 & 0xFF000000U) == 0x7F000000U);
                rctx.ipProto = fd.key.ipProto;
                rctx.remotePort = fd.key.remotePort;
                rctx.localPort = fd.key.localPort;
                rctx.exePath = exePath;
                evaluateAndRegisterUnknownApp(exePath, kernelPath, rctx, /*isDropEvent=*/false);
            }

            LogEntryConn connEntry;
            connEntry.setPid(fd.pid);
            connEntry.setBlocked(false);
            connEntry.setIsIPv6(fd.key.isIPv6);
            connEntry.setIpProto(fd.key.ipProto);
            connEntry.setLocalPort(fd.key.localPort);
            connEntry.setRemotePort(fd.key.remotePort);
            connEntry.setLocalIp(fd.key.localIp);
            connEntry.setRemoteIp(fd.key.remoteIp);
            connEntry.setFlowId(fd.flowId);
            connEntry.setFlowLogging(true);
            connEntry.setActivityOnly(true);
            connEntry.setKernelPath(kernelPath);
            connEntry.setReason(FORT_CONN_REASON_PROGRAM);

            if (appFound) {
                connEntry.setAppId(appRes.data.app_id);
            }
            lm->dispatchConn(connEntry);
        }
    }

    // 2. Dispatch per-process traffic deltas to StatManager (drives Traffic Graph & Quota)
    if (!snap.procDeltas.isEmpty()) {
        QVector<quint32> statWords;
        statWords.reserve(snap.procDeltas.size() * 3);
        for (const EtwProcDelta &pd : snap.procDeltas) {
            ensureProcessLogged(pd.pid, resolveProcessPath(pd.pid));
            statWords.append(pd.pid & ~quint32(1));
            statWords.append(pd.inBytes);
            statWords.append(pd.outBytes);
        }
        LogEntryStatTraf st(quint16(snap.procDeltas.size()), statWords.constData());
        lm->dispatchStatTraf(st);
    }

    // 3. Dispatch per-flow traffic deltas to ActivityManager
    QByteArray flowBuf;
    const quint32 statSize = DriverCommon::logFlowStatSize();
    int activeFlowCount = 0;
    for (const EtwFlowDelta &fd : snap.flowDeltas) {
        if (fd.inBytes == 0 && fd.outBytes == 0)
            continue;
        ++activeFlowCount;
    }

    if (activeFlowCount > 0 || m_hadFlowSpeeds) {
        flowBuf.resize(activeFlowCount * int(statSize));
        char *out = flowBuf.data();
        for (const EtwFlowDelta &fd : snap.flowDeltas) {
            if (fd.inBytes == 0 && fd.outBytes == 0)
                continue;
            FORT_FLOW_STAT fs = {};
            fs.flow_id = fd.flowId;
            fs.traf.in_bytes = fd.inBytes;
            fs.traf.out_bytes = fd.outBytes;
            out = DriverCommon::logFlowStatWrite(out, fs);
        }

        const int maxPerEntry = FORT_LOG_FLOW_TRAF_BUFFER_FLOW_COUNT;
        int offset = 0;
        while (offset < activeFlowCount) {
            const int count = qMin(maxPerEntry, activeFlowCount - offset);
            LogEntryFlowTraf ft(quint16(count), flowBuf.constData() + offset * int(statSize));
            lm->dispatchFlowTraf(ft);
            offset += count;
        }
        // Send an empty tick-end portion if count was 0 or an exact multiple of maxPerEntry
        if (activeFlowCount == 0 || (activeFlowCount % maxPerEntry) == 0) {
            LogEntryFlowTraf emptyEnd(0, nullptr);
            lm->dispatchFlowTraf(emptyEnd);
        }
        m_hadFlowSpeeds = (activeFlowCount > 0);
    }

    // 4. Dispatch closed flows
    for (const EtwFlowDelta &cf : snap.closedFlows) {
        LogEntryFlowClosed fc(cf.flowId);
        fc.setInBytes(cf.inBytes);
        fc.setOutBytes(cf.outBytes);
        lm->dispatchFlowClosed(fc);
    }

    lm->commitActivityChanges();
}
