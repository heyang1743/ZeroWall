#include "logmanager.h"

#include <QLoggingCategory>

#include <activity/activitymanager.h>
#include <conf/confappmanager.h>
#include <conf/confmanager.h>
#include <dns/dnsclientmanager.h>
#include <fortglobal.h>
#include <stat/pendingconnmanager.h>
#include <stat/statconnmanager.h>
#include <stat/statmanager.h>
#include <util/dateutil.h>
#include <util/osutil.h>
#include <util/processinfo.h>

#include "logbuffer.h"
#include "logentryapp.h"
#include "logentryconn.h"
#include "logentryflowclosed.h"
#include "logentryflowtraf.h"
#include "logentryprocexit.h"
#include "logentryprockill.h"
#include "logentryprocnew.h"
#include "logentryprocstart.h"
#include "logentrystattraf.h"
#include "logentrytime.h"

using namespace Fort;

namespace {

const QLoggingCategory LC("log");

bool isActivityConn(const LogEntryConn &connEntry)
{
    return connEntry.flowLogging() && !connEntry.blocked();
}

}

LogManager::LogManager(QObject *parent) : QObject(parent) { }

void LogManager::setActive(bool active)
{
    if (m_active == active)
        return;

    m_active = active;

    emit activeChanged(m_active);
}

void LogManager::setErrorMessage(const QString &errorMessage)
{
    if (m_errorMessage != errorMessage) {
        m_errorMessage = errorMessage;
        emit errorMessageChanged();
    }
}

qint64 LogManager::currentUnixTime() const
{
    return m_currentUnixTime != 0 ? m_currentUnixTime : DateUtil::getUnixTime();
}

void LogManager::setCurrentUnixTime(qint64 unixTime)
{
    m_currentUnixTime = unixTime;
}

void LogManager::setUp()
{
    connect(dnsClientManager(), &DnsClientManager::hostNameAdded, this,
            &LogManager::updateConnHost);
}

void LogManager::tearDown()
{
    dnsClientManager()->disconnect(this);
}

void LogManager::processLogBuffer(LogBuffer *logBuffer, bool success, quint32 errorCode)
{
    if (success && logBuffer) {
        processLogEntries(logBuffer);
    } else if (errorCode != 0) {
        setErrorMessage(OsUtil::errorMessage(errorCode));
    }

    commitActivityChanges();

    if (logBuffer) {
        logBuffer->reset();
    }
}

void LogManager::dispatchApp(const LogEntryApp &appEntry)
{
    confAppManager()->logApp(appEntry);
}

void LogManager::dispatchConn(const LogEntryConn &connEntry)
{
    LogEntryConn entry = connEntry;

    if (entry.procLogged() && !fillConnProcPaths(entry))
        return; // skip the connection of an unknown process

    entry.setConnTime(currentUnixTime());
    const auto hostName = dnsClientManager()->connHostName(entry.remoteIpKey());
    entry.setRemoteHostOfProcess(hostName.ofProcess);
    entry.setRemoteHost(hostName.name);

    if (isActivityConn(entry)) {
        activityManager()->logConn(entry);
    }

    if (entry.activityOnly())
        return; // not for the connections' DB

    logStatConn(entry);
}

void LogManager::dispatchProcNew(const LogEntryProcNew &procNewEntry)
{
    statManager()->logProcNew(procNewEntry, currentUnixTime());

    // The path is converted by StatManager
    if (const auto process = statManager()->loggedProcess(procNewEntry.pid())) {
        activityManager()->logProcNew(procNewEntry, process->path);
    }
}

void LogManager::dispatchStatTraf(const LogEntryStatTraf &statTrafEntry)
{
    statManager()->logStatTraf(statTrafEntry, currentUnixTime());
    activityManager()->logStatTraf(statTrafEntry);
}

void LogManager::dispatchTime(const LogEntryTime &timeEntry)
{
    setCurrentUnixTime(timeEntry.unixTime());

    activityManager()->logTime();

    if (timeEntry.systemTimeChanged()) {
        emit systemTimeChanged();
    }
}

void LogManager::dispatchProcKill(const LogEntryProcKill &procKillEntry)
{
    ProcessInfo pi(procKillEntry.pid(), ProcessInfo::OpenTerminate);
    if (pi.isValid()) {
        pi.terminateProcess(procKillEntry.pid());
    }
}

void LogManager::dispatchFlowTraf(const LogEntryFlowTraf &flowTrafEntry)
{
    activityManager()->logFlowTraf(flowTrafEntry);
}

void LogManager::dispatchFlowClosed(const LogEntryFlowClosed &flowClosedEntry)
{
    activityManager()->logFlowClosed(flowClosedEntry);
}

void LogManager::dispatchProcStart(const LogEntryProcStart &procStartEntry)
{
    activityManager()->logProcStart(procStartEntry);
}

void LogManager::dispatchProcExit(const LogEntryProcExit &procExitEntry)
{
    activityManager()->logProcExit(procExitEntry);
}

void LogManager::commitActivityChanges()
{
    activityManager()->commitChanges();
}

void LogManager::updateConnHost(const ProcessIpKey &key, const QString &name)
{
    activityManager()->updateConnHost(key, name);
    statConnManager()->updateConnHost(key, name);
    pendingConnManager()->updateConnHost(key, name);
}

void LogManager::processLogEntries(LogBuffer *logBuffer)
{
    for (;;) {
        const FortLogType logType = logBuffer->peekEntryType();

        if (!processLogEntry(logBuffer, logType))
            break;
    }
}

bool LogManager::processLogEntry(LogBuffer *logBuffer, FortLogType logType)
{
    using ProcessFunc = bool (LogManager::*)(LogBuffer *logBuffer);

    static const ProcessFunc processFuncs[] = {
        nullptr, // FORT_LOG_TYPE_NONE
        &LogManager::processLogEntryApp, // FORT_LOG_TYPE_APP
        &LogManager::processLogEntryConn, // FORT_LOG_TYPE_CONN
        nullptr, // FORT_LOG_TYPE_PROMPT
        &LogManager::processLogEntryProcNew, // FORT_LOG_TYPE_PROC_NEW
        &LogManager::processLogEntryStatTraf, // FORT_LOG_TYPE_STAT_TRAF
        &LogManager::processLogEntryTime, // FORT_LOG_TYPE_TIME
        &LogManager::processLogEntryProcKill, // FORT_LOG_TYPE_PROC_KILL
        &LogManager::processLogEntryFlowTraf, // FORT_LOG_TYPE_FLOW_TRAF
        &LogManager::processLogEntryFlowClosed, // FORT_LOG_TYPE_FLOW_CLOSED
        &LogManager::processLogEntryProcStart, // FORT_LOG_TYPE_PROC_START
        &LogManager::processLogEntryProcExit, // FORT_LOG_TYPE_PROC_EXIT
    };
    static_assert(std::size(processFuncs) == FORT_LOG_TYPE_COUNT);

    const auto index = size_t(logType);
    const ProcessFunc func = (index < std::size(processFuncs)) ? processFuncs[index] : nullptr;

    if (!func) {
        return processLogEntryError(logBuffer, logType);
    }

    return (this->*func)(logBuffer);
}

bool LogManager::processLogEntryApp(LogBuffer *logBuffer)
{
    LogEntryApp appEntry;
    logBuffer->readEntryApp(&appEntry);

    dispatchApp(appEntry);

    return true;
}

bool LogManager::processLogEntryConn(LogBuffer *logBuffer)
{
    LogEntryConn connEntry;
    logBuffer->readEntryConn(&connEntry);

    dispatchConn(connEntry);

    return true;
}

void LogManager::logStatConn(const LogEntryConn &connEntry)
{
    if (connEntry.isAskPending()) {
        pendingConnManager()->logConn(connEntry, /*urgent=*/true);
    } else {
        statConnManager()->logConn(connEntry);

        if (connEntry.alerted() && connEntry.appId() != 0) {
            confAppManager()->addAlertedApp(connEntry.appId());
        }
    }
}

bool LogManager::fillConnProcPaths(LogEntryConn &connEntry) const
{
    const auto process = statManager()->loggedProcess(connEntry.pid());

    if (Q_UNLIKELY(!process)) {
        qCCritical(LC) << "Unknown process of the connection:" << connEntry.pid();
        return false;
    }

    connEntry.setKernelPath(process->kernelPath);
    connEntry.setInheritKernelPath(process->inheritKernelPath);

    return true;
}

bool LogManager::processLogEntryProcNew(LogBuffer *logBuffer)
{
    LogEntryProcNew procNewEntry;
    logBuffer->readEntryProcNew(&procNewEntry);

    dispatchProcNew(procNewEntry);

    return true;
}

bool LogManager::processLogEntryStatTraf(LogBuffer *logBuffer)
{
    LogEntryStatTraf statTrafEntry;
    logBuffer->readEntryStatTraf(&statTrafEntry);

    dispatchStatTraf(statTrafEntry);

    return true;
}

bool LogManager::processLogEntryTime(LogBuffer *logBuffer)
{
    LogEntryTime timeEntry;
    logBuffer->readEntryTime(&timeEntry);

    dispatchTime(timeEntry);

    return true;
}

bool LogManager::processLogEntryProcKill(LogBuffer *logBuffer)
{
    LogEntryProcKill procKillEntry;
    logBuffer->readEntryProcPid(&procKillEntry);

    dispatchProcKill(procKillEntry);

    return true;
}

bool LogManager::processLogEntryFlowTraf(LogBuffer *logBuffer)
{
    LogEntryFlowTraf flowTrafEntry;
    logBuffer->readEntryFlowTraf(&flowTrafEntry);

    dispatchFlowTraf(flowTrafEntry);

    return true;
}

bool LogManager::processLogEntryFlowClosed(LogBuffer *logBuffer)
{
    LogEntryFlowClosed flowClosedEntry;
    logBuffer->readEntryFlowClosed(&flowClosedEntry);

    dispatchFlowClosed(flowClosedEntry);

    return true;
}

bool LogManager::processLogEntryProcStart(LogBuffer *logBuffer)
{
    LogEntryProcStart procStartEntry;
    logBuffer->readEntryProcStart(&procStartEntry);

    dispatchProcStart(procStartEntry);

    return true;
}

bool LogManager::processLogEntryProcExit(LogBuffer *logBuffer)
{
    LogEntryProcExit procExitEntry;
    logBuffer->readEntryProcPid(&procExitEntry);

    dispatchProcExit(procExitEntry);

    return true;
}

bool LogManager::processLogEntryError(LogBuffer *logBuffer, FortLogType logType)
{
    if (logBuffer->offset() < logBuffer->top()) {
        const auto data =
                QByteArray::fromRawData(logBuffer->array().constData() + logBuffer->offset(),
                        logBuffer->top() - logBuffer->offset());

        qCCritical(LC) << "Unknown Log entry:" << logType << logBuffer->offset() << logBuffer->top()
                       << data;
    }

    return false;
}
