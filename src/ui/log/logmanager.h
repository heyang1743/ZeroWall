#ifndef LOGMANAGER_H
#define LOGMANAGER_H

#include <QObject>

#include <common/fortdef.h>
#include <util/ioc/iocservice.h>

class LogBuffer;
class LogEntryApp;
class LogEntryConn;
class LogEntryFlowClosed;
class LogEntryFlowTraf;
class LogEntryProcExit;
class LogEntryProcKill;
class LogEntryProcNew;
class LogEntryProcStart;
class LogEntryStatTraf;
class LogEntryTime;

struct ProcessIpKey;

class LogManager : public QObject, public IocService
{
    Q_OBJECT

public:
    explicit LogManager(QObject *parent = nullptr);

    bool isActive() const { return m_active; }
    virtual void setActive(bool active);

    QString errorMessage() const { return m_errorMessage; }
    void setErrorMessage(const QString &errorMessage);

    void setUp() override;
    void tearDown() override;

public slots:
    void processLogBuffer(LogBuffer *logBuffer, bool success = true, quint32 errorCode = 0);

    void dispatchApp(const LogEntryApp &appEntry);
    void dispatchConn(const LogEntryConn &connEntry);
    void dispatchProcNew(const LogEntryProcNew &procNewEntry);
    void dispatchStatTraf(const LogEntryStatTraf &statTrafEntry);
    void dispatchTime(const LogEntryTime &timeEntry);
    void dispatchProcKill(const LogEntryProcKill &procKillEntry);
    void dispatchFlowTraf(const LogEntryFlowTraf &flowTrafEntry);
    void dispatchFlowClosed(const LogEntryFlowClosed &flowClosedEntry);
    void dispatchProcStart(const LogEntryProcStart &procStartEntry);
    void dispatchProcExit(const LogEntryProcExit &procExitEntry);
    void commitActivityChanges();

signals:
    void activeChanged(bool active);
    void errorMessageChanged();
    void systemTimeChanged();

private slots:
    // The DNS Client's answer came after the connections' logging
    void updateConnHost(const ProcessIpKey &key, const QString &name);

private:
    qint64 currentUnixTime() const;
    void setCurrentUnixTime(qint64 unixTime);

    void processLogEntries(LogBuffer *logBuffer);
    bool processLogEntry(LogBuffer *logBuffer, FortLogType logType);
    bool processLogEntryApp(LogBuffer *logBuffer);
    bool processLogEntryConn(LogBuffer *logBuffer);
    void logStatConn(const LogEntryConn &connEntry);
    bool fillConnProcPaths(LogEntryConn &connEntry) const;
    bool processLogEntryProcNew(LogBuffer *logBuffer);
    bool processLogEntryStatTraf(LogBuffer *logBuffer);
    bool processLogEntryTime(LogBuffer *logBuffer);
    bool processLogEntryProcKill(LogBuffer *logBuffer);
    bool processLogEntryFlowTraf(LogBuffer *logBuffer);
    bool processLogEntryFlowClosed(LogBuffer *logBuffer);
    bool processLogEntryProcStart(LogBuffer *logBuffer);
    bool processLogEntryProcExit(LogBuffer *logBuffer);
    bool processLogEntryError(LogBuffer *logBuffer, FortLogType logType);

private:
    bool m_active = false;

    QString m_errorMessage;

    qint64 m_currentUnixTime = 0;
};

#endif // LOGMANAGER_H
