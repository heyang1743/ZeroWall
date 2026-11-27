#ifndef TELEMETRYMANAGER_H
#define TELEMETRYMANAGER_H

#include <QHash>
#include <QObject>
#include <QSet>
#include <QTimer>

#include <engine/risk/processriskanalyzer.h>
#include <engine/wfp/wfprulecompiler.h>

#include "etwmonitor.h"
#include "wfpeventlistener.h"

class WfpBackend;

class TelemetryManager : public QObject
{
    Q_OBJECT

public:
    explicit TelemetryManager(WfpBackend *wfpBackend, QObject *parent = nullptr);
    ~TelemetryManager() override;

    bool start();
    void stop();

    bool takePendingFlowTemplate(quint64 flowId, WfpTempAllow &outAllow);
    void discardPendingFlowTemplates(const QVector<quint64> &flowIds);
    void refreshRunningDynamicApps();

private slots:
    void onNetEvent(const WfpNetEventData &event);
    void onProcessStarted(
            quint32 pid, quint32 parentPid, qint64 createTime, const QString &imagePath);
    void onProcessExited(quint32 pid);
    void onFlushTick();

private:
    void seedInitialSnapshot();
    void ensureProcessLogged(quint32 pid, const QString &exePath);
    QString resolveProcessPath(quint32 pid);
    void checkDynamicWildcardOrInherit(quint32 pid, quint32 parentPid, const QString &exePath);
    bool evaluateAndRegisterUnknownApp(const QString &winPath, const QString &kernelPath,
            const ProcessRiskContext &riskCtx, bool isDropEvent);

private:
    bool m_running = false;
    bool m_hadFlowSpeeds = false;

    quint64 m_nextPendingFlowId = 0x8000000000000001ULL;

    WfpBackend *m_wfpBackend = nullptr;
    WfpEventListener m_wfpEvents;
    EtwMonitor m_etwMonitor;
    QTimer m_flushTimer;

    QHash<quint32, QString> m_procPaths;
    QHash<quint32, quint32> m_procParents;
    QSet<quint32> m_loggedStatProcs;
    QSet<QString> m_autoLearnedPaths;
    QHash<quint64, WfpTempAllow> m_pendingFlowTemplates;
};

#endif // TELEMETRYMANAGER_H
