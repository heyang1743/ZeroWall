#ifndef TELEMETRYMANAGER_H
#define TELEMETRYMANAGER_H

#include <QHash>
#include <QObject>
#include <QSet>
#include <QTimer>

#include <engine/risk/processriskanalyzer.h>
#include <engine/wfp/wfprulecompiler.h>
#include <platform/itelemetryprovider.h>

#include "etwmonitor.h"
#include "wfpeventlistener.h"

class IFirewallEngine;

class TelemetryManager : public QObject, public ITelemetryProvider
{
    Q_OBJECT

public:
    explicit TelemetryManager(IFirewallEngine *firewallEngine, QObject *parent = nullptr);
    ~TelemetryManager() override;

    QString backendName() const override
    {
        return QStringLiteral("ETW + WFP NetEvent + IP Helper");
    }
    bool start() override;
    void stop() override;
    bool isRunning() const override { return m_running; }

    bool takePendingFlowTemplate(quint64 flowId, WfpTempAllow &outAllow) override;
    void discardPendingFlowTemplates(const QVector<quint64> &flowIds) override;
    void refreshRunningDynamicApps() override;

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

    IFirewallEngine *m_wfpBackend = nullptr;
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
