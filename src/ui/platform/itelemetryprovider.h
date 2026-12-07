#ifndef ZEROWALL_PLATFORM_ITELEMETRYPROVIDER_H
#define ZEROWALL_PLATFORM_ITELEMETRYPROVIDER_H

#include <QString>
#include <QVector>

#include <engine/wfp/wfprulecompiler.h>

// Platform-neutral live flow, process, and blocked-connection telemetry provider.
// Windows: ETW + WFP NetEvent + IP Helper (TelemetryManager).
// Future macOS: NEFilterDataProvider + EndpointSecurity / libproc.
// Future Linux: eBPF + Netlink inet_diag.
class ITelemetryProvider
{
public:
    virtual ~ITelemetryProvider() = default;

    virtual QString backendName() const = 0;
    virtual bool start() = 0;
    virtual void stop() = 0;
    virtual bool isRunning() const = 0;

    virtual bool takePendingFlowTemplate(quint64 flowId, WfpTempAllow &outAllow) = 0;
    virtual void discardPendingFlowTemplates(const QVector<quint64> &flowIds) = 0;
    virtual void refreshRunningDynamicApps() = 0;
};

#endif // ZEROWALL_PLATFORM_ITELEMETRYPROVIDER_H
