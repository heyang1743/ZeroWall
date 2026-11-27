#ifndef ETWMONITOR_H
#define ETWMONITOR_H

#include <QHash>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QThread>
#include <QVector>

#include <array>
#include <memory>

#include <common/common_types.h>

struct EtwFlowKey
{
    bool isIPv6 = false;
    quint8 ipProto = 0;
    quint16 localPort = 0;
    quint16 remotePort = 0;
    quint32 pid = 0;
    ip_addr_t localIp = {};
    ip_addr_t remoteIp = {};

    bool operator==(const EtwFlowKey &o) const;
};

size_t qHash(const EtwFlowKey &k, size_t seed = 0) noexcept;

struct EtwFlowDelta
{
    quint64 flowId = 0;
    quint32 pid = 0;
    quint32 inBytes = 0;
    quint32 outBytes = 0;
    bool isNew = false;
    bool isClosed = false;
    EtwFlowKey key;
};

struct EtwProcDelta
{
    quint32 pid = 0;
    quint32 inBytes = 0;
    quint32 outBytes = 0;
};

struct EtwTrafficSnapshot
{
    QVector<EtwProcDelta> procDeltas;
    QVector<EtwFlowDelta> flowDeltas;
    QVector<EtwFlowDelta> closedFlows;
};

class EtwMonitor : public QObject
{
    Q_OBJECT

public:
    explicit EtwMonitor(QObject *parent = nullptr);
    ~EtwMonitor() override;

    bool isRunning() const { return m_sessionHandle != 0; }

    bool start();
    void stop();

    // Records a traffic sample (also callable from unit tests without ETW session)
    void recordTraffic(
            const EtwFlowKey &key, quint32 bytes, bool inbound, bool isConnect, bool isDisconnect);

    // Drains accumulated deltas since last flush (called every 500ms)
    EtwTrafficSnapshot takeTrafficSnapshot();

    void removeProcess(quint32 pid);

    void handleEventRecord(void *eventRecord);

signals:
    void processStarted(quint32 pid, quint32 parentPid, qint64 createTime, const QString &imagePath);
    void processExited(quint32 pid);

private:
    bool startSession();
    void stopSession();
    bool openTrace();
    void closeTrace();

    void handleProcessEvent(void *eventRecord);
    void handleNetworkEvent(void *eventRecord);

private:
    struct FlowState
    {
        quint64 flowId = 0;
        quint32 inBytes = 0;
        quint32 outBytes = 0;
        bool announced = false;
    };

    quint64 m_sessionHandle = 0;
    quint64 m_traceHandle = 0;
    std::unique_ptr<QThread> m_traceThread;

    QMutex m_mutex;
    quint64 m_nextFlowId = 1;
    QHash<quint32, QPair<quint32, quint32>> m_procBytes; // pid -> {in, out}
    QHash<EtwFlowKey, FlowState> m_flows;
    QVector<EtwFlowDelta> m_closedFlows;
};

#endif // ETWMONITOR_H
