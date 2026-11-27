#include "etwmonitor.h"

#include <QLoggingCategory>
#include <QtEndian>

#include <cstring>

#define WIN32_LEAN_AND_MEAN
#include <qt_windows.h>

#include <evntcons.h>
#include <evntrace.h>
#include <tdh.h>

#include <util/dateutil.h>

#ifndef EVENT_TRACE_USE_MS_FLUSH_TIMER
#    define EVENT_TRACE_USE_MS_FLUSH_TIMER 0x00000010
#endif

namespace {

const QLoggingCategory LC("engine.telemetry.etw");

// Microsoft-Windows-Kernel-Process {22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}
inline constexpr GUID KernelProcessProviderGuid = { 0x22fb2cd6, 0x0e7b, 0x422b,
    { 0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16 } };

// Microsoft-Windows-Kernel-Network {7dd42a49-5329-4832-8dfd-43d979153a88}
inline constexpr GUID KernelNetworkProviderGuid = { 0x7dd42a49, 0x5329, 0x4832,
    { 0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88 } };

inline constexpr ULONGLONG KeywordProcess = 0x10;
inline constexpr USHORT EventProcStart = 1;
inline constexpr USHORT EventProcStop = 2;

// Microsoft-Windows-Kernel-Network Event IDs
inline constexpr USHORT EventTcp4Send = 10;
inline constexpr USHORT EventTcp4Recv = 11;
inline constexpr USHORT EventTcp4Connect = 12;
inline constexpr USHORT EventTcp4Disconnect = 13;
inline constexpr USHORT EventTcp4Accept = 15;
inline constexpr USHORT EventTcp6Send = 26;
inline constexpr USHORT EventTcp6Recv = 27;
inline constexpr USHORT EventTcp6Connect = 28;
inline constexpr USHORT EventTcp6Disconnect = 29;
inline constexpr USHORT EventTcp6Accept = 31;
inline constexpr USHORT EventUdp4Send = 42;
inline constexpr USHORT EventUdp4Recv = 43;
inline constexpr USHORT EventUdp6Send = 58;
inline constexpr USHORT EventUdp6Recv = 59;

inline constexpr quint8 IpProtoTcp = 6;
inline constexpr quint8 IpProtoUdp = 17;

inline constexpr wchar_t TelemetrySessionName[] = L"ZeroWallTelemetry";

struct EtwSessionProps
{
    EVENT_TRACE_PROPERTIES props;
    wchar_t name[std::size(TelemetrySessionName)];
};

EtwSessionProps makeSessionProps()
{
    EtwSessionProps sp {};
    sp.props.Wnode.BufferSize = sizeof(EtwSessionProps);
    sp.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    sp.props.Wnode.ClientContext = 1;
    sp.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_USE_MS_FLUSH_TIMER;
    sp.props.FlushTimer = 100; // 100 ms flush on Windows 10/11
    sp.props.LoggerNameOffset = offsetof(EtwSessionProps, name);
    return sp;
}

void stopEtwSession(TRACEHANDLE handle)
{
    EtwSessionProps sp = makeSessionProps();
    ControlTraceW(handle, TelemetrySessionName, &sp.props, EVENT_TRACE_CONTROL_STOP);
}

ULONG startEtwSession(TRACEHANDLE &handle)
{
    EtwSessionProps sp = makeSessionProps();
    const ULONG res = StartTraceW(&handle, TelemetrySessionName, &sp.props);
    if (res != ERROR_ALREADY_EXISTS)
        return res;

    stopEtwSession(0);
    sp = makeSessionProps();
    return StartTraceW(&handle, TelemetrySessionName, &sp.props);
}

void runProcessTrace(TRACEHANDLE traceHandle)
{
    const ULONG res = ProcessTrace(&traceHandle, 1, nullptr, nullptr);
    if (res != ERROR_SUCCESS && res != ERROR_CANCELLED) {
        qCWarning(LC) << "ProcessTrace error:" << res;
    }
}

QByteArray readProp(PEVENT_RECORD ev, const wchar_t *name)
{
    PROPERTY_DATA_DESCRIPTOR desc {};
    desc.PropertyName = ULONGLONG(name);
    desc.ArrayIndex = ULONG_MAX;

    ULONG size = 0;
    if (TdhGetPropertySize(ev, 0, nullptr, 1, &desc, &size) != ERROR_SUCCESS || size == 0)
        return {};

    QByteArray data(int(size), Qt::Uninitialized);
    if (TdhGetProperty(ev, 0, nullptr, 1, &desc, size, reinterpret_cast<PBYTE>(data.data()))
            != ERROR_SUCCESS)
        return {};

    return data;
}

quint32 readPropU32(PEVENT_RECORD ev, const wchar_t *name, quint32 defVal = 0)
{
    const QByteArray data = readProp(ev, name);
    if (data.size() != sizeof(quint32))
        return defVal;

    return qFromLittleEndian<quint32>(data.constData());
}

quint16 readPropU16(PEVENT_RECORD ev, const wchar_t *name, quint16 defVal = 0)
{
    const QByteArray data = readProp(ev, name);
    if (data.size() != sizeof(quint16))
        return defVal;

    return qFromLittleEndian<quint16>(data.constData());
}

QString readPropString(PEVENT_RECORD ev, const wchar_t *name)
{
    const QByteArray data = readProp(ev, name);
    if (data.isEmpty())
        return {};

    const auto *chars = reinterpret_cast<const wchar_t *>(data.constData());
    const size_t len = wcsnlen(chars, size_t(data.size()) / sizeof(wchar_t));
    return QString::fromWCharArray(chars, qsizetype(len));
}

bool classifyNetEventId(USHORT id, bool &isIPv6, quint8 &proto, bool &inbound, bool &isConnect,
        bool &isDisconnect)
{
    isIPv6 = false;
    proto = IpProtoTcp;
    inbound = false;
    isConnect = false;
    isDisconnect = false;

    switch (id) {
    case EventTcp4Send:
        return true;
    case EventTcp4Recv:
        inbound = true;
        return true;
    case EventTcp4Connect:
        isConnect = true;
        return true;
    case EventTcp4Accept:
        inbound = true;
        isConnect = true;
        return true;
    case EventTcp4Disconnect:
        isDisconnect = true;
        return true;
    case EventTcp6Send:
        isIPv6 = true;
        return true;
    case EventTcp6Recv:
        isIPv6 = true;
        inbound = true;
        return true;
    case EventTcp6Connect:
        isIPv6 = true;
        isConnect = true;
        return true;
    case EventTcp6Accept:
        isIPv6 = true;
        inbound = true;
        isConnect = true;
        return true;
    case EventTcp6Disconnect:
        isIPv6 = true;
        isDisconnect = true;
        return true;
    case EventUdp4Send:
        proto = IpProtoUdp;
        return true;
    case EventUdp4Recv:
        proto = IpProtoUdp;
        inbound = true;
        return true;
    case EventUdp6Send:
        isIPv6 = true;
        proto = IpProtoUdp;
        return true;
    case EventUdp6Recv:
        isIPv6 = true;
        proto = IpProtoUdp;
        inbound = true;
        return true;
    default:
        return false;
    }
}

void WINAPI onEtwEventRecordCallback(PEVENT_RECORD eventRecord)
{
    if (!eventRecord || !eventRecord->UserContext)
        return;

    static_cast<EtwMonitor *>(eventRecord->UserContext)->handleEventRecord(eventRecord);
}

} // namespace

bool EtwFlowKey::operator==(const EtwFlowKey &o) const
{
    if (isIPv6 != o.isIPv6 || ipProto != o.ipProto || localPort != o.localPort
            || remotePort != o.remotePort || pid != o.pid)
        return false;

    if (!isIPv6)
        return localIp.v4 == o.localIp.v4 && remoteIp.v4 == o.remoteIp.v4;

    return std::memcmp(localIp.v6.data, o.localIp.v6.data, 16) == 0
            && std::memcmp(remoteIp.v6.data, o.remoteIp.v6.data, 16) == 0;
}

size_t qHash(const EtwFlowKey &k, size_t seed) noexcept
{
    size_t h = qHash(k.pid, seed) ^ qHash(k.localPort, seed + 1) ^ qHash(k.remotePort, seed + 2)
            ^ qHash(k.ipProto, seed + 3);
    if (!k.isIPv6) {
        h ^= qHash(k.localIp.v4, seed + 4) ^ qHash(k.remoteIp.v4, seed + 5);
    } else {
        h ^= qHashBits(k.localIp.v6.data, 16, seed + 6)
                ^ qHashBits(k.remoteIp.v6.data, 16, seed + 7);
    }
    return h;
}

EtwMonitor::EtwMonitor(QObject *parent) : QObject(parent) { }

EtwMonitor::~EtwMonitor()
{
    stop();
}

bool EtwMonitor::start()
{
    if (m_sessionHandle != 0)
        return true;

    if (!(startSession() && openTrace())) {
        stop();
        return false;
    }

    m_traceThread.reset(QThread::create(runProcessTrace, TRACEHANDLE(m_traceHandle)));
    m_traceThread->start();
    return true;
}

void EtwMonitor::stop()
{
    stopSession();
    closeTrace();

    if (m_traceThread) {
        m_traceThread->wait();
        m_traceThread.reset();
    }

    QMutexLocker locker(&m_mutex);
    m_procBytes.clear();
    m_flows.clear();
    m_closedFlows.clear();
}

bool EtwMonitor::startSession()
{
    TRACEHANDLE sessionHandle = 0;
    ULONG res = startEtwSession(sessionHandle);
    if (res != ERROR_SUCCESS) {
        qCWarning(LC) << "StartTraceW failed:" << res;
        return false;
    }

    m_sessionHandle = sessionHandle;

    res = EnableTraceEx2(sessionHandle, &KernelProcessProviderGuid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, KeywordProcess, 0, 0,
            nullptr);
    if (res != ERROR_SUCCESS) {
        qCWarning(LC) << "EnableTraceEx2 (Kernel-Process) failed:" << res;
    }

    res = EnableTraceEx2(sessionHandle, &KernelNetworkProviderGuid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0, nullptr);
    if (res != ERROR_SUCCESS) {
        qCWarning(LC) << "EnableTraceEx2 (Kernel-Network) failed:" << res;
    }

    return true;
}

void EtwMonitor::stopSession()
{
    if (m_sessionHandle == 0)
        return;

    stopEtwSession(TRACEHANDLE(m_sessionHandle));
    m_sessionHandle = 0;
}

bool EtwMonitor::openTrace()
{
    EVENT_TRACE_LOGFILEW logFile {};
    logFile.LoggerName = const_cast<LPWSTR>(TelemetrySessionName);
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = &onEtwEventRecordCallback;
    logFile.Context = this;

    const TRACEHANDLE traceHandle = OpenTraceW(&logFile);
    if (traceHandle == INVALID_PROCESSTRACE_HANDLE) {
        qCWarning(LC) << "OpenTraceW failed:" << GetLastError();
        return false;
    }

    m_traceHandle = traceHandle;
    return true;
}

void EtwMonitor::closeTrace()
{
    if (m_traceHandle == 0)
        return;

    CloseTrace(TRACEHANDLE(m_traceHandle));
    m_traceHandle = 0;
}

void EtwMonitor::handleEventRecord(void *eventRecord)
{
    auto *ev = static_cast<PEVENT_RECORD>(eventRecord);
    const GUID &provider = ev->EventHeader.ProviderId;

    if (IsEqualGUID(provider, KernelProcessProviderGuid)) {
        handleProcessEvent(ev);
    } else if (IsEqualGUID(provider, KernelNetworkProviderGuid)) {
        handleNetworkEvent(ev);
    }
}

void EtwMonitor::handleProcessEvent(void *eventRecord)
{
    auto *ev = static_cast<PEVENT_RECORD>(eventRecord);
    const USHORT id = ev->EventHeader.EventDescriptor.Id;

    if (id == EventProcStart) {
        const quint32 pid = readPropU32(ev, L"ProcessID", ev->EventHeader.ProcessId);
        const quint32 parentPid = readPropU32(ev, L"ParentProcessID", 0);
        const QString imageName = readPropString(ev, L"ImageName");
        const qint64 createTime = DateUtil::getUnixTime();
        if (pid != 0) {
            emit processStarted(pid, parentPid, createTime, imageName);
        }
    } else if (id == EventProcStop) {
        const quint32 pid = readPropU32(ev, L"ProcessID", ev->EventHeader.ProcessId);
        if (pid != 0) {
            removeProcess(pid);
            emit processExited(pid);
        }
    }
}

void EtwMonitor::handleNetworkEvent(void *eventRecord)
{
    auto *ev = static_cast<PEVENT_RECORD>(eventRecord);
    const USHORT id = ev->EventHeader.EventDescriptor.Id;

    bool isIPv6 = false;
    quint8 proto = 0;
    bool inbound = false;
    bool isConnect = false;
    bool isDisconnect = false;

    if (!classifyNetEventId(id, isIPv6, proto, inbound, isConnect, isDisconnect))
        return;

    const quint32 pid = readPropU32(ev, L"PID", ev->EventHeader.ProcessId);
    if (pid == 0)
        return;

    const quint32 bytes = readPropU32(ev, L"size", 0);
    const quint16 sPort = qFromBigEndian<quint16>(readPropU16(ev, L"sport", 0));
    const quint16 dPort = qFromBigEndian<quint16>(readPropU16(ev, L"dport", 0));

    EtwFlowKey key;
    key.isIPv6 = isIPv6;
    key.ipProto = proto;
    key.pid = pid;
    key.localPort = inbound ? dPort : sPort;
    key.remotePort = inbound ? sPort : dPort;

    const QByteArray sAddr = readProp(ev, L"saddr");
    const QByteArray dAddr = readProp(ev, L"daddr");
    const QByteArray &localAddr = inbound ? dAddr : sAddr;
    const QByteArray &remoteAddr = inbound ? sAddr : dAddr;

    if (!isIPv6) {
        if (localAddr.size() == 4) {
            key.localIp.v4 = qFromBigEndian<quint32>(localAddr.constData());
        }
        if (remoteAddr.size() == 4) {
            key.remoteIp.v4 = qFromBigEndian<quint32>(remoteAddr.constData());
        }
    } else {
        if (localAddr.size() == 16) {
            std::memcpy(key.localIp.v6.data, localAddr.constData(), 16);
        }
        if (remoteAddr.size() == 16) {
            std::memcpy(key.remoteIp.v6.data, remoteAddr.constData(), 16);
        }
    }

    recordTraffic(key, bytes, inbound, isConnect, isDisconnect);
}

void EtwMonitor::recordTraffic(
        const EtwFlowKey &key, quint32 bytes, bool inbound, bool isConnect, bool isDisconnect)
{
    Q_UNUSED(isConnect);

    QMutexLocker locker(&m_mutex);

    if (bytes > 0) {
        auto &procTraf = m_procBytes[key.pid];
        if (inbound) {
            procTraf.first += bytes;
        } else {
            procTraf.second += bytes;
        }
    }

    auto it = m_flows.find(key);
    if (isDisconnect) {
        if (it != m_flows.end()) {
            EtwFlowDelta closed;
            closed.flowId = it->flowId;
            closed.pid = key.pid;
            closed.inBytes = it->inBytes + (inbound ? bytes : 0);
            closed.outBytes = it->outBytes + (!inbound ? bytes : 0);
            closed.isClosed = true;
            closed.key = key;
            m_closedFlows.append(closed);
            m_flows.erase(it);
        }
        return;
    }

    if (it == m_flows.end()) {
        FlowState fs;
        fs.flowId = m_nextFlowId++;
        it = m_flows.insert(key, fs);
    }

    if (inbound) {
        it->inBytes += bytes;
    } else {
        it->outBytes += bytes;
    }
}

EtwTrafficSnapshot EtwMonitor::takeTrafficSnapshot()
{
    EtwTrafficSnapshot snap;

    QMutexLocker locker(&m_mutex);

    for (auto it = m_procBytes.begin(); it != m_procBytes.end(); ++it) {
        if (it.value().first > 0 || it.value().second > 0) {
            snap.procDeltas.append({ it.key(), it.value().first, it.value().second });
        }
    }
    m_procBytes.clear();

    for (auto it = m_flows.begin(); it != m_flows.end(); ++it) {
        const bool isNew = !it->announced;
        if (isNew || it->inBytes > 0 || it->outBytes > 0) {
            EtwFlowDelta fd;
            fd.flowId = it->flowId;
            fd.pid = it.key().pid;
            fd.inBytes = it->inBytes;
            fd.outBytes = it->outBytes;
            fd.isNew = isNew;
            fd.key = it.key();
            snap.flowDeltas.append(fd);

            it->announced = true;
            it->inBytes = 0;
            it->outBytes = 0;
        }
    }

    snap.closedFlows.swap(m_closedFlows);
    return snap;
}

void EtwMonitor::removeProcess(quint32 pid)
{
    QMutexLocker locker(&m_mutex);

    for (auto it = m_flows.begin(); it != m_flows.end();) {
        if (it.key().pid == pid) {
            EtwFlowDelta closed;
            closed.flowId = it->flowId;
            closed.pid = pid;
            closed.inBytes = it->inBytes;
            closed.outBytes = it->outBytes;
            closed.isClosed = true;
            closed.key = it.key();
            m_closedFlows.append(closed);
            it = m_flows.erase(it);
        } else {
            ++it;
        }
    }
}
