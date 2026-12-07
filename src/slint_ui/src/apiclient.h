#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include "minijson.h"
#include "platform/iipctransport.h"

// Pure Win32 Named-Pipe JSON-RPC client connecting to \\.\pipe\ZeroWallApi.
// Zero Qt dependency; keeps UI memory overhead minimal.
class ApiClient : public IIpcClient
{
public:
    using ResponseCallback = IIpcClient::ResponseCallback;
    using EventCallback = IIpcClient::EventCallback;
    using ConnectionCallback = IIpcClient::ConnectionCallback;

    ApiClient();
    ~ApiClient() override;

    ApiClient(const ApiClient &) = delete;
    ApiClient &operator=(const ApiClient &) = delete;

    const char *transportName() const override { return "Windows Named Pipe (HMAC-SHA384)"; }

    void setEventCallback(EventCallback cb) override;
    void setConnectionCallback(ConnectionCallback cb) override;

    void start() override;
    void stop() override;

    bool isConnected() const override { return m_connected.load(); }

    // Asynchronous JSON-RPC call (safe from UI thread; callback runs on reader/worker thread).
    void callAsync(const std::string &method, const minijson::Value &params,
            ResponseCallback cb) override;

    // Portable & Windows Service lifecycle helpers.
    static bool isPortableMode();
    static bool isServiceInstalled();
    static bool isServiceRunning();
    static bool requestStartPortableBackend();
    static bool requestStartService();
    static bool requestStopService();
    static bool requestInstallService();
    static bool requestUninstallService();

private:
    struct PendingCall
    {
        std::string method;
        ResponseCallback cb;
    };

    void ioThreadMain();
    bool tryConnect(std::string &outLeftoverBuffer);
    bool readLineWithTimeout(void *handle, void *eventHandle, std::string &buffer,
            std::string &outLine, uint32_t timeoutMs);
    void closePipe();
    bool writeRawLocked(const std::string &line);
    bool handleLine(const std::string &line);
    void failAllPending(const std::string &reason);
    void notifyConnection(bool connected);

    std::atomic<bool> m_stop { false };
    std::atomic<bool> m_connected { false };
    std::atomic<int64_t> m_nextId { 1 };

    void *m_pipe = nullptr; // HANDLE
    std::mutex m_writeMutex;
    std::string m_sessionKey; // 32 raw bytes, wiped on disconnect
    std::string m_authToken; // Per-connection master-password session token, wiped on disconnect
    uint64_t m_clientSeq = 0; // Guarded by m_writeMutex (strict wire ordering)
    uint64_t m_lastServerSeq = 0; // Accessed only on IO reader thread

    std::mutex m_pendingMutex;
    std::map<int64_t, PendingCall> m_pending;

    std::mutex m_cbMutex;
    EventCallback m_eventCb;
    ConnectionCallback m_connCb;

    std::thread m_thread;
};
