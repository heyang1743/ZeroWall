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

// Pure Win32 Named-Pipe JSON-RPC client connecting to \\.\pipe\ZeroWallApi.
// Zero Qt dependency; keeps UI memory overhead minimal.
class ApiClient
{
public:
    using ResponseCallback = std::function<void(bool ok, const minijson::Value &result, const std::string &error)>;
    using EventCallback = std::function<void(const std::string &eventName, const minijson::Value &data)>;
    using ConnectionCallback = std::function<void(bool connected)>;

    ApiClient();
    ~ApiClient();

    ApiClient(const ApiClient &) = delete;
    ApiClient &operator=(const ApiClient &) = delete;

    void setEventCallback(EventCallback cb);
    void setConnectionCallback(ConnectionCallback cb);

    void start();
    void stop();

    bool isConnected() const { return m_connected.load(); }

    // Asynchronous JSON-RPC call (safe from UI thread; callback runs on reader/worker thread).
    void callAsync(const std::string &method, const minijson::Value &params, ResponseCallback cb);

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
