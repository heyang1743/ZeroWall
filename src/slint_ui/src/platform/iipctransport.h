#pragma once

#include <functional>
#include <string>

#include "minijson.h"

// Platform-neutral asynchronous JSON-RPC IPC client contract.
// Windows: Named Pipe \\.\pipe\ZeroWallApi with mutual CNG HMAC-SHA384 authentication (ApiClient).
// Future macOS/Linux: Unix Domain Socket (/var/run/zerowall.sock) with peer cred verification.
class IIpcClient
{
public:
    using ResponseCallback = std::function<void(
            bool ok, const minijson::Value &result, const std::string &error)>;
    using EventCallback = std::function<void(
            const std::string &eventName, const minijson::Value &data)>;
    using ConnectionCallback = std::function<void(bool connected)>;

    virtual ~IIpcClient() = default;

    virtual const char *transportName() const = 0;

    virtual void setEventCallback(EventCallback cb) = 0;
    virtual void setConnectionCallback(ConnectionCallback cb) = 0;

    virtual void start() = 0;
    virtual void stop() = 0;

    virtual bool isConnected() const = 0;

    virtual void callAsync(const std::string &method, const minijson::Value &params,
            ResponseCallback cb) = 0;
};
