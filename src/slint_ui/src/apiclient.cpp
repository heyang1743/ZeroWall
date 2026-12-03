#include "apiclient.h"

#include <common/processhardening.h>

#include <windows.h>
#include <shellapi.h>

#include <chrono>
#include <filesystem>

namespace {

constexpr wchar_t PipeName[] = L"\\\\.\\pipe\\ZeroWallApi";
constexpr wchar_t ServiceName[] = L"ZeroWallSvc";

std::wstring siblingFile(const wchar_t *fileName)
{
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return fileName;
    }
    std::filesystem::path p(buf);
    p.replace_filename(fileName);
    return p.wstring();
}

std::wstring siblingBackendExe()
{
    return siblingFile(L"ZeroWall.exe");
}

uint32_t runningServiceProcessId()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return 0;
    }
    SC_HANDLE svc = OpenServiceW(scm, ServiceName, SERVICE_QUERY_STATUS);
    uint32_t pid = 0;
    if (svc) {
        SERVICE_STATUS_PROCESS ssp = {};
        DWORD needed = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                    reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)
                && ssp.dwCurrentState == SERVICE_RUNNING) {
            pid = ssp.dwProcessId;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return pid;
}

bool runBackendElevated(const wchar_t *args, bool waitForExit = true)
{
    const std::wstring exe = siblingBackendExe();
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.fMask = waitForExit ? SEE_MASK_NOCLOSEPROCESS : 0;
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = args;
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei)) {
        return false;
    }
    if (waitForExit && sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 10000);
        CloseHandle(sei.hProcess);
    }
    return true;
}

} // namespace

ApiClient::ApiClient() = default;

ApiClient::~ApiClient()
{
    stop();
}

void ApiClient::setEventCallback(EventCallback cb)
{
    std::lock_guard<std::mutex> lock(m_cbMutex);
    m_eventCb = std::move(cb);
}

void ApiClient::setConnectionCallback(ConnectionCallback cb)
{
    std::lock_guard<std::mutex> lock(m_cbMutex);
    m_connCb = std::move(cb);
}

void ApiClient::start()
{
    if (m_thread.joinable()) {
        return;
    }
    m_stop.store(false);
    m_thread = std::thread(&ApiClient::ioThreadMain, this);
}

void ApiClient::stop()
{
    m_stop.store(true);
    closePipe();
    if (m_thread.joinable()) {
        m_thread.join();
    }
    failAllPending("Client stopped");
}

void ApiClient::closePipe()
{
    std::lock_guard<std::mutex> lock(m_writeMutex);
    if (m_pipe && m_pipe != INVALID_HANDLE_VALUE) {
        HANDLE h = static_cast<HANDLE>(m_pipe);
        CancelIoEx(h, nullptr);
        CloseHandle(h);
        m_pipe = nullptr;
    }
    ZeroWallSecurity::secureZeroString(m_sessionKey);
    ZeroWallSecurity::secureZeroString(m_authToken);
    m_clientSeq = 0;
}

bool ApiClient::readLineWithTimeout(void *handle, void *eventHandle, std::string &buffer,
        std::string &outLine, uint32_t timeoutMs)
{
    constexpr size_t MaxHandshakeBufferBytes = 64 * 1024;
    HANDLE h = static_cast<HANDLE>(handle);
    HANDLE ev = static_cast<HANDLE>(eventHandle);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    char chunk[2048];

    for (;;) {
        const size_t nl = buffer.find('\n');
        if (nl != std::string::npos) {
            outLine = buffer.substr(0, nl);
            buffer.erase(0, nl + 1);
            if (!outLine.empty() && outLine.back() == '\r') {
                outLine.pop_back();
            }
            return true;
        }
        if (buffer.size() > MaxHandshakeBufferBytes || m_stop.load()) {
            return false;
        }

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        const DWORD remainMs = static_cast<DWORD>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

        ResetEvent(ev);
        OVERLAPPED ov = {};
        ov.hEvent = ev;
        DWORD bytesRead = 0;
        BOOL ok = ReadFile(h, chunk, sizeof(chunk), &bytesRead, &ov);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                const DWORD wait = WaitForSingleObject(ev, remainMs > 200 ? 200 : remainMs);
                if (wait == WAIT_TIMEOUT) {
                    CancelIoEx(h, &ov);
                    // Reap canceled I/O before reusing stack OVERLAPPED
                    GetOverlappedResult(h, &ov, &bytesRead, TRUE);
                    if (bytesRead > 0) {
                        buffer.append(chunk, bytesRead);
                    }
                    continue;
                }
                if (wait != WAIT_OBJECT_0 || !GetOverlappedResult(h, &ov, &bytesRead, FALSE)) {
                    return false;
                }
            } else {
                return false;
            }
        }
        if (bytesRead == 0) {
            return false;
        }
        buffer.append(chunk, bytesRead);
    }
}

bool ApiClient::tryConnect(std::string &outLeftoverBuffer)
{
    outLeftoverBuffer.clear();

    HANDLE h = CreateFileW(
            PipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    // Zero-Trust Mutual Authentication: verify the pipe server is the legitimate ZeroWallSvc
    // (authoritative Windows SCM PID check — works from non-elevated Medium-IL UI without
    // needing SeDebugPrivilege) or the sibling elevated ZeroWall.exe in Portable/Headless mode.
    const std::string expectedBackendSha =
            ZeroWallSecurity::computeFileSha256Hex(siblingBackendExe());
    const std::string selfClientSha =
            ZeroWallSecurity::computeFileSha256Hex(ZeroWallSecurity::currentExecutablePath());
    if (expectedBackendSha.size() != 64 || selfClientSha.size() != 64) {
        CloseHandle(h);
        return false;
    }

    ULONG serverPid = 0;
    const BOOL gotServerPid = GetNamedPipeServerProcessId(h, &serverPid);
    const uint32_t svcPid = runningServiceProcessId();
    const bool verifiedByScm = (gotServerPid && serverPid != 0 && svcPid != 0 && serverPid == svcPid);

    if (!verifiedByScm) {
        const bool portable = isPortableMode();
        ZeroWallSecurity::PeerProcessInfo peerInfo = {};
        if (!ZeroWallSecurity::verifyNamedPipePeerProcess(h, /*isServerSide=*/false,
                    /*strictSameDir=*/true, /*requireSystemServer=*/false, expectedBackendSha,
                    peerInfo)) {
            CloseHandle(h);
            return false;
        }
        if (!portable && !peerInfo.isLocalSystem
                && peerInfo.integrityRid < SECURITY_MANDATORY_HIGH_RID) {
            CloseHandle(h);
            return false;
        }
        serverPid = peerInfo.pid;
    }

    DWORD mode = PIPE_READMODE_BYTE;
    SetNamedPipeHandleState(h, &mode, nullptr, nullptr);

    // Step 2: Mutual cryptographic handshake (CNG HMAC-SHA256 ephemeral session key binding)
    HANDLE hsEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hsEvent) {
        CloseHandle(h);
        return false;
    }

    std::string hsBuf;
    std::string challengeLine;
    if (!readLineWithTimeout(h, hsEvent, hsBuf, challengeLine, 3000)) {
        CloseHandle(hsEvent);
        CloseHandle(h);
        return false;
    }

    minijson::Value chMsg;
    if (!minijson::parse(challengeLine, chMsg) || !chMsg.isObject()
            || chMsg.get("type").asString() != "auth.challenge") {
        CloseHandle(hsEvent);
        CloseHandle(h);
        return false;
    }

    const std::string sessionId = chMsg.get("sessionId").asString();
    const std::string serverNonce = chMsg.get("serverNonce").asString();
    const std::string clientNonce = ZeroWallSecurity::randomHexBytes(32);
    if (sessionId.size() != 32 || serverNonce.size() != 64 || clientNonce.size() != 64) {
        CloseHandle(hsEvent);
        CloseHandle(h);
        return false;
    }

    std::string sessionKey = ZeroWallSecurity::deriveIpcSessionKey(serverNonce, clientNonce,
            static_cast<uint32_t>(serverPid), static_cast<uint32_t>(GetCurrentProcessId()),
            expectedBackendSha, selfClientSha);
    if (sessionKey.size() != ZeroWallSecurity::IpcSessionKeyBytes) {
        CloseHandle(hsEvent);
        CloseHandle(h);
        return false;
    }

    const std::string clientProof = ZeroWallSecurity::computeIpcHandshakeProof(
            sessionKey, "C2S_AUTH", sessionId, serverNonce, clientNonce);
    const std::string expectedServerProof = ZeroWallSecurity::computeIpcHandshakeProof(
            sessionKey, "S2C_AUTH", sessionId, clientNonce, serverNonce);

    minijson::Value hsReq = minijson::Value::object();
    hsReq.set("type", std::string("auth.handshake"));
    hsReq.set("sessionId", sessionId);
    hsReq.set("clientNonce", clientNonce);
    hsReq.set("proof", clientProof);
    std::string hsWire = hsReq.dump();
    hsWire.push_back('\n');

    {
        OVERLAPPED ov = {};
        ov.hEvent = hsEvent;
        ResetEvent(hsEvent);
        DWORD written = 0;
        BOOL wok = WriteFile(h, hsWire.data(), static_cast<DWORD>(hsWire.size()), &written, &ov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(hsEvent, 3000) == WAIT_OBJECT_0) {
                wok = GetOverlappedResult(h, &ov, &written, FALSE);
            } else {
                CancelIoEx(h, &ov);
                GetOverlappedResult(h, &ov, &written, TRUE);
                wok = FALSE;
            }
        }
        if (!wok || written != hsWire.size()) {
            ZeroWallSecurity::secureZeroString(sessionKey);
            CloseHandle(hsEvent);
            CloseHandle(h);
            return false;
        }
    }

    std::string okLine;
    if (!readLineWithTimeout(h, hsEvent, hsBuf, okLine, 3000)) {
        ZeroWallSecurity::secureZeroString(sessionKey);
        CloseHandle(hsEvent);
        CloseHandle(h);
        return false;
    }
    CloseHandle(hsEvent);

    minijson::Value okMsg;
    if (!minijson::parse(okLine, okMsg) || !okMsg.isObject()
            || okMsg.get("type").asString() != "auth.ok"
            || !ZeroWallSecurity::constantTimeEquals(okMsg.get("sessionId").asString(), sessionId)
            || !ZeroWallSecurity::constantTimeEquals(
                    okMsg.get("serverProof").asString(), expectedServerProof)) {
        ZeroWallSecurity::secureZeroString(sessionKey);
        CloseHandle(h);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(m_writeMutex);
        m_pipe = h;
        m_sessionKey = std::move(sessionKey);
        ZeroWallSecurity::secureZeroString(m_authToken);
        m_clientSeq = 0;
    }
    m_lastServerSeq = 0;
    outLeftoverBuffer = std::move(hsBuf);
    m_connected.store(true);
    notifyConnection(true);
    return true;
}

bool ApiClient::writeRawLocked(const std::string &line)
{
    if (!m_pipe || m_pipe == INVALID_HANDLE_VALUE) {
        return false;
    }

    HANDLE h = static_cast<HANDLE>(m_pipe);
    OVERLAPPED ov = {};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) {
        return false;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &written, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        DWORD wait = WaitForSingleObject(ov.hEvent, 3000);
        if (wait == WAIT_OBJECT_0) {
            ok = GetOverlappedResult(h, &ov, &written, FALSE);
        } else {
            CancelIoEx(h, &ov);
            GetOverlappedResult(h, &ov, &written, TRUE);
            ok = FALSE;
        }
    }
    CloseHandle(ov.hEvent);
    return ok && written == line.size();
}

void ApiClient::callAsync(
        const std::string &method, const minijson::Value &params, ResponseCallback cb)
{
    if (!m_connected.load()) {
        if (cb) {
            cb(false, minijson::Value(), "Service not connected");
        }
        return;
    }

    const int64_t id = m_nextId.fetch_add(1);
    minijson::Value req = minijson::Value::object();
    req.set("id", id);
    req.set("method", method);
    if (params.isObject()) {
        req.set("params", params);
    }

    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pending[id] = PendingCall{ method, std::move(cb) };
    }

    bool writeOk = false;
    {
        std::lock_guard<std::mutex> lock(m_writeMutex);
        if (m_pipe && m_pipe != INVALID_HANDLE_VALUE
                && m_sessionKey.size() == ZeroWallSecurity::IpcSessionKeyBytes) {
            if (!m_authToken.empty()) {
                req.set("authToken", m_authToken);
            }
            const std::string innerPayload = req.dump();
            const uint64_t seq = ++m_clientSeq;
            const std::string mac = ZeroWallSecurity::computeIpcFrameMac(
                    m_sessionKey, "C2S", seq, innerPayload);
            if (mac.size() == ZeroWallSecurity::IpcMacHexLen) {
                minijson::Value env = minijson::Value::object();
                env.set("seq", static_cast<int64_t>(seq));
                env.set("payload", innerPayload);
                env.set("mac", mac);
                std::string wire = env.dump();
                wire.push_back('\n');
                writeOk = writeRawLocked(wire);
            }
        }
    }

    if (!writeOk) {
        ResponseCallback failedCb;
        {
            std::lock_guard<std::mutex> lock(m_pendingMutex);
            auto it = m_pending.find(id);
            if (it != m_pending.end()) {
                failedCb = std::move(it->second.cb);
                m_pending.erase(it);
            }
        }
        if (failedCb) {
            failedCb(false, minijson::Value(), "Write to service pipe failed");
        }
    }
}

bool ApiClient::handleLine(const std::string &line)
{
    minijson::Value env;
    if (!minijson::parse(line, env) || !env.isObject()) {
        return false;
    }

    // Verify anti-replay seq & per-message HMAC-SHA384 (CNSA 2.0) from server
    const int64_t seqSigned = env.get("seq").asInt64(0);
    const uint64_t seq = (seqSigned > 0) ? static_cast<uint64_t>(seqSigned) : 0;
    const std::string payload = env.get("payload").asString();
    const std::string mac = env.get("mac").asString();
    if (seq == 0 || seq <= m_lastServerSeq || payload.empty()
            || mac.size() != ZeroWallSecurity::IpcMacHexLen) {
        return false;
    }

    std::string sessionKeyCopy;
    {
        std::lock_guard<std::mutex> lock(m_writeMutex);
        sessionKeyCopy = m_sessionKey;
    }
    const std::string expectedMac =
            ZeroWallSecurity::computeIpcFrameMac(sessionKeyCopy, "S2C", seq, payload);
    ZeroWallSecurity::secureZeroString(sessionKeyCopy);
    if (!ZeroWallSecurity::constantTimeEquals(mac, expectedMac)) {
        return false;
    }
    m_lastServerSeq = seq;

    minijson::Value msg;
    if (!minijson::parse(payload, msg) || !msg.isObject()) {
        return true;
    }

    if (msg.contains("event")) {
        EventCallback cb;
        {
            std::lock_guard<std::mutex> lock(m_cbMutex);
            cb = m_eventCb;
        }
        if (cb) {
            cb(msg.get("event").asString(), msg.get("data"));
        }
        return true;
    }

    if (msg.contains("id")) {
        const int64_t id = msg.get("id").asInt64();
        PendingCall call;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_pendingMutex);
            auto it = m_pending.find(id);
            if (it != m_pending.end()) {
                call = std::move(it->second);
                m_pending.erase(it);
                found = true;
            }
        }
        if (found) {
            const bool ok = msg.get("ok").asBool(false);
            const minijson::Value &res = msg.get("result");
            if (ok && res.isObject()) {
                if (call.method == "security.lock") {
                    std::lock_guard<std::mutex> lock(m_writeMutex);
                    ZeroWallSecurity::secureZeroString(m_authToken);
                } else if (res.contains("sessionToken")) {
                    std::lock_guard<std::mutex> lock(m_writeMutex);
                    ZeroWallSecurity::secureZeroString(m_authToken);
                    m_authToken = res.get("sessionToken").asString();
                }
            }
            if (call.cb) {
                call.cb(ok, res, msg.get("error").asString());
            }
        }
    }
    return true;
}

void ApiClient::failAllPending(const std::string &reason)
{
    std::map<int64_t, PendingCall> pending;
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        pending.swap(m_pending);
    }
    for (auto &[id, call] : pending) {
        if (call.cb) {
            call.cb(false, minijson::Value(), reason);
        }
    }
}

void ApiClient::notifyConnection(bool connected)
{
    ConnectionCallback cb;
    {
        std::lock_guard<std::mutex> lock(m_cbMutex);
        cb = m_connCb;
    }
    if (cb) {
        cb(connected);
    }
}

void ApiClient::ioThreadMain()
{
    constexpr size_t MaxBufferBytes = 4 * 1024 * 1024;
    HANDLE readEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::string buffer;
    char chunk[8192];

    while (!m_stop.load()) {
        if (!tryConnect(buffer)) {
            for (int i = 0; i < 15 && !m_stop.load(); ++i) {
                Sleep(100);
            }
            continue;
        }

        bool channelBroken = false;
        auto drainLines = [&]() {
            size_t pos = 0;
            while ((pos = buffer.find('\n')) != std::string::npos) {
                std::string line = buffer.substr(0, pos);
                buffer.erase(0, pos + 1);
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (!line.empty()) {
                    if (!handleLine(line)) {
                        channelBroken = true;
                        break;
                    }
                }
            }
        };

        // Process any pipelined frames received right after auth.ok
        drainLines();

        while (!m_stop.load() && !channelBroken) {
            HANDLE h = nullptr;
            {
                std::lock_guard<std::mutex> lock(m_writeMutex);
                h = static_cast<HANDLE>(m_pipe);
            }
            if (!h || h == INVALID_HANDLE_VALUE) {
                break;
            }

            ResetEvent(readEvent);
            OVERLAPPED ov = {};
            ov.hEvent = readEvent;
            DWORD bytesRead = 0;

            BOOL ok = ReadFile(h, chunk, sizeof(chunk), &bytesRead, &ov);
            if (!ok) {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    DWORD wait = WaitForSingleObject(readEvent, 500);
                    while (wait == WAIT_TIMEOUT && !m_stop.load()) {
                        wait = WaitForSingleObject(readEvent, 500);
                    }
                    if (m_stop.load()) {
                        CancelIoEx(h, &ov);
                        GetOverlappedResult(h, &ov, &bytesRead, TRUE);
                        break;
                    }
                    if (!GetOverlappedResult(h, &ov, &bytesRead, FALSE)) {
                        break;
                    }
                } else {
                    break;
                }
            }

            if (bytesRead == 0) {
                break;
            }

            if (buffer.size() + bytesRead > MaxBufferBytes) {
                break;
            }
            buffer.append(chunk, bytesRead);
            drainLines();
        }

        m_connected.store(false);
        closePipe();
        failAllPending("Service disconnected");
        if (!m_stop.load()) {
            notifyConnection(false);
        }
    }

    if (readEvent) {
        CloseHandle(readEvent);
    }
}

bool ApiClient::isPortableMode()
{
    const std::wstring marker = siblingFile(L"README.portable");
    const DWORD attrs = GetFileAttributesW(marker.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool ApiClient::isServiceInstalled()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, ServiceName, SERVICE_QUERY_STATUS);
    bool installed = (svc != nullptr);
    if (svc) {
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return installed;
}

bool ApiClient::isServiceRunning()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, ServiceName, SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS status = {};
        if (QueryServiceStatus(svc, &status)) {
            running = (status.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

bool ApiClient::requestStartPortableBackend()
{
    const std::wstring args = L"--headless --parent-pid " + std::to_wstring(GetCurrentProcessId());
    return runBackendElevated(args.c_str(), /*waitForExit=*/false);
}

bool ApiClient::requestStartService()
{
    return runBackendElevated(L"-i run-service", /*waitForExit=*/true);
}

bool ApiClient::requestStopService()
{
    return runBackendElevated(L"-s", /*waitForExit=*/true);
}

bool ApiClient::requestInstallService()
{
    return runBackendElevated(L"-i service", /*waitForExit=*/true);
}

bool ApiClient::requestUninstallService()
{
    return runBackendElevated(L"-u service", /*waitForExit=*/true);
}
