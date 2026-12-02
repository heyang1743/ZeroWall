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
}

bool ApiClient::tryConnect()
{
    HANDLE h = CreateFileW(
            PipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    // Zero-Trust Mutual Authentication: verify the pipe server is the legitimate ZeroWallSvc
    // (authoritative Windows SCM PID check — works from non-elevated Medium-IL UI without
    // needing SeDebugPrivilege) or the sibling elevated ZeroWall.exe in Portable/Headless mode.
    ULONG serverPid = 0;
    const BOOL gotServerPid = GetNamedPipeServerProcessId(h, &serverPid);
    const uint32_t svcPid = runningServiceProcessId();
    const bool verifiedByScm = (gotServerPid && serverPid != 0 && svcPid != 0 && serverPid == svcPid);

    if (!verifiedByScm) {
        const bool portable = isPortableMode();
        ZeroWallSecurity::PeerProcessInfo peerInfo = {};
        if (!ZeroWallSecurity::verifyNamedPipePeerProcess(h, /*isServerSide=*/false,
                    /*strictSameDir=*/true, /*requireSystemServer=*/false, /*expectedSha256=*/{},
                    peerInfo)) {
            CloseHandle(h);
            return false;
        }
        if (!portable && !peerInfo.isLocalSystem
                && peerInfo.integrityRid < SECURITY_MANDATORY_HIGH_RID) {
            CloseHandle(h);
            return false;
        }
    }

    DWORD mode = PIPE_READMODE_BYTE;
    SetNamedPipeHandleState(h, &mode, nullptr, nullptr);

    {
        std::lock_guard<std::mutex> lock(m_writeMutex);
        m_pipe = h;
    }
    m_connected.store(true);
    notifyConnection(true);
    return true;
}

bool ApiClient::writeRaw(const std::string &line)
{
    std::lock_guard<std::mutex> lock(m_writeMutex);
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

    if (cb) {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pending[id] = std::move(cb);
    }

    std::string wire = req.dump();
    wire.push_back('\n');
    if (!writeRaw(wire)) {
        ResponseCallback failedCb;
        {
            std::lock_guard<std::mutex> lock(m_pendingMutex);
            auto it = m_pending.find(id);
            if (it != m_pending.end()) {
                failedCb = std::move(it->second);
                m_pending.erase(it);
            }
        }
        if (failedCb) {
            failedCb(false, minijson::Value(), "Write to service pipe failed");
        }
    }
}

void ApiClient::handleLine(const std::string &line)
{
    minijson::Value msg;
    if (!minijson::parse(line, msg) || !msg.isObject()) {
        return;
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
        return;
    }

    if (msg.contains("id")) {
        const int64_t id = msg.get("id").asInt64();
        ResponseCallback cb;
        {
            std::lock_guard<std::mutex> lock(m_pendingMutex);
            auto it = m_pending.find(id);
            if (it != m_pending.end()) {
                cb = std::move(it->second);
                m_pending.erase(it);
            }
        }
        if (cb) {
            const bool ok = msg.get("ok").asBool(false);
            cb(ok, msg.get("result"), msg.get("error").asString());
        }
    }
}

void ApiClient::failAllPending(const std::string &reason)
{
    std::map<int64_t, ResponseCallback> pending;
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        pending.swap(m_pending);
    }
    for (auto &[id, cb] : pending) {
        if (cb) {
            cb(false, minijson::Value(), reason);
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
    HANDLE readEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::string buffer;
    char chunk[8192];

    while (!m_stop.load()) {
        if (!tryConnect()) {
            for (int i = 0; i < 15 && !m_stop.load(); ++i) {
                Sleep(100);
            }
            continue;
        }

        buffer.clear();
        while (!m_stop.load()) {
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

            buffer.append(chunk, bytesRead);
            size_t pos = 0;
            while ((pos = buffer.find('\n')) != std::string::npos) {
                std::string line = buffer.substr(0, pos);
                buffer.erase(0, pos + 1);
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (!line.empty()) {
                    handleLine(line);
                }
            }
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
