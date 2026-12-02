#include "processhardening.h"

#include <bcrypt.h>

#include <algorithm>
#include <cwctype>
#include <vector>

namespace ZeroWallSecurity {

namespace {

ProcessHardeningReport g_report = {};

std::wstring toLowerCopy(std::wstring s)
{
    std::transform(s.begin(), s.end(), s.begin(),
            [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return s;
}

std::wstring normalizePath(const std::wstring &raw)
{
    if (raw.empty())
        return {};

    std::wstring s = raw;
    if (s.rfind(L"\\\\?\\", 0) == 0) {
        s.erase(0, 4);
    }
    for (wchar_t &ch : s) {
        if (ch == L'/')
            ch = L'\\';
    }
    while (s.size() > 3 && s.back() == L'\\') {
        s.pop_back();
    }
    return toLowerCopy(s);
}

std::wstring parentDirOf(const std::wstring &normalizedPath)
{
    const size_t pos = normalizedPath.find_last_of(L'\\');
    if (pos == std::wstring::npos)
        return {};
    return normalizedPath.substr(0, pos);
}

std::wstring fileNameOf(const std::wstring &normalizedPath)
{
    const size_t pos = normalizedPath.find_last_of(L'\\');
    if (pos == std::wstring::npos)
        return normalizedPath;
    return normalizedPath.substr(pos + 1);
}

bool queryProcessTokenInfo(
        HANDLE proc, uint32_t &outIntegrityRid, bool &outIsSystem, bool *outAccessDenied = nullptr)
{
    outIntegrityRid = 0;
    outIsSystem = false;
    if (outAccessDenied) {
        *outAccessDenied = false;
    }

    HANDLE token = nullptr;
    if (!OpenProcessToken(proc, TOKEN_QUERY, &token)) {
        if (outAccessDenied && GetLastError() == ERROR_ACCESS_DENIED) {
            *outAccessDenied = true;
        }
        return false;
    }

    // 1. Integrity level
    DWORD needed = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &needed);
    if (needed > 0) {
        std::vector<BYTE> buf(needed);
        if (GetTokenInformation(token, TokenIntegrityLevel, buf.data(), needed, &needed)) {
            const auto *tml = reinterpret_cast<const TOKEN_MANDATORY_LABEL *>(buf.data());
            if (tml->Label.Sid) {
                const PUCHAR countPtr = GetSidSubAuthorityCount(tml->Label.Sid);
                if (countPtr && *countPtr > 0) {
                    outIntegrityRid = *GetSidSubAuthority(tml->Label.Sid, *countPtr - 1);
                }
            }
        }
    }

    // 2. LocalSystem check
    needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed > 0) {
        std::vector<BYTE> buf(needed);
        if (GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) {
            const auto *tu = reinterpret_cast<const TOKEN_USER *>(buf.data());
            if (tu->User.Sid) {
                outIsSystem = (IsWellKnownSid(tu->User.Sid, WinLocalSystemSid) != FALSE);
            }
        }
    }

    CloseHandle(token);
    return true;
}

} // namespace

std::wstring currentExecutablePath()
{
    std::vector<wchar_t> buf(MAX_PATH);
    for (;;) {
        const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0)
            return {};
        if (len < buf.size()) {
            return normalizePath(std::wstring(buf.data(), len));
        }
        buf.resize(buf.size() * 2);
        if (buf.size() > 32768)
            return {};
    }
}

std::wstring currentExecutableDir()
{
    return parentDirOf(currentExecutablePath());
}

bool isCurrentProcessSystem()
{
    uint32_t rid = 0;
    bool isSys = false;
    queryProcessTokenInfo(GetCurrentProcess(), rid, isSys);
    return isSys;
}

ProcessHardeningReport applyProcessHardening(bool isServiceOrHeadless)
{
    (void) isServiceOrHeadless;
    ProcessHardeningReport rep = {};
    rep.applied = true;

    // 1. Defeat DLL Search Order Hijacking (removes CWD from DLL search path)
    const BOOL dirOk = SetDefaultDllDirectories(
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    const BOOL cwdOk = SetDllDirectoryW(L"");
    rep.dllSearchHardened = (dirOk != FALSE) && (cwdOk != FALSE);

    // 2. Strict Handle Check Policy
    {
        PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY policy = {};
        policy.RaiseExceptionOnInvalidHandleReference = 1;
        policy.HandleExceptionsPermanentlyEnabled = 1;
        rep.strictHandleCheck = (SetProcessMitigationPolicy(
                                         ProcessStrictHandleCheckPolicy, &policy, sizeof(policy))
                != FALSE);
    }

    // 3. Image Load Policy: block remote UNC images & Low-IL DLLs, prefer System32
    {
        PROCESS_MITIGATION_IMAGE_LOAD_POLICY policy = {};
        policy.NoRemoteImages = 1;
        policy.NoLowMandatoryLabelImages = 1;
        policy.PreferSystem32Images = 1;
        rep.imageLoadPolicy =
                (SetProcessMitigationPolicy(ProcessImageLoadPolicy, &policy, sizeof(policy))
                        != FALSE);
    }

    // 4. Disable legacy extension-point injection (AppInit_DLLs, global SetWindowsHookEx)
    {
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY policy = {};
        policy.DisableExtensionPoints = 1;
        rep.extensionPointDisable = (SetProcessMitigationPolicy(
                                             ProcessExtensionPointDisablePolicy, &policy,
                                             sizeof(policy))
                != FALSE);
    }

    // 5. Redirection Trust Policy (Windows 11+: blocks NTFS junction/symlink DLL redirection)
    // Enum value 16 = ProcessRedirectionTrustPolicy on Win11 SDKs.
    {
        struct RedirectionTrustPolicyCompat
        {
            DWORD Flags;
        };
        RedirectionTrustPolicyCompat policy = {};
        policy.Flags = 0x1; // EnforceRedirectionTrust = 1
        constexpr auto PolicyRedirectionTrust = static_cast<PROCESS_MITIGATION_POLICY>(16);
        rep.redirectionTrust = (SetProcessMitigationPolicy(
                                        PolicyRedirectionTrust, &policy, sizeof(policy))
                != FALSE);
    }

    rep.processDaclLocked = g_report.processDaclLocked;
    g_report = rep;
    return rep;
}

const ProcessHardeningReport &lastHardeningReport()
{
    return g_report;
}

std::string computeFileSha256Hex(const std::wstring &filePath)
{
    if (filePath.empty())
        return {};

    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
        return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string result;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD objLen = 0;
        DWORD cbData = 0;
        DWORD hashLen = 0;
        if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen),
                    sizeof(objLen), &cbData, 0)
                        == 0
                && BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen),
                           sizeof(hashLen), &cbData, 0)
                        == 0
                && hashLen == 32) {
            std::vector<BYTE> hashObj(objLen);
            if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, nullptr, 0, 0) == 0) {
                std::vector<BYTE> ioBuf(64 * 1024);
                DWORD bytesRead = 0;
                bool readOk = true;
                while (ReadFile(hFile, ioBuf.data(), static_cast<DWORD>(ioBuf.size()), &bytesRead,
                               nullptr)
                        != FALSE) {
                    if (bytesRead == 0)
                        break;
                    if (BCryptHashData(hHash, ioBuf.data(), bytesRead, 0) != 0) {
                        readOk = false;
                        break;
                    }
                }
                if (readOk) {
                    BYTE digest[32] = {};
                    if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                        static constexpr char Hex[] = "0123456789abcdef";
                        result.reserve(64);
                        for (BYTE b : digest) {
                            result.push_back(Hex[(b >> 4) & 0xF]);
                            result.push_back(Hex[b & 0xF]);
                        }
                    }
                }
                BCryptDestroyHash(hHash);
            }
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    CloseHandle(hFile);
    return result;
}

bool verifyNamedPipePeerProcess(HANDLE pipeHandle, bool isServerSide, bool strictSameDir,
        bool requireSystemServer, const std::string &expectedSha256, PeerProcessInfo &outInfo)
{
    outInfo = {};
    if (!pipeHandle || pipeHandle == INVALID_HANDLE_VALUE) {
        outInfo.rejectReason = "Invalid pipe handle";
        return false;
    }

    ULONG pid = 0;
    const BOOL gotPid = isServerSide ? GetNamedPipeClientProcessId(pipeHandle, &pid)
                                     : GetNamedPipeServerProcessId(pipeHandle, &pid);
    if (!gotPid || pid == 0) {
        outInfo.rejectReason = "Failed to query peer process ID";
        return false;
    }
    outInfo.pid = pid;

    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) {
        outInfo.rejectReason = "Cannot open peer process for identity verification";
        return false;
    }

    wchar_t pathBuf[MAX_PATH * 4] = {};
    DWORD pathLen = static_cast<DWORD>(std::size(pathBuf));
    const BOOL gotPath = QueryFullProcessImageNameW(proc, 0, pathBuf, &pathLen);
    if (gotPath && pathLen > 0) {
        outInfo.imagePath = normalizePath(std::wstring(pathBuf, pathLen));
    }

    bool tokenAccessDenied = false;
    const bool gotToken = queryProcessTokenInfo(
            proc, outInfo.integrityRid, outInfo.isLocalSystem, &tokenAccessDenied);
    CloseHandle(proc);

    if (outInfo.imagePath.empty()) {
        outInfo.rejectReason = "Unable to resolve peer executable image path";
        return false;
    }

    // When a standard Medium-IL client verifies an elevated (High-IL / SYSTEM) server,
    // QueryFullProcessImageNameW succeeds while OpenProcessToken returns ERROR_ACCESS_DENIED
    // (a Medium-IL client CAN read Low/Medium tokens, so ACCESS_DENIED indicates higher privilege).
    if (!isServerSide && !gotToken && tokenAccessDenied) {
        outInfo.integrityRid = SECURITY_MANDATORY_HIGH_RID;
    }

    // Reject Low / Untrusted / AppContainer / Browser sandbox callers
    if (outInfo.integrityRid < SECURITY_MANDATORY_MEDIUM_RID) {
        outInfo.rejectReason = "Peer integrity level below Medium (sandboxed/untrusted process)";
        return false;
    }

    const std::wstring selfDir = currentExecutableDir();
    const std::wstring peerDir = parentDirOf(outInfo.imagePath);
    const std::wstring peerFile = fileNameOf(outInfo.imagePath);

    outInfo.isSameDirectory = (!selfDir.empty() && peerDir == selfDir);

    if (isServerSide) {
        outInfo.isTrustedBinaryName =
                (peerFile == L"zerowallui.exe" || peerFile == L"zerowall.exe");
    } else {
        outInfo.isTrustedBinaryName = (peerFile == L"zerowall.exe");
    }

    if (strictSameDir) {
        if (!outInfo.isSameDirectory) {
            outInfo.rejectReason = "Peer executable is outside ZeroWall installation directory";
            return false;
        }
        if (!outInfo.isTrustedBinaryName) {
            outInfo.rejectReason = "Peer executable is not an authorized ZeroWall binary";
            return false;
        }
    }

    if (!isServerSide && requireSystemServer && !outInfo.isLocalSystem) {
        outInfo.rejectReason = "Pipe server is not running as NT AUTHORITY\\SYSTEM (possible pipe squatting)";
        return false;
    }

    if (!expectedSha256.empty()) {
        outInfo.sha256Hex = computeFileSha256Hex(outInfo.imagePath);
        if (outInfo.sha256Hex != expectedSha256) {
            outInfo.rejectReason = "Peer executable SHA-256 mismatch";
            return false;
        }
    }

    outInfo.isAuthorized = true;
    return true;
}

} // namespace ZeroWallSecurity
