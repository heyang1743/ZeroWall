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

namespace {

bool probeCngAlg(const wchar_t *algId)
{
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, 0) == 0 && hAlg) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return true;
    }
    return false;
}

std::string computeCngHmacRaw(
        const wchar_t *algId, size_t expectedLen, const std::string &keyBytes,
        const std::string &message)
{
    if (keyBytes.empty() || expectedLen == 0 || expectedLen > 64)
        return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return {};
    }

    DWORD objLen = 0;
    DWORD cbData = 0;
    std::string mac;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen),
                sizeof(objLen), &cbData, 0)
            == 0) {
        std::vector<BYTE> hashObj(objLen);
        BCRYPT_HASH_HANDLE hHash = nullptr;
        if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen,
                    const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(keyBytes.data())),
                    static_cast<ULONG>(keyBytes.size()), 0)
                == 0) {
            if (message.empty()
                    || BCryptHashData(hHash,
                               const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(message.data())),
                               static_cast<ULONG>(message.size()), 0)
                            == 0) {
                BYTE digest[64] = {};
                if (BCryptFinishHash(hHash, digest, static_cast<ULONG>(expectedLen), 0) == 0) {
                    mac.assign(reinterpret_cast<const char *>(digest), expectedLen);
                }
                SecureZeroMemory(digest, sizeof(digest));
            }
            BCryptDestroyHash(hHash);
        }
        SecureZeroMemory(hashObj.data(), hashObj.size());
    }

    BCryptCloseAlgorithmProvider(hAlg, 0);
    return mac;
}

std::string bytesToHexLower(const std::string &raw)
{
    static constexpr char Hex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(raw.size() * 2);
    for (unsigned char c : raw) {
        hex.push_back(Hex[(c >> 4) & 0xF]);
        hex.push_back(Hex[c & 0xF]);
    }
    return hex;
}

} // namespace

SystemPqcStatus probeSystemPqcStatus()
{
    SystemPqcStatus st = {};
    st.cngSha384 = probeCngAlg(BCRYPT_SHA384_ALGORITHM);
    st.cngEcdsaP384 = probeCngAlg(BCRYPT_ECDSA_P384_ALGORITHM);
    st.cngMlKem = probeCngAlg(L"ML-KEM");
    st.cngMlDsa = probeCngAlg(L"ML-DSA");
    return st;
}

std::string randomHexBytes(size_t numBytes)
{
    if (numBytes == 0 || numBytes > 4096)
        return {};

    std::vector<BYTE> raw(numBytes);
    if (BCryptGenRandom(nullptr, raw.data(), static_cast<ULONG>(raw.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG)
            != 0) {
        return {};
    }

    static constexpr char Hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(numBytes * 2);
    for (BYTE b : raw) {
        out.push_back(Hex[(b >> 4) & 0xF]);
        out.push_back(Hex[b & 0xF]);
    }
    SecureZeroMemory(raw.data(), raw.size());
    return out;
}

std::string computeHmacSha256Raw(const std::string &keyBytes, const std::string &message)
{
    return computeCngHmacRaw(BCRYPT_SHA256_ALGORITHM, 32, keyBytes, message);
}

std::string computeHmacSha256Hex(const std::string &keyBytes, const std::string &message)
{
    std::string raw = computeHmacSha256Raw(keyBytes, message);
    if (raw.size() != 32)
        return {};
    std::string hex = bytesToHexLower(raw);
    secureZeroString(raw);
    return hex;
}

std::string computeHmacSha384Raw(const std::string &keyBytes, const std::string &message)
{
    return computeCngHmacRaw(BCRYPT_SHA384_ALGORITHM, 48, keyBytes, message);
}

std::string computeHmacSha384Hex(const std::string &keyBytes, const std::string &message)
{
    std::string raw = computeHmacSha384Raw(keyBytes, message);
    if (raw.size() != 48)
        return {};
    std::string hex = bytesToHexLower(raw);
    secureZeroString(raw);
    return hex;
}

bool constantTimeEquals(const std::string &a, const std::string &b)
{
    if (a.empty() || a.size() != b.size())
        return false;

    volatile unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

void secureZeroString(std::string &s)
{
    if (!s.empty()) {
        SecureZeroMemory(s.data(), s.size());
        s.clear();
    }
}

std::string deriveIpcSessionKey(const std::string &serverNonce, const std::string &clientNonce,
        uint32_t serverPid, uint32_t clientPid, const std::string &serverSha256,
        const std::string &clientSha256)
{
    if (serverNonce.empty() || clientNonce.empty() || serverPid == 0 || clientPid == 0
            || serverSha256.empty() || clientSha256.empty()) {
        return {};
    }

    static const std::string DomainKey = "ZeroWall-IPC-v3-CNSA2-SessionKey-2026";
    std::string transcript;
    transcript.reserve(serverNonce.size() + clientNonce.size() + serverSha256.size()
            + clientSha256.size() + 48);
    transcript.append(serverNonce);
    transcript.push_back('|');
    transcript.append(clientNonce);
    transcript.push_back('|');
    transcript.append(std::to_string(serverPid));
    transcript.push_back('|');
    transcript.append(std::to_string(clientPid));
    transcript.push_back('|');
    transcript.append(serverSha256);
    transcript.push_back('|');
    transcript.append(clientSha256);

    return computeHmacSha384Raw(DomainKey, transcript);
}

std::string computeIpcHandshakeProof(const std::string &sessionKey, const char *direction,
        const std::string &sessionId, const std::string &firstNonce,
        const std::string &secondNonce)
{
    if (sessionKey.size() != IpcSessionKeyBytes || !direction || sessionId.empty()
            || firstNonce.empty() || secondNonce.empty()) {
        return {};
    }
    std::string msg;
    msg.reserve(32 + sessionId.size() + firstNonce.size() + secondNonce.size());
    msg.append(direction);
    msg.push_back('|');
    msg.append(sessionId);
    msg.push_back('|');
    msg.append(firstNonce);
    msg.push_back('|');
    msg.append(secondNonce);
    return computeHmacSha384Hex(sessionKey, msg);
}

std::string computeIpcFrameMac(const std::string &sessionKey, const char *direction, uint64_t seq,
        const std::string &payloadUtf8)
{
    if (sessionKey.size() != IpcSessionKeyBytes || !direction || seq == 0)
        return {};

    std::string msg;
    msg.reserve(32 + payloadUtf8.size());
    msg.append(direction);
    msg.push_back('|');
    msg.append(std::to_string(seq));
    msg.push_back('|');
    msg.append(payloadUtf8);
    return computeHmacSha384Hex(sessionKey, msg);
}

} // namespace ZeroWallSecurity
