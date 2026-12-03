#ifndef ZEROWALL_PROCESSHARDENING_H
#define ZEROWALL_PROCESSHARDENING_H

#include <cstdint>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace ZeroWallSecurity {

struct ProcessHardeningReport
{
    bool applied = false;
    bool dllSearchHardened = false;
    bool strictHandleCheck = false;
    bool imageLoadPolicy = false;
    bool extensionPointDisable = false;
    bool redirectionTrust = false;
    bool processDaclLocked = false;
};

struct PeerProcessInfo
{
    uint32_t pid = 0;
    uint32_t integrityRid = 0;
    bool isLocalSystem = false;
    bool isSameDirectory = false;
    bool isTrustedBinaryName = false;
    bool isAuthorized = false;
    std::wstring imagePath;
    std::string sha256Hex;
    std::string rejectReason;
};

// Apply Microsoft SDL / Exploit Guard process-level mitigations as early as possible in main().
// Safe on Windows 10 1809+ and Windows 11 (unsupported newer policies degrade gracefully).
ProcessHardeningReport applyProcessHardening(bool isServiceOrHeadless);

// Returns the latest process hardening report recorded during startup.
const ProcessHardeningReport &lastHardeningReport();

// Returns true if the current process token runs as NT AUTHORITY\SYSTEM.
bool isCurrentProcessSystem();

// Computes lowercase hex SHA-256 of a file using Windows CNG (BCrypt). Returns empty on failure.
std::string computeFileSha256Hex(const std::wstring &filePath);

// Returns canonical lowercase directory of the current running executable (without trailing slash).
std::wstring currentExecutableDir();

// Returns canonical lowercase full path of the current running executable.
std::wstring currentExecutablePath();

// Mutual zero-trust peer authentication on a Win32 Named Pipe handle:
// - isServerSide == true: verifies connected client via GetNamedPipeClientProcessId
//   (requires >= Medium integrity, sibling ZeroWallUI.exe or ZeroWall.exe in same directory,
//    and optionally matches expectedSha256 if non-empty).
// - isServerSide == false: verifies pipe server via GetNamedPipeServerProcessId
//   (prevents Pipe Squatting / MITM: requires sibling ZeroWall.exe in same directory,
//    and SYSTEM token when requireSystemServer is true).
bool verifyNamedPipePeerProcess(HANDLE pipeHandle, bool isServerSide, bool strictSameDir,
        bool requireSystemServer, const std::string &expectedSha256, PeerProcessInfo &outInfo);

// --- Pure Windows CNG (BCrypt) IPC Authenticated Channel Primitives (CNSA 2.0 HMAC-SHA384) ---
// Zero AV-sensitive imports; shared identically by ZeroWall.exe (Qt) and ZeroWallUI.exe (Slint).

inline constexpr size_t IpcSessionKeyBytes = 48; // 384-bit CNSA 2.0 session key
inline constexpr size_t IpcMacHexLen = 96; // 384-bit HMAC-SHA384 hex tag

struct SystemPqcStatus
{
    bool cngSha384 = false;
    bool cngEcdsaP384 = false;
    bool cngMlKem = false;
    bool cngMlDsa = false;
};

// Probes native Windows CNG (SymCrypt) support for CNSA 2.0 & Post-Quantum algorithms.
SystemPqcStatus probeSystemPqcStatus();

// Generates cryptographically strong random bytes via BCryptGenRandom, returned as lowercase hex.
std::string randomHexBytes(size_t numBytes);

// Computes HMAC-SHA256 via Windows CNG; returns 32 raw bytes / 64 hex chars (empty on error).
std::string computeHmacSha256Raw(const std::string &keyBytes, const std::string &message);
std::string computeHmacSha256Hex(const std::string &keyBytes, const std::string &message);

// Computes HMAC-SHA384 (CNSA 2.0) via Windows CNG; returns 48 raw bytes / 96 hex chars.
std::string computeHmacSha384Raw(const std::string &keyBytes, const std::string &message);
std::string computeHmacSha384Hex(const std::string &keyBytes, const std::string &message);

// Constant-time equality comparison for MACs / tokens (returns false if empty or length differs).
bool constantTimeEquals(const std::string &a, const std::string &b);

// Securely wipes sensitive key/token material in std::string memory before releasing.
void secureZeroString(std::string &s);

// Derives a 48-byte (384-bit, CNSA 2.0) ephemeral per-connection IPC session key bound to both
// random nonces, both OS-verified process IDs, and both verified executable SHA-256 digests.
std::string deriveIpcSessionKey(const std::string &serverNonce, const std::string &clientNonce,
        uint32_t serverPid, uint32_t clientPid, const std::string &serverSha256,
        const std::string &clientSha256);

// Computes 96-char hex HMAC-SHA384 handshake proof for mutual cryptographic channel binding.
// direction: "C2S_AUTH" (client proof) or "S2C_AUTH" (server proof).
std::string computeIpcHandshakeProof(const std::string &sessionKey, const char *direction,
        const std::string &sessionId, const std::string &firstNonce,
        const std::string &secondNonce);

// Computes 96-char hex per-message HMAC-SHA384 anti-tamper / anti-replay MAC for an IPC envelope.
// direction: "C2S" (client -> server) or "S2C" (server -> client).
std::string computeIpcFrameMac(const std::string &sessionKey, const char *direction, uint64_t seq,
        const std::string &payloadUtf8);

} // namespace ZeroWallSecurity

#endif // ZEROWALL_PROCESSHARDENING_H
