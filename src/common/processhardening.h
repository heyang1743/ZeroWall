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

// Locks or restores the current process kernel object DACL (Tamper Protection mode).
// When lockDown is true, strips PROCESS_VM_WRITE / PROCESS_CREATE_THREAD / PROCESS_TERMINATE
// from non-SYSTEM callers while preserving read/query access for Administrators.
bool setCurrentProcessDaclLocked(bool lockDown);

// Applies strict NTFS directory ACL (SYSTEM + Administrators full, Users read-only) on a directory.
bool hardenDirectoryAcl(const std::wstring &dirPath);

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

// Builds a Win32 SECURITY_DESCRIPTOR from an SDDL string. Caller frees with LocalFree().
PSECURITY_DESCRIPTOR buildSecurityDescriptorFromSddl(const wchar_t *sddl);

} // namespace ZeroWallSecurity

#endif // ZEROWALL_PROCESSHARDENING_H
