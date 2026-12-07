#pragma once

#include <cstdint>
#include <string>

// Portable, <windows.h>-free facade over ZeroWall's shared IPC & PQC cryptographic primitives.
// Windows: backed by Windows CNG (BCrypt, zero AV-sensitive imports).
// Future macOS/Linux: backed by Security.framework / OpenSSL 3 EVP.
namespace ZeroWallCrypto {

inline constexpr size_t IpcSessionKeyBytes = 48; // 384-bit CNSA 2.0 session key
inline constexpr size_t IpcMacHexLen = 96; // 384-bit HMAC-SHA384 hex tag

struct PqcCapabilities
{
    bool sha384 = false;
    bool ecdsaP384 = false;
    bool mlKem = false;
    bool mlDsa = false;
};

const char *providerName();
PqcCapabilities probeSystemPqc();

std::string randomHexBytes(size_t numBytes);
std::string computeHmacSha256Raw(const std::string &keyBytes, const std::string &message);
std::string computeHmacSha256Hex(const std::string &keyBytes, const std::string &message);
std::string computeHmacSha384Raw(const std::string &keyBytes, const std::string &message);
std::string computeHmacSha384Hex(const std::string &keyBytes, const std::string &message);

bool constantTimeEquals(const std::string &a, const std::string &b);
void secureZeroString(std::string &s);

std::string deriveIpcSessionKey(const std::string &serverNonce, const std::string &clientNonce,
        uint32_t serverPid, uint32_t clientPid, const std::string &serverSha256,
        const std::string &clientSha256);

std::string computeIpcHandshakeProof(const std::string &sessionKey, const char *direction,
        const std::string &sessionId, const std::string &firstNonce,
        const std::string &secondNonce);

std::string computeIpcFrameMac(const std::string &sessionKey, const char *direction, uint64_t seq,
        const std::string &payloadUtf8);

} // namespace ZeroWallCrypto
