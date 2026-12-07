#include <common/platform/icryptoprovider.h>

#include <common/processhardening.h>

namespace ZeroWallCrypto {

const char *providerName()
{
    return "Windows CNG (BCrypt)";
}

PqcCapabilities probeSystemPqc()
{
    const auto st = ZeroWallSecurity::probeSystemPqcStatus();
    PqcCapabilities caps;
    caps.sha384 = st.cngSha384;
    caps.ecdsaP384 = st.cngEcdsaP384;
    caps.mlKem = st.cngMlKem;
    caps.mlDsa = st.cngMlDsa;
    return caps;
}

std::string randomHexBytes(size_t numBytes)
{
    return ZeroWallSecurity::randomHexBytes(numBytes);
}

std::string computeHmacSha256Raw(const std::string &keyBytes, const std::string &message)
{
    return ZeroWallSecurity::computeHmacSha256Raw(keyBytes, message);
}

std::string computeHmacSha256Hex(const std::string &keyBytes, const std::string &message)
{
    return ZeroWallSecurity::computeHmacSha256Hex(keyBytes, message);
}

std::string computeHmacSha384Raw(const std::string &keyBytes, const std::string &message)
{
    return ZeroWallSecurity::computeHmacSha384Raw(keyBytes, message);
}

std::string computeHmacSha384Hex(const std::string &keyBytes, const std::string &message)
{
    return ZeroWallSecurity::computeHmacSha384Hex(keyBytes, message);
}

bool constantTimeEquals(const std::string &a, const std::string &b)
{
    return ZeroWallSecurity::constantTimeEquals(a, b);
}

void secureZeroString(std::string &s)
{
    ZeroWallSecurity::secureZeroString(s);
}

std::string deriveIpcSessionKey(const std::string &serverNonce, const std::string &clientNonce,
        uint32_t serverPid, uint32_t clientPid, const std::string &serverSha256,
        const std::string &clientSha256)
{
    return ZeroWallSecurity::deriveIpcSessionKey(
            serverNonce, clientNonce, serverPid, clientPid, serverSha256, clientSha256);
}

std::string computeIpcHandshakeProof(const std::string &sessionKey, const char *direction,
        const std::string &sessionId, const std::string &firstNonce,
        const std::string &secondNonce)
{
    return ZeroWallSecurity::computeIpcHandshakeProof(
            sessionKey, direction, sessionId, firstNonce, secondNonce);
}

std::string computeIpcFrameMac(const std::string &sessionKey, const char *direction, uint64_t seq,
        const std::string &payloadUtf8)
{
    return ZeroWallSecurity::computeIpcFrameMac(sessionKey, direction, seq, payloadUtf8);
}

} // namespace ZeroWallCrypto
