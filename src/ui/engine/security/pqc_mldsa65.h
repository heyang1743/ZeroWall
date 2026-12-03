#ifndef ZEROWALL_PQC_MLDSA65_H
#define ZEROWALL_PQC_MLDSA65_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ZeroWallPqc {

// NIST FIPS 204 ML-DSA-65 (NIST Security Level 3 / CNSA 2.0 Post-Quantum Digital Signature)
// Pure dependency-free C++20 implementation; runs identically on Windows 10 1809+ and Windows 11
// (x64 & ARM64) with zero AV-sensitive Win32 imports.
struct MlDsa65
{
    static constexpr size_t SeedBytes = 32;
    static constexpr size_t PublicKeyBytes = 1952;
    static constexpr size_t SecretKeyBytes = 4032;
    static constexpr size_t SignatureBytes = 3309;

    // SHAKE128 / SHAKE256 (FIPS 202) exposed for NIST KAT verification.
    static void shake128(const uint8_t *in, size_t inLen, uint8_t *out, size_t outLen);
    static void shake256(const uint8_t *in, size_t inLen, uint8_t *out, size_t outLen);

    // Deterministic key generation from 32-byte seed xi (FIPS 204 Algorithm 6).
    static bool keyGenFromSeed(
            const uint8_t seed[SeedBytes], std::vector<uint8_t> &pkOut, std::vector<uint8_t> &skOut);

    // Random key generation using Windows CNG BCryptGenRandom.
    static bool keyGen(std::vector<uint8_t> &pkOut, std::vector<uint8_t> &skOut);

    // Pure ML-DSA-65 signing (FIPS 204 Algorithm 2 & 7) with optional context string (<= 255B).
    // If rnd32 is nullptr, uses deterministic zero randomness (FIPS 204 deterministic variant).
    static bool sign(const std::vector<uint8_t> &sk, const uint8_t *msg, size_t msgLen,
            const std::string &ctx, std::vector<uint8_t> &sigOut,
            const uint8_t *rnd32 = nullptr);

    // Pure ML-DSA-65 verification (FIPS 204 Algorithm 3 & 8).
    static bool verify(const std::vector<uint8_t> &pk, const uint8_t *msg, size_t msgLen,
            const std::string &ctx, const std::vector<uint8_t> &sig);
};

} // namespace ZeroWallPqc

#endif // ZEROWALL_PQC_MLDSA65_H
