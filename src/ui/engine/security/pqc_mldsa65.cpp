#include "pqc_mldsa65.h"

#include <algorithm>
#include <array>
#include <cstring>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

namespace ZeroWallPqc {

namespace {

// --- FIPS 204 ML-DSA-65 Parameters ---
constexpr int32_t Q = 8380417;
constexpr int32_t QINV = 58728449; // q^(-1) mod 2^32
constexpr int32_t N = 256;
constexpr int32_t D = 13;
constexpr int32_t K = 6;
constexpr int32_t L = 5;
constexpr int32_t ETA = 4;
constexpr int32_t TAU = 49;
constexpr int32_t BETA = TAU * ETA; // 196
constexpr int32_t GAMMA1 = (1 << 19); // 524288
constexpr int32_t GAMMA2 = (Q - 1) / 32; // 261888
constexpr int32_t OMEGA = 55;
constexpr size_t CTILDE_BYTES = 48; // 2 * lambda / 8 = 48 for lambda=192
constexpr int32_t F_INVNTT = 41978; // mont(256^-1 * 2^32 mod q)

// ============================================================================
// FIPS 202: Keccak-f[1600] & SHAKE128 / SHAKE256
// ============================================================================

inline uint64_t rotl64(uint64_t x, unsigned int s)
{
    return (x << s) | (x >> (64 - s));
}

constexpr uint64_t KeccakRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

constexpr unsigned int KeccakRot[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};

constexpr unsigned int KeccakPi[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

void keccakF1600(uint64_t st[25])
{
    uint64_t bc[5];
    for (int round = 0; round < 24; ++round) {
        // Theta
        for (int i = 0; i < 5; ++i) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            const uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        // Rho + Pi
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned int j = KeccakPi[i];
            bc[0] = st[j];
            st[j] = rotl64(t, KeccakRot[i]);
            t = bc[0];
        }
        // Chi
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; ++i) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        // Iota
        st[0] ^= KeccakRC[round];
    }
}

struct ShakeState
{
    uint64_t st[25] = {};
    size_t rate = 0;
    size_t pos = 0;
    bool finalized = false;

    void init(size_t rateBytes)
    {
        std::memset(st, 0, sizeof(st));
        rate = rateBytes;
        pos = 0;
        finalized = false;
    }

    void absorb(const uint8_t *data, size_t len)
    {
        auto *bytes = reinterpret_cast<uint8_t *>(st);
        for (size_t i = 0; i < len; ++i) {
            bytes[pos++] ^= data[i];
            if (pos == rate) {
                keccakF1600(st);
                pos = 0;
            }
        }
    }

    void finalize()
    {
        if (finalized)
            return;
        auto *bytes = reinterpret_cast<uint8_t *>(st);
        bytes[pos] ^= 0x1F;
        bytes[rate - 1] ^= 0x80;
        keccakF1600(st);
        pos = 0;
        finalized = true;
    }

    void squeeze(uint8_t *out, size_t len)
    {
        if (!finalized) {
            finalize();
        }
        auto *bytes = reinterpret_cast<uint8_t *>(st);
        for (size_t i = 0; i < len; ++i) {
            if (pos == rate) {
                keccakF1600(st);
                pos = 0;
            }
            out[i] = bytes[pos++];
        }
    }

    uint8_t squeezeByte()
    {
        uint8_t b = 0;
        squeeze(&b, 1);
        return b;
    }
};

constexpr size_t Shake128Rate = 168;
constexpr size_t Shake256Rate = 136;

// ============================================================================
// Arithmetic & NTT over Z_q[X] / (X^256 + 1)
// ============================================================================

inline int32_t montgomeryReduce(int64_t a)
{
    const int32_t t = static_cast<int32_t>(static_cast<uint64_t>(a) * static_cast<uint32_t>(QINV));
    return static_cast<int32_t>((a - static_cast<int64_t>(t) * Q) >> 32);
}

inline int32_t reduce32(int32_t a)
{
    const int32_t t = (a + (1 << 22)) >> 23;
    return a - t * Q;
}

inline int32_t caddq(int32_t a)
{
    a += (a >> 31) & Q;
    return a;
}

inline int32_t freeze(int32_t a)
{
    a = reduce32(a);
    a = caddq(a);
    return a;
}

int32_t modPow(int64_t base, int exp, int64_t mod)
{
    int64_t res = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1) {
            res = (res * base) % mod;
        }
        base = (base * base) % mod;
        exp >>= 1;
    }
    return static_cast<int32_t>(res);
}

const std::array<int32_t, 256> &nttZetas()
{
    static const std::array<int32_t, 256> table = [] {
        std::array<int32_t, 256> z = {};
        const int64_t R = (1LL << 32) % Q;
        for (int k = 1; k < 256; ++k) {
            int brv = 0;
            for (int b = 0; b < 8; ++b) {
                brv = (brv << 1) | ((k >> b) & 1);
            }
            int64_t val = (static_cast<int64_t>(modPow(1753, brv, Q)) * R) % Q;
            if (val > Q / 2) {
                val -= Q;
            }
            z[k] = static_cast<int32_t>(val);
        }
        return z;
    }();
    return table;
}

struct Poly
{
    int32_t coeffs[N] = {};
};

void polyNtt(Poly &a)
{
    const auto &zetas = nttZetas();
    int k = 0;
    for (int len = 128; len > 0; len >>= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            const int32_t zeta = zetas[++k];
            for (int j = start; j < start + len; ++j) {
                const int32_t t = montgomeryReduce(static_cast<int64_t>(zeta) * a.coeffs[j + len]);
                a.coeffs[j + len] = a.coeffs[j] - t;
                a.coeffs[j] = a.coeffs[j] + t;
            }
        }
    }
}

void polyInvNttToMont(Poly &a)
{
    const auto &zetas = nttZetas();
    int k = 256;
    for (int len = 1; len < N; len <<= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            const int32_t zeta = -zetas[--k];
            for (int j = start; j < start + len; ++j) {
                const int32_t t = a.coeffs[j];
                a.coeffs[j] = t + a.coeffs[j + len];
                a.coeffs[j + len] = t - a.coeffs[j + len];
                a.coeffs[j + len] =
                        montgomeryReduce(static_cast<int64_t>(zeta) * a.coeffs[j + len]);
            }
        }
    }
    for (int j = 0; j < N; ++j) {
        a.coeffs[j] = montgomeryReduce(static_cast<int64_t>(F_INVNTT) * a.coeffs[j]);
    }
}

void polyPointwiseMont(Poly &c, const Poly &a, const Poly &b)
{
    for (int i = 0; i < N; ++i) {
        c.coeffs[i] = montgomeryReduce(static_cast<int64_t>(a.coeffs[i]) * b.coeffs[i]);
    }
}

void polyAdd(Poly &c, const Poly &a, const Poly &b)
{
    for (int i = 0; i < N; ++i) {
        c.coeffs[i] = a.coeffs[i] + b.coeffs[i];
    }
}

void polySub(Poly &c, const Poly &a, const Poly &b)
{
    for (int i = 0; i < N; ++i) {
        c.coeffs[i] = a.coeffs[i] - b.coeffs[i];
    }
}

void polyReduce(Poly &a)
{
    for (int i = 0; i < N; ++i) {
        a.coeffs[i] = reduce32(a.coeffs[i]);
    }
}

void polyCaddq(Poly &a)
{
    for (int i = 0; i < N; ++i) {
        a.coeffs[i] = caddq(a.coeffs[i]);
    }
}

void polyShiftL(Poly &a)
{
    for (int i = 0; i < N; ++i) {
        a.coeffs[i] <<= D;
    }
}

int32_t polyChkNorm(const Poly &a, int32_t bound)
{
    if (bound > (Q - 1) / 8)
        return 1;
    for (int i = 0; i < N; ++i) {
        int32_t t = a.coeffs[i] >> 31;
        t = a.coeffs[i] - (t & (2 * a.coeffs[i]));
        if (t >= bound)
            return 1;
    }
    return 0;
}

// ============================================================================
// Rounding & Hints (FIPS 204 Algorithms 35-40)
// ============================================================================

inline int32_t power2Round(int32_t a, int32_t &a0)
{
    const int32_t a1 = (a + (1 << (D - 1)) - 1) >> D;
    a0 = a - (a1 << D);
    return a1;
}

inline int32_t decompose(int32_t a, int32_t &a0)
{
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    a0 = a - a1 * 2 * GAMMA2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    return a1;
}

inline int32_t makeHint(int32_t a0, int32_t a1)
{
    if (a0 > GAMMA2 || a0 < -GAMMA2 || (a0 == -GAMMA2 && a1 != 0))
        return 1;
    return 0;
}

inline int32_t useHint(int32_t a, int32_t hint)
{
    int32_t a0 = 0;
    const int32_t a1 = decompose(a, a0);
    if (hint == 0)
        return a1;
    if (a0 > 0)
        return (a1 + 1) & 15;
    return (a1 - 1) & 15;
}

// ============================================================================
// Sampling (ExpandA, ExpandS, ExpandMask, SampleInBall)
// ============================================================================

void polyUniform(Poly &a, const uint8_t rho[32], uint16_t nonce)
{
    ShakeState st;
    st.init(Shake128Rate);
    st.absorb(rho, 32);
    uint8_t nBytes[2] = { static_cast<uint8_t>(nonce & 0xFF), static_cast<uint8_t>(nonce >> 8) };
    st.absorb(nBytes, 2);

    int ctr = 0;
    while (ctr < N) {
        uint8_t b[3];
        st.squeeze(b, 3);
        const uint32_t t = static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8)
                | (static_cast<uint32_t>(b[2] & 0x7F) << 16);
        if (t < static_cast<uint32_t>(Q)) {
            a.coeffs[ctr++] = static_cast<int32_t>(t);
        }
    }
}

void polyUniformEta(Poly &a, const uint8_t rhoprime[64], uint16_t nonce)
{
    ShakeState st;
    st.init(Shake256Rate);
    st.absorb(rhoprime, 64);
    uint8_t nBytes[2] = { static_cast<uint8_t>(nonce & 0xFF), static_cast<uint8_t>(nonce >> 8) };
    st.absorb(nBytes, 2);

    int ctr = 0;
    while (ctr < N) {
        const uint8_t b = st.squeezeByte();
        const uint32_t t0 = b & 0x0F;
        const uint32_t t1 = b >> 4;
        if (t0 < 9) {
            a.coeffs[ctr++] = ETA - static_cast<int32_t>(t0);
        }
        if (t1 < 9 && ctr < N) {
            a.coeffs[ctr++] = ETA - static_cast<int32_t>(t1);
        }
    }
}

void polyZUnpack(Poly &r, const uint8_t *a)
{
    for (int i = 0; i < N / 2; ++i) {
        const uint32_t v0 = static_cast<uint32_t>(a[5 * i + 0])
                | (static_cast<uint32_t>(a[5 * i + 1]) << 8)
                | ((static_cast<uint32_t>(a[5 * i + 2]) & 0x0F) << 16);
        const uint32_t v1 = (static_cast<uint32_t>(a[5 * i + 2]) >> 4)
                | (static_cast<uint32_t>(a[5 * i + 3]) << 4)
                | (static_cast<uint32_t>(a[5 * i + 4]) << 12);
        r.coeffs[2 * i + 0] = GAMMA1 - static_cast<int32_t>(v0);
        r.coeffs[2 * i + 1] = GAMMA1 - static_cast<int32_t>(v1);
    }
}

void polyZPack(uint8_t *r, const Poly &a)
{
    for (int i = 0; i < N / 2; ++i) {
        const uint32_t t0 = static_cast<uint32_t>(GAMMA1 - a.coeffs[2 * i + 0]);
        const uint32_t t1 = static_cast<uint32_t>(GAMMA1 - a.coeffs[2 * i + 1]);
        r[5 * i + 0] = static_cast<uint8_t>(t0 & 0xFF);
        r[5 * i + 1] = static_cast<uint8_t>((t0 >> 8) & 0xFF);
        r[5 * i + 2] = static_cast<uint8_t>(((t0 >> 16) & 0x0F) | ((t1 & 0x0F) << 4));
        r[5 * i + 3] = static_cast<uint8_t>((t1 >> 4) & 0xFF);
        r[5 * i + 4] = static_cast<uint8_t>((t1 >> 12) & 0xFF);
    }
}

void polyUniformGamma1(Poly &a, const uint8_t rhoprime[64], uint16_t nonce)
{
    ShakeState st;
    st.init(Shake256Rate);
    st.absorb(rhoprime, 64);
    uint8_t nBytes[2] = { static_cast<uint8_t>(nonce & 0xFF), static_cast<uint8_t>(nonce >> 8) };
    st.absorb(nBytes, 2);
    uint8_t buf[640];
    st.squeeze(buf, sizeof(buf));
    polyZUnpack(a, buf);
}

void polyChallenge(Poly &c, const uint8_t ctilde[CTILDE_BYTES])
{
    std::memset(c.coeffs, 0, sizeof(c.coeffs));
    ShakeState st;
    st.init(Shake256Rate);
    st.absorb(ctilde, CTILDE_BYTES);

    uint8_t signBytes[8];
    st.squeeze(signBytes, 8);
    uint64_t signs = 0;
    for (int i = 0; i < 8; ++i) {
        signs |= static_cast<uint64_t>(signBytes[i]) << (8 * i);
    }

    for (int i = N - TAU; i < N; ++i) {
        uint8_t b = 0;
        do {
            b = st.squeezeByte();
        } while (b > i);
        c.coeffs[i] = c.coeffs[b];
        c.coeffs[b] = 1 - 2 * static_cast<int32_t>(signs & 1);
        signs >>= 1;
    }
}

// ============================================================================
// Bit-Packing / Unpacking (t1, t0, eta=4, w1)
// ============================================================================

void polyT1Pack(uint8_t *r, const Poly &a)
{
    for (int i = 0; i < N / 4; ++i) {
        const uint32_t c0 = static_cast<uint32_t>(a.coeffs[4 * i + 0]);
        const uint32_t c1 = static_cast<uint32_t>(a.coeffs[4 * i + 1]);
        const uint32_t c2 = static_cast<uint32_t>(a.coeffs[4 * i + 2]);
        const uint32_t c3 = static_cast<uint32_t>(a.coeffs[4 * i + 3]);
        r[5 * i + 0] = static_cast<uint8_t>(c0 & 0xFF);
        r[5 * i + 1] = static_cast<uint8_t>((c0 >> 8) | ((c1 & 0x3F) << 2));
        r[5 * i + 2] = static_cast<uint8_t>((c1 >> 6) | ((c2 & 0x0F) << 4));
        r[5 * i + 3] = static_cast<uint8_t>((c2 >> 4) | ((c3 & 0x03) << 6));
        r[5 * i + 4] = static_cast<uint8_t>(c3 >> 2);
    }
}

void polyT1Unpack(Poly &r, const uint8_t *a)
{
    for (int i = 0; i < N / 4; ++i) {
        r.coeffs[4 * i + 0] = (static_cast<int32_t>(a[5 * i + 0])
                                      | (static_cast<int32_t>(a[5 * i + 1]) << 8))
                & 0x3FF;
        r.coeffs[4 * i + 1] = ((static_cast<int32_t>(a[5 * i + 1]) >> 2)
                                      | (static_cast<int32_t>(a[5 * i + 2]) << 6))
                & 0x3FF;
        r.coeffs[4 * i + 2] = ((static_cast<int32_t>(a[5 * i + 2]) >> 4)
                                      | (static_cast<int32_t>(a[5 * i + 3]) << 4))
                & 0x3FF;
        r.coeffs[4 * i + 3] = ((static_cast<int32_t>(a[5 * i + 3]) >> 6)
                                      | (static_cast<int32_t>(a[5 * i + 4]) << 2))
                & 0x3FF;
    }
}

void polyT0Pack(uint8_t *r, const Poly &a)
{
    for (int i = 0; i < N / 8; ++i) {
        uint32_t t[8];
        for (int j = 0; j < 8; ++j) {
            t[j] = static_cast<uint32_t>((1 << (D - 1)) - a.coeffs[8 * i + j]);
        }
        r[13 * i + 0] = static_cast<uint8_t>(t[0]);
        r[13 * i + 1] = static_cast<uint8_t>((t[0] >> 8) | (t[1] << 5));
        r[13 * i + 2] = static_cast<uint8_t>(t[1] >> 3);
        r[13 * i + 3] = static_cast<uint8_t>((t[1] >> 11) | (t[2] << 2));
        r[13 * i + 4] = static_cast<uint8_t>((t[2] >> 6) | (t[3] << 7));
        r[13 * i + 5] = static_cast<uint8_t>(t[3] >> 1);
        r[13 * i + 6] = static_cast<uint8_t>((t[3] >> 9) | (t[4] << 4));
        r[13 * i + 7] = static_cast<uint8_t>(t[4] >> 4);
        r[13 * i + 8] = static_cast<uint8_t>((t[4] >> 12) | (t[5] << 1));
        r[13 * i + 9] = static_cast<uint8_t>((t[5] >> 7) | (t[6] << 6));
        r[13 * i + 10] = static_cast<uint8_t>(t[6] >> 2);
        r[13 * i + 11] = static_cast<uint8_t>((t[6] >> 10) | (t[7] << 3));
        r[13 * i + 12] = static_cast<uint8_t>(t[7] >> 5);
    }
}

void polyT0Unpack(Poly &r, const uint8_t *a)
{
    for (int i = 0; i < N / 8; ++i) {
        uint32_t t[8];
        t[0] = (static_cast<uint32_t>(a[13 * i + 0]) | (static_cast<uint32_t>(a[13 * i + 1]) << 8))
                & 0x1FFF;
        t[1] = ((static_cast<uint32_t>(a[13 * i + 1]) >> 5)
                       | (static_cast<uint32_t>(a[13 * i + 2]) << 3)
                       | (static_cast<uint32_t>(a[13 * i + 3]) << 11))
                & 0x1FFF;
        t[2] = ((static_cast<uint32_t>(a[13 * i + 3]) >> 2)
                       | (static_cast<uint32_t>(a[13 * i + 4]) << 6))
                & 0x1FFF;
        t[3] = ((static_cast<uint32_t>(a[13 * i + 4]) >> 7)
                       | (static_cast<uint32_t>(a[13 * i + 5]) << 1)
                       | (static_cast<uint32_t>(a[13 * i + 6]) << 9))
                & 0x1FFF;
        t[4] = ((static_cast<uint32_t>(a[13 * i + 6]) >> 4)
                       | (static_cast<uint32_t>(a[13 * i + 7]) << 4)
                       | (static_cast<uint32_t>(a[13 * i + 8]) << 12))
                & 0x1FFF;
        t[5] = ((static_cast<uint32_t>(a[13 * i + 8]) >> 1)
                       | (static_cast<uint32_t>(a[13 * i + 9]) << 7))
                & 0x1FFF;
        t[6] = ((static_cast<uint32_t>(a[13 * i + 9]) >> 6)
                       | (static_cast<uint32_t>(a[13 * i + 10]) << 2)
                       | (static_cast<uint32_t>(a[13 * i + 11]) << 10))
                & 0x1FFF;
        t[7] = ((static_cast<uint32_t>(a[13 * i + 11]) >> 3)
                       | (static_cast<uint32_t>(a[13 * i + 12]) << 5))
                & 0x1FFF;

        for (int j = 0; j < 8; ++j) {
            r.coeffs[8 * i + j] = (1 << (D - 1)) - static_cast<int32_t>(t[j]);
        }
    }
}

void polyEtaPack(uint8_t *r, const Poly &a)
{
    for (int i = 0; i < N / 2; ++i) {
        const uint8_t t0 = static_cast<uint8_t>(ETA - a.coeffs[2 * i + 0]);
        const uint8_t t1 = static_cast<uint8_t>(ETA - a.coeffs[2 * i + 1]);
        r[i] = static_cast<uint8_t>(t0 | (t1 << 4));
    }
}

void polyEtaUnpack(Poly &r, const uint8_t *a)
{
    for (int i = 0; i < N / 2; ++i) {
        r.coeffs[2 * i + 0] = ETA - static_cast<int32_t>(a[i] & 0x0F);
        r.coeffs[2 * i + 1] = ETA - static_cast<int32_t>(a[i] >> 4);
    }
}

void polyW1Pack(uint8_t *r, const Poly &a)
{
    // For gamma2 = (q-1)/32, w1 coeffs are in [0..15] -> 4 bits each -> 128 bytes/poly
    for (int i = 0; i < N / 2; ++i) {
        r[i] = static_cast<uint8_t>((a.coeffs[2 * i + 0] & 0x0F)
                | ((a.coeffs[2 * i + 1] & 0x0F) << 4));
    }
}

void expandMatrixA(Poly mat[K][L], const uint8_t rho[32])
{
    for (int i = 0; i < K; ++i) {
        for (int j = 0; j < L; ++j) {
            polyUniform(mat[i][j], rho, static_cast<uint16_t>((i << 8) + j));
        }
    }
}

void polyVecMatrixPointwiseMont(Poly t[K], const Poly mat[K][L], const Poly v[L])
{
    for (int i = 0; i < K; ++i) {
        Poly acc = {};
        for (int j = 0; j < L; ++j) {
            Poly prod;
            polyPointwiseMont(prod, mat[i][j], v[j]);
            polyAdd(acc, acc, prod);
        }
        t[i] = acc;
    }
}

} // namespace

void MlDsa65::shake128(const uint8_t *in, size_t inLen, uint8_t *out, size_t outLen)
{
    ShakeState st;
    st.init(Shake128Rate);
    if (in && inLen > 0) {
        st.absorb(in, inLen);
    }
    st.squeeze(out, outLen);
}

void MlDsa65::shake256(const uint8_t *in, size_t inLen, uint8_t *out, size_t outLen)
{
    ShakeState st;
    st.init(Shake256Rate);
    if (in && inLen > 0) {
        st.absorb(in, inLen);
    }
    st.squeeze(out, outLen);
}

bool MlDsa65::keyGenFromSeed(
        const uint8_t seed[SeedBytes], std::vector<uint8_t> &pkOut, std::vector<uint8_t> &skOut)
{
    if (!seed)
        return false;

    // FIPS 204 Algorithm 6: seedbuf = H(xi || K || L, 128)
    uint8_t inSeed[34];
    std::memcpy(inSeed, seed, 32);
    inSeed[32] = static_cast<uint8_t>(K);
    inSeed[33] = static_cast<uint8_t>(L);

    uint8_t seedbuf[128];
    shake256(inSeed, sizeof(inSeed), seedbuf, sizeof(seedbuf));
    const uint8_t *rho = seedbuf;
    const uint8_t *rhoprime = seedbuf + 32;
    const uint8_t *keyK = seedbuf + 96;

    Poly mat[K][L];
    expandMatrixA(mat, rho);

    Poly s1[L], s2[K];
    for (int i = 0; i < L; ++i) {
        polyUniformEta(s1[i], rhoprime, static_cast<uint16_t>(i));
    }
    for (int i = 0; i < K; ++i) {
        polyUniformEta(s2[i], rhoprime, static_cast<uint16_t>(L + i));
    }

    Poly s1hat[L];
    for (int i = 0; i < L; ++i) {
        s1hat[i] = s1[i];
        polyNtt(s1hat[i]);
    }

    Poly t[K];
    polyVecMatrixPointwiseMont(t, mat, s1hat);
    for (int i = 0; i < K; ++i) {
        polyReduce(t[i]);
        polyInvNttToMont(t[i]);
        polyAdd(t[i], t[i], s2[i]);
        polyCaddq(t[i]);
    }

    Poly t1[K], t0[K];
    for (int i = 0; i < K; ++i) {
        for (int j = 0; j < N; ++j) {
            t1[i].coeffs[j] = power2Round(t[i].coeffs[j], t0[i].coeffs[j]);
        }
    }

    // Pack public key: rho (32) || t1 (6 * 320) = 1952 bytes
    pkOut.assign(PublicKeyBytes, 0);
    std::memcpy(pkOut.data(), rho, 32);
    for (int i = 0; i < K; ++i) {
        polyT1Pack(pkOut.data() + 32 + i * 320, t1[i]);
    }

    // tr = H(pk, 64)
    uint8_t tr[64];
    shake256(pkOut.data(), pkOut.size(), tr, sizeof(tr));

    // Pack secret key: rho (32) || K (32) || tr (64) || s1 (5*128) || s2 (6*128) || t0 (6*416) = 4032
    skOut.assign(SecretKeyBytes, 0);
    size_t off = 0;
    std::memcpy(skOut.data() + off, rho, 32);
    off += 32;
    std::memcpy(skOut.data() + off, keyK, 32);
    off += 32;
    std::memcpy(skOut.data() + off, tr, 64);
    off += 64;
    for (int i = 0; i < L; ++i) {
        polyEtaPack(skOut.data() + off, s1[i]);
        off += 128;
    }
    for (int i = 0; i < K; ++i) {
        polyEtaPack(skOut.data() + off, s2[i]);
        off += 128;
    }
    for (int i = 0; i < K; ++i) {
        polyT0Pack(skOut.data() + off, t0[i]);
        off += 416;
    }

    SecureZeroMemory(inSeed, sizeof(inSeed));
    SecureZeroMemory(seedbuf, sizeof(seedbuf));
    return off == SecretKeyBytes;
}

bool MlDsa65::keyGen(std::vector<uint8_t> &pkOut, std::vector<uint8_t> &skOut)
{
    uint8_t seed[SeedBytes] = {};
    if (BCryptGenRandom(nullptr, seed, static_cast<ULONG>(sizeof(seed)),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG)
            != 0) {
        return false;
    }
    const bool ok = keyGenFromSeed(seed, pkOut, skOut);
    SecureZeroMemory(seed, sizeof(seed));
    return ok;
}

bool MlDsa65::sign(const std::vector<uint8_t> &sk, const uint8_t *msg, size_t msgLen,
        const std::string &ctx, std::vector<uint8_t> &sigOut, const uint8_t *rnd32)
{
    if (sk.size() != SecretKeyBytes || ctx.size() > 255 || (!msg && msgLen > 0))
        return false;

    const uint8_t *rho = sk.data();
    const uint8_t *keyK = sk.data() + 32;
    const uint8_t *tr = sk.data() + 64;

    size_t off = 128;
    Poly s1[L], s2[K], t0[K];
    for (int i = 0; i < L; ++i) {
        polyEtaUnpack(s1[i], sk.data() + off);
        off += 128;
    }
    for (int i = 0; i < K; ++i) {
        polyEtaUnpack(s2[i], sk.data() + off);
        off += 128;
    }
    for (int i = 0; i < K; ++i) {
        polyT0Unpack(t0[i], sk.data() + off);
        off += 416;
    }

    // mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    uint8_t mu[64];
    {
        ShakeState st;
        st.init(Shake256Rate);
        st.absorb(tr, 64);
        const uint8_t prefix[2] = { 0x00, static_cast<uint8_t>(ctx.size()) };
        st.absorb(prefix, 2);
        if (!ctx.empty()) {
            st.absorb(reinterpret_cast<const uint8_t *>(ctx.data()), ctx.size());
        }
        if (msgLen > 0) {
            st.absorb(msg, msgLen);
        }
        st.squeeze(mu, sizeof(mu));
    }

    // rhoprime = SHAKE256(K || rnd || mu, 64)
    uint8_t rnd[32] = {};
    if (rnd32) {
        std::memcpy(rnd, rnd32, 32);
    }
    uint8_t rhoprime[64];
    {
        ShakeState st;
        st.init(Shake256Rate);
        st.absorb(keyK, 32);
        st.absorb(rnd, 32);
        st.absorb(mu, 64);
        st.squeeze(rhoprime, sizeof(rhoprime));
    }

    Poly mat[K][L];
    expandMatrixA(mat, rho);

    for (int i = 0; i < L; ++i) {
        polyNtt(s1[i]);
    }
    for (int i = 0; i < K; ++i) {
        polyNtt(s2[i]);
        polyNtt(t0[i]);
    }

    uint16_t kappa = 0;
    for (int attempt = 0; attempt < 10000; ++attempt) {
        Poly y[L], z[L];
        for (int i = 0; i < L; ++i) {
            polyUniformGamma1(y[i], rhoprime, static_cast<uint16_t>(kappa + i));
            z[i] = y[i];
            polyNtt(z[i]);
        }
        kappa = static_cast<uint16_t>(kappa + L);

        Poly w[K], w1[K], w0[K];
        polyVecMatrixPointwiseMont(w, mat, z);
        uint8_t w1Packed[K * 128];
        for (int i = 0; i < K; ++i) {
            polyReduce(w[i]);
            polyInvNttToMont(w[i]);
            polyCaddq(w[i]);
            for (int j = 0; j < N; ++j) {
                w1[i].coeffs[j] = decompose(w[i].coeffs[j], w0[i].coeffs[j]);
            }
            polyW1Pack(w1Packed + i * 128, w1[i]);
        }

        uint8_t ctilde[CTILDE_BYTES];
        {
            ShakeState st;
            st.init(Shake256Rate);
            st.absorb(mu, 64);
            st.absorb(w1Packed, sizeof(w1Packed));
            st.squeeze(ctilde, sizeof(ctilde));
        }

        Poly cp;
        polyChallenge(cp, ctilde);
        polyNtt(cp);

        bool reject = false;
        for (int i = 0; i < L; ++i) {
            polyPointwiseMont(z[i], cp, s1[i]);
            polyInvNttToMont(z[i]);
            polyAdd(z[i], z[i], y[i]);
            polyReduce(z[i]);
            if (polyChkNorm(z[i], GAMMA1 - BETA) != 0) {
                reject = true;
                break;
            }
        }
        if (reject)
            continue;

        Poly h[K];
        int totalHints = 0;
        for (int i = 0; i < K; ++i) {
            Poly cs2;
            polyPointwiseMont(cs2, cp, s2[i]);
            polyInvNttToMont(cs2);
            polySub(w0[i], w0[i], cs2);
            polyReduce(w0[i]);
            if (polyChkNorm(w0[i], GAMMA2 - BETA) != 0) {
                reject = true;
                break;
            }

            Poly ct0;
            polyPointwiseMont(ct0, cp, t0[i]);
            polyInvNttToMont(ct0);
            polyReduce(ct0);
            if (polyChkNorm(ct0, GAMMA2) != 0) {
                reject = true;
                break;
            }

            polyAdd(w0[i], w0[i], ct0);
            for (int j = 0; j < N; ++j) {
                const int32_t hint = makeHint(w0[i].coeffs[j], w1[i].coeffs[j]);
                h[i].coeffs[j] = hint;
                totalHints += hint;
            }
        }
        if (reject || totalHints > OMEGA)
            continue;

        // Pack signature: ctilde (48) || z (5 * 640) || hints (55 + 6) = 3309 bytes
        sigOut.assign(SignatureBytes, 0);
        std::memcpy(sigOut.data(), ctilde, CTILDE_BYTES);
        size_t sOff = CTILDE_BYTES;
        for (int i = 0; i < L; ++i) {
            polyZPack(sigOut.data() + sOff, z[i]);
            sOff += 640;
        }
        uint8_t *hintPtr = sigOut.data() + sOff;
        int kIdx = 0;
        for (int i = 0; i < K; ++i) {
            for (int j = 0; j < N; ++j) {
                if (h[i].coeffs[j] != 0) {
                    hintPtr[kIdx++] = static_cast<uint8_t>(j);
                }
            }
            hintPtr[OMEGA + i] = static_cast<uint8_t>(kIdx);
        }

        SecureZeroMemory(rhoprime, sizeof(rhoprime));
        SecureZeroMemory(rnd, sizeof(rnd));
        return true;
    }

    SecureZeroMemory(rhoprime, sizeof(rhoprime));
    SecureZeroMemory(rnd, sizeof(rnd));
    return false;
}

bool MlDsa65::verify(const std::vector<uint8_t> &pk, const uint8_t *msg, size_t msgLen,
        const std::string &ctx, const std::vector<uint8_t> &sig)
{
    if (pk.size() != PublicKeyBytes || sig.size() != SignatureBytes || ctx.size() > 255
            || (!msg && msgLen > 0)) {
        return false;
    }

    const uint8_t *rho = pk.data();
    Poly t1[K];
    for (int i = 0; i < K; ++i) {
        polyT1Unpack(t1[i], pk.data() + 32 + i * 320);
    }

    const uint8_t *ctilde = sig.data();
    Poly z[L];
    size_t sOff = CTILDE_BYTES;
    for (int i = 0; i < L; ++i) {
        polyZUnpack(z[i], sig.data() + sOff);
        sOff += 640;
        if (polyChkNorm(z[i], GAMMA1 - BETA) != 0)
            return false;
    }

    // Strict canonical hint decoding (FIPS 204 Algorithm 21)
    const uint8_t *hintPtr = sig.data() + sOff;
    Poly h[K];
    int kIdx = 0;
    for (int i = 0; i < K; ++i) {
        std::memset(h[i].coeffs, 0, sizeof(h[i].coeffs));
        const int endIdx = hintPtr[OMEGA + i];
        if (endIdx < kIdx || endIdx > OMEGA)
            return false;
        const int first = kIdx;
        for (int j = first; j < endIdx; ++j) {
            if (j > first && hintPtr[j] <= hintPtr[j - 1])
                return false;
            h[i].coeffs[hintPtr[j]] = 1;
        }
        kIdx = endIdx;
    }
    for (int j = kIdx; j < OMEGA; ++j) {
        if (hintPtr[j] != 0)
            return false;
    }

    // tr = SHAKE256(pk, 64); mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    uint8_t tr[64];
    shake256(pk.data(), pk.size(), tr, sizeof(tr));

    uint8_t mu[64];
    {
        ShakeState st;
        st.init(Shake256Rate);
        st.absorb(tr, 64);
        const uint8_t prefix[2] = { 0x00, static_cast<uint8_t>(ctx.size()) };
        st.absorb(prefix, 2);
        if (!ctx.empty()) {
            st.absorb(reinterpret_cast<const uint8_t *>(ctx.data()), ctx.size());
        }
        if (msgLen > 0) {
            st.absorb(msg, msgLen);
        }
        st.squeeze(mu, sizeof(mu));
    }

    Poly cp;
    polyChallenge(cp, ctilde);
    polyNtt(cp);

    Poly mat[K][L];
    expandMatrixA(mat, rho);

    for (int i = 0; i < L; ++i) {
        polyNtt(z[i]);
    }

    Poly w1[K];
    polyVecMatrixPointwiseMont(w1, mat, z);

    uint8_t w1Packed[K * 128];
    for (int i = 0; i < K; ++i) {
        polyShiftL(t1[i]);
        polyNtt(t1[i]);
        Poly ct1;
        polyPointwiseMont(ct1, cp, t1[i]);
        polySub(w1[i], w1[i], ct1);
        polyReduce(w1[i]);
        polyInvNttToMont(w1[i]);
        polyCaddq(w1[i]);

        for (int j = 0; j < N; ++j) {
            w1[i].coeffs[j] = useHint(w1[i].coeffs[j], h[i].coeffs[j]);
        }
        polyW1Pack(w1Packed + i * 128, w1[i]);
    }

    uint8_t ctilde2[CTILDE_BYTES];
    {
        ShakeState st;
        st.init(Shake256Rate);
        st.absorb(mu, 64);
        st.absorb(w1Packed, sizeof(w1Packed));
        st.squeeze(ctilde2, sizeof(ctilde2));
    }

    volatile uint8_t diff = 0;
    for (size_t i = 0; i < CTILDE_BYTES; ++i) {
        diff |= static_cast<uint8_t>(ctilde[i] ^ ctilde2[i]);
    }
    return diff == 0;
}

} // namespace ZeroWallPqc
