#ifndef ZEROWALL_UPDATESIGNATURE_H
#define ZEROWALL_UPDATESIGNATURE_H

#include <QByteArray>
#include <QString>

// Hybrid Post-Quantum + CNSA 2.0 Offline Update Signature Engine:
// Combines NIST FIPS 204 ML-DSA-65 (pure C++20) AND Windows CNG ECDSA P-384 / SHA-384.
// BOTH signatures must verify for a release manifest (SHA256SUMS.txt) to be trusted.
namespace UpdateSignature {

constexpr const char *HybridSchemeName = "ML-DSA-65+ECDSA-P384-SHA384";
constexpr const char *ReleaseContext = "ZeroWall-Release-SHA256SUMS-v1";

struct HybridKeyPair
{
    QByteArray mlDsa65Pub; // 1952 bytes
    QByteArray mlDsa65Sec; // 4032 bytes
    QByteArray ecdsaP384PubBlob; // BCRYPT_ECCPUBLIC_BLOB (104 bytes)
    QByteArray ecdsaP384PrivBlob; // BCRYPT_ECCPRIVATE_BLOB (152 bytes)
    QString keyId; // 16-hex SHA-384 fingerprint of public keys
};

// Returns true when official release public keys are compiled into release_pubkeys.h.
bool hasPinnedPublicKeys();

// Returns the compiled-in pinned public keys (empty if not provisioned).
HybridKeyPair pinnedPublicKeys();

// Computes deterministic 16-char lowercase hex SHA-384 fingerprint of a public key pair.
QString computeKeyId(const QByteArray &mlDsa65Pub, const QByteArray &ecdsaP384PubBlob);

// Generates a fresh ML-DSA-65 + CNG ECDSA-P384 keypair.
bool generateHybridKeyPair(HybridKeyPair &outKeyPair, QString &errorOut);

// Serializes/deserializes private keypair JSON (for offline signing or CI secret storage).
QByteArray serializePrivateKeyJson(const HybridKeyPair &kp);
bool parsePrivateKeyJson(const QByteArray &json, HybridKeyPair &outKeyPair, QString &errorOut);

// Formats a ready-to-compile C++ header (src/version/release_pubkeys.h) with ONLY public keys.
QByteArray formatPublicKeyHeader(const HybridKeyPair &kp);

// Signs payload bytes (e.g. SHA256SUMS.txt) producing a JSON SHA256SUMS.txt.sig envelope.
bool signPayloadHybrid(const HybridKeyPair &kp, const QByteArray &payload, QByteArray &outSigJson,
        QString &errorOut);

// Verifies BOTH ML-DSA-65 and ECDSA-P384/SHA-384 signatures in sigJson over exact payload bytes.
bool verifyPayloadHybrid(const HybridKeyPair &pubKeys, const QByteArray &payload,
        const QByteArray &sigJson, QString &errorOut);

// Convenience wrapper verifying against the compiled-in pinned release public keys.
bool verifyPayloadWithPinnedKeys(
        const QByteArray &payload, const QByteArray &sigJson, QString &errorOut);

} // namespace UpdateSignature

#endif // ZEROWALL_UPDATESIGNATURE_H
