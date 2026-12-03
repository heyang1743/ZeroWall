#include "updatesignature.h"

#include <QCryptographicHash>
#include <QJsonDocument>
#include <QJsonObject>

#include <cstring>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

#include <engine/security/pqc_mldsa65.h>
#include <version/release_pubkeys.h>

namespace UpdateSignature {

namespace {

QByteArray computeSha384Raw(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha384);
}

QByteArray buildEcdsaDomainMessage(const QByteArray &payload)
{
    QByteArray msg;
    msg.reserve(payload.size() + 64);
    msg.append(ReleaseContext);
    msg.append('\0');
    msg.append(payload);
    return msg;
}

bool generateCngEcdsaP384KeyPair(
        QByteArray &outPubBlob, QByteArray &outPrivBlob, QString &errorOut)
{
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P384_ALGORITHM, nullptr, 0) != 0) {
        errorOut = QStringLiteral("CNG ECDSA_P384 provider unavailable");
        return false;
    }

    BCRYPT_KEY_HANDLE hKey = nullptr;
    bool ok = false;
    if (BCryptGenerateKeyPair(hAlg, &hKey, 384, 0) == 0 && BCryptFinalizeKeyPair(hKey, 0) == 0) {
        ULONG pubLen = 0;
        ULONG privLen = 0;
        if (BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &pubLen, 0) == 0
                && BCryptExportKey(hKey, nullptr, BCRYPT_ECCPRIVATE_BLOB, nullptr, 0, &privLen, 0)
                        == 0
                && pubLen > 0 && privLen > 0) {
            outPubBlob.resize(int(pubLen));
            outPrivBlob.resize(int(privLen));
            if (BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                        reinterpret_cast<PUCHAR>(outPubBlob.data()), pubLen, &pubLen, 0)
                            == 0
                    && BCryptExportKey(hKey, nullptr, BCRYPT_ECCPRIVATE_BLOB,
                               reinterpret_cast<PUCHAR>(outPrivBlob.data()), privLen, &privLen, 0)
                            == 0) {
                ok = true;
            }
        }
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!ok) {
        errorOut = QStringLiteral("Failed to generate/export CNG ECDSA-P384 keypair");
    }
    return ok;
}

bool signCngEcdsaP384(const QByteArray &privBlob, const QByteArray &payload, QByteArray &outSig,
        QString &errorOut)
{
    const QByteArray digest = computeSha384Raw(buildEcdsaDomainMessage(payload));
    if (digest.size() != 48) {
        errorOut = QStringLiteral("SHA-384 digest failed");
        return false;
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P384_ALGORITHM, nullptr, 0) != 0) {
        errorOut = QStringLiteral("CNG ECDSA_P384 provider unavailable");
        return false;
    }

    BCRYPT_KEY_HANDLE hKey = nullptr;
    bool ok = false;
    if (BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPRIVATE_BLOB, &hKey,
                const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(privBlob.constData())),
                ULONG(privBlob.size()), 0)
            == 0) {
        ULONG sigLen = 0;
        if (BCryptSignHash(hKey, nullptr,
                    const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(digest.constData())),
                    ULONG(digest.size()), nullptr, 0, &sigLen, 0)
                        == 0
                && sigLen > 0) {
            outSig.resize(int(sigLen));
            if (BCryptSignHash(hKey, nullptr,
                        const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(digest.constData())),
                        ULONG(digest.size()), reinterpret_cast<PUCHAR>(outSig.data()), sigLen,
                        &sigLen, 0)
                    == 0) {
                outSig.resize(int(sigLen));
                ok = true;
            }
        }
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!ok) {
        errorOut = QStringLiteral("CNG ECDSA-P384 signing failed");
    }
    return ok;
}

bool verifyCngEcdsaP384(const QByteArray &pubBlob, const QByteArray &payload, const QByteArray &sig)
{
    if (pubBlob.isEmpty() || sig.isEmpty())
        return false;

    const QByteArray digest = computeSha384Raw(buildEcdsaDomainMessage(payload));
    if (digest.size() != 48)
        return false;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P384_ALGORITHM, nullptr, 0) != 0)
        return false;

    BCRYPT_KEY_HANDLE hKey = nullptr;
    bool ok = false;
    if (BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hKey,
                const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(pubBlob.constData())),
                ULONG(pubBlob.size()), 0)
            == 0) {
        const NTSTATUS st = BCryptVerifySignature(hKey, nullptr,
                const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(digest.constData())),
                ULONG(digest.size()),
                const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(sig.constData())),
                ULONG(sig.size()), 0);
        ok = (st == 0);
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

} // namespace

QString computeKeyId(const QByteArray &mlDsa65Pub, const QByteArray &ecdsaP384PubBlob)
{
    QCryptographicHash h(QCryptographicHash::Sha384);
    h.addData("ZeroWall-HybridKeyId-v1|");
    h.addData(mlDsa65Pub);
    h.addData("|");
    h.addData(ecdsaP384PubBlob);
    return QString::fromLatin1(h.result().toHex().left(16));
}

bool hasPinnedPublicKeys()
{
    const HybridKeyPair kp = pinnedPublicKeys();
    return kp.mlDsa65Pub.size() == int(ZeroWallPqc::MlDsa65::PublicKeyBytes)
            && !kp.ecdsaP384PubBlob.isEmpty();
}

HybridKeyPair pinnedPublicKeys()
{
    HybridKeyPair kp;
    const QByteArray mlB64(ZEROWALL_RELEASE_PUBKEY_MLDSA65_B64);
    const QByteArray ecB64(ZEROWALL_RELEASE_PUBKEY_ECDSA384_B64);
    if (!mlB64.isEmpty() && !ecB64.isEmpty()) {
        kp.mlDsa65Pub = QByteArray::fromBase64(mlB64);
        kp.ecdsaP384PubBlob = QByteArray::fromBase64(ecB64);
        kp.keyId = computeKeyId(kp.mlDsa65Pub, kp.ecdsaP384PubBlob);
    }
    return kp;
}

bool generateHybridKeyPair(HybridKeyPair &outKeyPair, QString &errorOut)
{
    outKeyPair = {};
    std::vector<uint8_t> pk, sk;
    if (!ZeroWallPqc::MlDsa65::keyGen(pk, sk)) {
        errorOut = QStringLiteral("ML-DSA-65 key generation failed");
        return false;
    }

    QByteArray ecPub, ecPriv;
    if (!generateCngEcdsaP384KeyPair(ecPub, ecPriv, errorOut)) {
        SecureZeroMemory(sk.data(), sk.size());
        return false;
    }

    outKeyPair.mlDsa65Pub = QByteArray(reinterpret_cast<const char *>(pk.data()), int(pk.size()));
    outKeyPair.mlDsa65Sec = QByteArray(reinterpret_cast<const char *>(sk.data()), int(sk.size()));
    outKeyPair.ecdsaP384PubBlob = ecPub;
    outKeyPair.ecdsaP384PrivBlob = ecPriv;
    outKeyPair.keyId = computeKeyId(outKeyPair.mlDsa65Pub, outKeyPair.ecdsaP384PubBlob);

    SecureZeroMemory(sk.data(), sk.size());
    return true;
}

QByteArray serializePrivateKeyJson(const HybridKeyPair &kp)
{
    QJsonObject o;
    o.insert(QStringLiteral("version"), 1);
    o.insert(QStringLiteral("scheme"), QString::fromLatin1(HybridSchemeName));
    o.insert(QStringLiteral("keyId"), kp.keyId);
    o.insert(QStringLiteral("mlDsa65Pub"), QString::fromLatin1(kp.mlDsa65Pub.toBase64()));
    o.insert(QStringLiteral("mlDsa65Sec"), QString::fromLatin1(kp.mlDsa65Sec.toBase64()));
    o.insert(QStringLiteral("ecdsaP384Pub"), QString::fromLatin1(kp.ecdsaP384PubBlob.toBase64()));
    o.insert(QStringLiteral("ecdsaP384Priv"), QString::fromLatin1(kp.ecdsaP384PrivBlob.toBase64()));
    return QJsonDocument(o).toJson(QJsonDocument::Indented);
}

bool parsePrivateKeyJson(const QByteArray &json, HybridKeyPair &outKeyPair, QString &errorOut)
{
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        errorOut = QStringLiteral("Invalid signing key JSON: ") + err.errorString();
        return false;
    }
    const QJsonObject o = doc.object();
    HybridKeyPair kp;
    kp.mlDsa65Pub = QByteArray::fromBase64(o.value(QStringLiteral("mlDsa65Pub")).toString().toLatin1());
    kp.mlDsa65Sec = QByteArray::fromBase64(o.value(QStringLiteral("mlDsa65Sec")).toString().toLatin1());
    kp.ecdsaP384PubBlob =
            QByteArray::fromBase64(o.value(QStringLiteral("ecdsaP384Pub")).toString().toLatin1());
    kp.ecdsaP384PrivBlob =
            QByteArray::fromBase64(o.value(QStringLiteral("ecdsaP384Priv")).toString().toLatin1());

    if (kp.mlDsa65Pub.size() != int(ZeroWallPqc::MlDsa65::PublicKeyBytes)
            || kp.mlDsa65Sec.size() != int(ZeroWallPqc::MlDsa65::SecretKeyBytes)
            || kp.ecdsaP384PubBlob.isEmpty() || kp.ecdsaP384PrivBlob.isEmpty()) {
        errorOut = QStringLiteral("Signing key JSON is missing required ML-DSA-65 or ECDSA-P384 fields");
        return false;
    }

    kp.keyId = computeKeyId(kp.mlDsa65Pub, kp.ecdsaP384PubBlob);
    outKeyPair = std::move(kp);
    return true;
}

QByteArray formatPublicKeyHeader(const HybridKeyPair &kp)
{
    QByteArray out;
    out.append("#ifndef ZEROWALL_RELEASE_PUBKEYS_H\n");
    out.append("#define ZEROWALL_RELEASE_PUBKEYS_H\n\n");
    out.append("// Official ZeroWall Hybrid Post-Quantum Release Signing Public Keys\n");
    out.append("// Scheme: ML-DSA-65 (NIST FIPS 204) + ECDSA-P384/SHA-384 (CNSA 2.0)\n");
    out.append("// Key ID: ");
    out.append(kp.keyId.toLatin1());
    out.append("\n// NEVER commit the corresponding private key to version control.\n\n");
    out.append("#define ZEROWALL_RELEASE_KEY_ID \"");
    out.append(kp.keyId.toLatin1());
    out.append("\"\n");
    out.append("#define ZEROWALL_RELEASE_PUBKEY_MLDSA65_B64 \\\n    \"");
    const QByteArray mlB64 = kp.mlDsa65Pub.toBase64();
    for (int i = 0; i < mlB64.size(); i += 76) {
        if (i > 0) {
            out.append("\" \\\n    \"");
        }
        out.append(mlB64.mid(i, 76));
    }
    out.append("\"\n\n");
    out.append("#define ZEROWALL_RELEASE_PUBKEY_ECDSA384_B64 \"");
    out.append(kp.ecdsaP384PubBlob.toBase64());
    out.append("\"\n\n");
    out.append("#endif // ZEROWALL_RELEASE_PUBKEYS_H\n");
    return out;
}

bool signPayloadHybrid(const HybridKeyPair &kp, const QByteArray &payload, QByteArray &outSigJson,
        QString &errorOut)
{
    if (kp.mlDsa65Sec.size() != int(ZeroWallPqc::MlDsa65::SecretKeyBytes)
            || kp.ecdsaP384PrivBlob.isEmpty()) {
        errorOut = QStringLiteral("Invalid hybrid private keypair");
        return false;
    }

    std::vector<uint8_t> skVec(
            reinterpret_cast<const uint8_t *>(kp.mlDsa65Sec.constData()),
            reinterpret_cast<const uint8_t *>(kp.mlDsa65Sec.constData()) + kp.mlDsa65Sec.size());
    std::vector<uint8_t> mlSig;
    const bool mlOk = ZeroWallPqc::MlDsa65::sign(skVec,
            reinterpret_cast<const uint8_t *>(payload.constData()), size_t(payload.size()),
            ReleaseContext, mlSig);
    SecureZeroMemory(skVec.data(), skVec.size());
    if (!mlOk || mlSig.size() != ZeroWallPqc::MlDsa65::SignatureBytes) {
        errorOut = QStringLiteral("ML-DSA-65 signing failed");
        return false;
    }

    QByteArray ecSig;
    if (!signCngEcdsaP384(kp.ecdsaP384PrivBlob, payload, ecSig, errorOut)) {
        return false;
    }

    QJsonObject o;
    o.insert(QStringLiteral("version"), 1);
    o.insert(QStringLiteral("scheme"), QString::fromLatin1(HybridSchemeName));
    o.insert(QStringLiteral("context"), QString::fromLatin1(ReleaseContext));
    o.insert(QStringLiteral("keyId"), computeKeyId(kp.mlDsa65Pub, kp.ecdsaP384PubBlob));
    o.insert(QStringLiteral("mlDsa65Sig"),
            QString::fromLatin1(
                    QByteArray(reinterpret_cast<const char *>(mlSig.data()), int(mlSig.size()))
                            .toBase64()));
    o.insert(QStringLiteral("ecdsaP384Sig"), QString::fromLatin1(ecSig.toBase64()));

    outSigJson = QJsonDocument(o).toJson(QJsonDocument::Indented);
    return true;
}

bool verifyPayloadHybrid(const HybridKeyPair &pubKeys, const QByteArray &payload,
        const QByteArray &sigJson, QString &errorOut)
{
    if (pubKeys.mlDsa65Pub.size() != int(ZeroWallPqc::MlDsa65::PublicKeyBytes)
            || pubKeys.ecdsaP384PubBlob.isEmpty()) {
        errorOut = QStringLiteral("Pinned PQC/CNSA 2.0 release public keys are unavailable");
        return false;
    }

    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(sigJson, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        errorOut = QStringLiteral("Invalid release signature JSON");
        return false;
    }
    const QJsonObject o = doc.object();
    if (o.value(QStringLiteral("version")).toInt(0) != 1
            || o.value(QStringLiteral("scheme")).toString() != QLatin1String(HybridSchemeName)
            || o.value(QStringLiteral("context")).toString() != QLatin1String(ReleaseContext)) {
        errorOut = QStringLiteral("Unsupported or mismatched release signature scheme/context");
        return false;
    }

    const QString expectedKeyId = computeKeyId(pubKeys.mlDsa65Pub, pubKeys.ecdsaP384PubBlob);
    const QString sigKeyId = o.value(QStringLiteral("keyId")).toString().trimmed();
    if (!sigKeyId.isEmpty() && sigKeyId != expectedKeyId) {
        errorOut = QStringLiteral("Release signature keyId mismatch (expected %1, got %2)")
                           .arg(expectedKeyId, sigKeyId);
        return false;
    }

    const QByteArray mlSigBytes =
            QByteArray::fromBase64(o.value(QStringLiteral("mlDsa65Sig")).toString().toLatin1());
    const QByteArray ecSigBytes =
            QByteArray::fromBase64(o.value(QStringLiteral("ecdsaP384Sig")).toString().toLatin1());
    if (mlSigBytes.size() != int(ZeroWallPqc::MlDsa65::SignatureBytes) || ecSigBytes.isEmpty()) {
        errorOut = QStringLiteral("Malformed ML-DSA-65 or ECDSA-P384 signature blob");
        return false;
    }

    // 1. Verify FIPS 204 ML-DSA-65 (Post-Quantum)
    const std::vector<uint8_t> pkVec(
            reinterpret_cast<const uint8_t *>(pubKeys.mlDsa65Pub.constData()),
            reinterpret_cast<const uint8_t *>(pubKeys.mlDsa65Pub.constData())
                    + pubKeys.mlDsa65Pub.size());
    const std::vector<uint8_t> sigVec(
            reinterpret_cast<const uint8_t *>(mlSigBytes.constData()),
            reinterpret_cast<const uint8_t *>(mlSigBytes.constData()) + mlSigBytes.size());
    if (!ZeroWallPqc::MlDsa65::verify(pkVec,
                reinterpret_cast<const uint8_t *>(payload.constData()), size_t(payload.size()),
                ReleaseContext, sigVec)) {
        errorOut = QStringLiteral("FIPS 204 ML-DSA-65 post-quantum signature verification failed");
        return false;
    }

    // 2. Verify CNSA 2.0 ECDSA-P384 / SHA-384 (Classical)
    if (!verifyCngEcdsaP384(pubKeys.ecdsaP384PubBlob, payload, ecSigBytes)) {
        errorOut = QStringLiteral("CNSA 2.0 ECDSA-P384/SHA-384 signature verification failed");
        return false;
    }

    return true;
}

bool verifyPayloadWithPinnedKeys(
        const QByteArray &payload, const QByteArray &sigJson, QString &errorOut)
{
    return verifyPayloadHybrid(pinnedPublicKeys(), payload, sigJson, errorOut);
}

} // namespace UpdateSignature
