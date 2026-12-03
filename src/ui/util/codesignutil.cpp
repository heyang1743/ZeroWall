#include "codesignutil.h"

#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>

#include <common/common.h>

#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

namespace {

struct CachedSignEntry
{
    qint64 mtimeMs = 0;
    CodeSignInfo info;
};

QMutex g_cacheMutex;
QHash<QString, CachedSignEntry> g_signCache;
inline constexpr int MaxCacheEntries = 2048;

QString decodeOidParameter(const CRYPT_OBJID_BLOB &params)
{
    if (!params.pbData || params.cbData < 3)
        return {};
    // Simple ASN.1 OBJECT IDENTIFIER decoder (tag 0x06) for EC namedCurve parameters
    if (params.pbData[0] != 0x06)
        return {};
    const DWORD len = params.pbData[1];
    if (len == 0 || (2 + len) > params.cbData)
        return {};
    const BYTE *p = params.pbData + 2;
    QStringList arcs;
    arcs.append(QString::number(p[0] / 40));
    arcs.append(QString::number(p[0] % 40));
    quint64 val = 0;
    for (DWORD i = 1; i < len; ++i) {
        val = (val << 7) | (p[i] & 0x7F);
        if ((p[i] & 0x80) == 0) {
            arcs.append(QString::number(val));
            val = 0;
        }
    }
    return arcs.join(QLatin1Char('.'));
}

struct CertMeta
{
    QString publisher;
    QString pubKeyOid;
    QString curveOid;
    int keyBits = 0;
    QString sigAlgOid;
};

CertMeta extractCertMetaFromFile(const std::wstring &wpath)
{
    CertMeta meta;
    DWORD encoding = 0;
    DWORD contentType = 0;
    DWORD formatType = 0;
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;

    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, wpath.c_str(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType, &formatType, &hStore,
                &hMsg, nullptr)) {
        return meta;
    }

    DWORD signerInfoSize = 0;
    if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize)
            && signerInfoSize > 0) {
        QByteArray buf(int(signerInfoSize), '\0');
        auto *signerInfo = reinterpret_cast<PCMSG_SIGNER_INFO>(buf.data());
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, signerInfo, &signerInfoSize)) {
            if (signerInfo->HashAlgorithm.pszObjId) {
                meta.sigAlgOid = QString::fromLatin1(signerInfo->HashAlgorithm.pszObjId);
            }
            CERT_INFO certInfo = {};
            certInfo.Issuer = signerInfo->Issuer;
            certInfo.SerialNumber = signerInfo->SerialNumber;

            PCCERT_CONTEXT certCtx = CertFindCertificateInStore(hStore,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &certInfo,
                    nullptr);
            if (certCtx) {
                wchar_t nameBuf[256] = {};
                const DWORD chars = CertGetNameStringW(
                        certCtx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf, 256);
                if (chars > 1) {
                    meta.publisher = QString::fromWCharArray(nameBuf, int(chars - 1)).trimmed();
                }
                if (certCtx->pCertInfo) {
                    const auto &spki = certCtx->pCertInfo->SubjectPublicKeyInfo;
                    if (spki.Algorithm.pszObjId) {
                        meta.pubKeyOid = QString::fromLatin1(spki.Algorithm.pszObjId);
                    }
                    meta.curveOid = decodeOidParameter(spki.Algorithm.Parameters);
                    meta.keyBits = int(CertGetPublicKeyLength(
                            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                            const_cast<PCERT_PUBLIC_KEY_INFO>(&spki)));
                    if (certCtx->pCertInfo->SignatureAlgorithm.pszObjId) {
                        meta.sigAlgOid =
                                QString::fromLatin1(certCtx->pCertInfo->SignatureAlgorithm.pszObjId);
                    }
                }
                CertFreeCertificateContext(certCtx);
            }
        }
    }

    if (hStore) {
        CertCloseStore(hStore, 0);
    }
    if (hMsg) {
        CryptMsgClose(hMsg);
    }

    return meta;
}

bool verifyEmbeddedSignature(const std::wstring &wpath)
{
    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = wpath.c_str();

    WINTRUST_DATA trustData = {};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policyGuid, &trustData);

    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policyGuid, &trustData);

    return status == ERROR_SUCCESS;
}

bool verifyCatalogSignatureWithAlg(const std::wstring &wpath, HANDLE hFile, const wchar_t *alg,
        CertMeta &outMeta)
{
    GUID driverActionVerify = DRIVER_ACTION_VERIFY;
    HCATADMIN hCatAdmin = nullptr;
    if (!CryptCATAdminAcquireContext2(&hCatAdmin, &driverActionVerify, alg, nullptr, 0))
        return false;

    DWORD hashSize = 0;
    CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hashSize, nullptr, 0);
    if (hashSize == 0) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    QByteArray hashBuf(int(hashSize), '\0');
    if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hashSize,
                reinterpret_cast<BYTE *>(hashBuf.data()), 0)) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(
            hCatAdmin, reinterpret_cast<BYTE *>(hashBuf.data()), hashSize, 0, nullptr);

    bool valid = false;
    while (hCatInfo && !valid) {
        CATALOG_INFO catInfo = {};
        catInfo.cbStruct = sizeof(catInfo);
        if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
            const QString hashHex = QString::fromLatin1(hashBuf.toHex()).toUpper();
            const std::wstring wMemberTag = hashHex.toStdWString();

            WINTRUST_CATALOG_INFO wci = {};
            wci.cbStruct = sizeof(wci);
            wci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
            wci.pcwszMemberFilePath = wpath.c_str();
            wci.pcwszMemberTag = wMemberTag.c_str();
            wci.pbCalculatedFileHash = reinterpret_cast<BYTE *>(hashBuf.data());
            wci.cbCalculatedFileHash = hashSize;
            wci.hCatAdmin = hCatAdmin;

            WINTRUST_DATA trustData = {};
            trustData.cbStruct = sizeof(trustData);
            trustData.dwUIChoice = WTD_UI_NONE;
            trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
            trustData.dwUnionChoice = WTD_CHOICE_CATALOG;
            trustData.pCatalog = &wci;
            trustData.dwStateAction = WTD_STATEACTION_VERIFY;
            trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

            GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            const LONG status = WinVerifyTrust(
                    static_cast<HWND>(INVALID_HANDLE_VALUE), &policyGuid, &trustData);

            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policyGuid, &trustData);

            if (status == ERROR_SUCCESS) {
                valid = true;
                outMeta = extractCertMetaFromFile(catInfo.wszCatalogFile);
                break;
            }
        }

        HCATINFO prevCat = hCatInfo;
        hCatInfo = CryptCATAdminEnumCatalogFromHash(
                hCatAdmin, reinterpret_cast<BYTE *>(hashBuf.data()), hashSize, 0, &prevCat);
    }

    if (hCatInfo) {
        CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
    }
    CryptCATAdminReleaseContext(hCatAdmin, 0);
    return valid;
}

bool verifyCatalogSignature(const std::wstring &wpath, CertMeta &outMeta, bool &outUsedSha1Catalog)
{
    outUsedSha1Catalog = false;
    HANDLE hFile = CreateFileW(wpath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
        return false;

    bool valid = verifyCatalogSignatureWithAlg(wpath, hFile, BCRYPT_SHA256_ALGORITHM, outMeta);
    if (!valid) {
        valid = verifyCatalogSignatureWithAlg(wpath, hFile, BCRYPT_SHA1_ALGORITHM, outMeta);
        outUsedSha1Catalog = valid;
    }

    CloseHandle(hFile);
    return valid;
}

bool isMicrosoftPublisher(const QString &publisher)
{
    return publisher.startsWith(QLatin1String("Microsoft"), Qt::CaseInsensitive);
}

} // namespace

namespace CodeSignUtil {

void classifySignatureStrength(const QString &pubKeyOid, const QString &curveOid, int keyBits,
        const QString &sigAlgOid, CodeSignInfo &outInfo)
{
    outInfo.keyBits = keyBits;
    outInfo.isWeakOrDeprecatedAlg = false;
    outInfo.isCnsa2Aligned = false;

    // 1. Classify signature hash algorithm
    bool weakHash = false;
    bool cnsa2Hash = false;
    if (sigAlgOid == QLatin1String("1.2.840.113549.1.1.4") // md5WithRSAEncryption
            || sigAlgOid == QLatin1String("1.2.840.113549.2.5")) {
        outInfo.hashAlgorithm = QStringLiteral("MD5");
        weakHash = true;
    } else if (sigAlgOid == QLatin1String("1.2.840.113549.1.1.5") // sha1WithRSAEncryption
            || sigAlgOid == QLatin1String("1.2.840.10045.4.1") // ecdsa-with-SHA1
            || sigAlgOid == QLatin1String("1.3.14.3.2.26") // sha1
            || sigAlgOid == QLatin1String("1.3.14.3.2.29")) {
        outInfo.hashAlgorithm = QStringLiteral("SHA-1");
        weakHash = true;
    } else if (sigAlgOid == QLatin1String("1.2.840.113549.1.1.11") // sha256WithRSA
            || sigAlgOid == QLatin1String("1.2.840.10045.4.3.2") // ecdsa-with-SHA256
            || sigAlgOid == QLatin1String("2.16.840.1.101.3.4.2.1")) {
        outInfo.hashAlgorithm = QStringLiteral("SHA-256");
    } else if (sigAlgOid == QLatin1String("1.2.840.113549.1.1.12") // sha384WithRSA
            || sigAlgOid == QLatin1String("1.2.840.10045.4.3.3") // ecdsa-with-SHA384
            || sigAlgOid == QLatin1String("2.16.840.1.101.3.4.2.2")) {
        outInfo.hashAlgorithm = QStringLiteral("SHA-384");
        cnsa2Hash = true;
    } else if (sigAlgOid == QLatin1String("1.2.840.113549.1.1.13") // sha512WithRSA
            || sigAlgOid == QLatin1String("1.2.840.10045.4.3.4") // ecdsa-with-SHA512
            || sigAlgOid == QLatin1String("2.16.840.1.101.3.4.2.3")) {
        outInfo.hashAlgorithm = QStringLiteral("SHA-512");
        cnsa2Hash = true;
    } else if (sigAlgOid == QLatin1String("2.16.840.1.101.3.4.3.17")
            || sigAlgOid == QLatin1String("2.16.840.1.101.3.4.3.18")
            || sigAlgOid == QLatin1String("2.16.840.1.101.3.4.3.19")) {
        outInfo.hashAlgorithm = QStringLiteral("SHAKE256");
        cnsa2Hash = true;
    } else if (!sigAlgOid.isEmpty()) {
        outInfo.hashAlgorithm = sigAlgOid;
    }

    // 2. Classify public key algorithm & curve per NSA PP-26-4956 / CNSA 2.0
    if (pubKeyOid == QLatin1String("2.16.840.1.101.3.4.3.17")) {
        outInfo.keyAlgorithm = QStringLiteral("ML-DSA-44");
        outInfo.isCnsa2Aligned = true;
    } else if (pubKeyOid == QLatin1String("2.16.840.1.101.3.4.3.18")) {
        outInfo.keyAlgorithm = QStringLiteral("ML-DSA-65");
        outInfo.isCnsa2Aligned = true;
    } else if (pubKeyOid == QLatin1String("2.16.840.1.101.3.4.3.19")) {
        outInfo.keyAlgorithm = QStringLiteral("ML-DSA-87");
        outInfo.isCnsa2Aligned = true;
    } else if (pubKeyOid == QLatin1String("1.3.101.112")
            || pubKeyOid == QLatin1String("1.3.101.113")) {
        // Ed25519 / Ed448 flagged under PP-26-4956
        outInfo.keyAlgorithm =
                (pubKeyOid == QLatin1String("1.3.101.112")) ? QStringLiteral("Ed25519")
                                                            : QStringLiteral("Ed448");
        outInfo.isWeakOrDeprecatedAlg = true;
    } else if (pubKeyOid == QLatin1String("1.2.840.10045.2.1")) {
        // id-ecPublicKey: inspect namedCurve OID & bit length
        if (curveOid == QLatin1String("1.2.840.10045.3.1.7") || (keyBits > 0 && keyBits < 384)) {
            outInfo.keyAlgorithm = (curveOid == QLatin1String("1.2.840.10045.3.1.7"))
                    ? QStringLiteral("ECDSA-P256")
                    : QStringLiteral("ECDSA-%1").arg(keyBits);
            outInfo.isWeakOrDeprecatedAlg = true; // Flagged per NSA PP-26-4956!
        } else if (curveOid == QLatin1String("1.3.132.0.34") || keyBits == 384) {
            outInfo.keyAlgorithm = QStringLiteral("ECDSA-P384");
            outInfo.isCnsa2Aligned = cnsa2Hash;
        } else if (curveOid == QLatin1String("1.3.132.0.35") || keyBits >= 521) {
            outInfo.keyAlgorithm = QStringLiteral("ECDSA-P521");
            outInfo.isCnsa2Aligned = cnsa2Hash;
        } else {
            outInfo.keyAlgorithm = QStringLiteral("ECDSA");
            outInfo.isWeakOrDeprecatedAlg = true;
        }
    } else if (pubKeyOid == QLatin1String("1.2.840.113549.1.1.1")) {
        outInfo.keyAlgorithm = (keyBits > 0) ? QStringLiteral("RSA-%1").arg(keyBits)
                                             : QStringLiteral("RSA");
        if (keyBits > 0 && keyBits < 2048) {
            outInfo.isWeakOrDeprecatedAlg = true;
        } else if (keyBits >= 3072 && cnsa2Hash) {
            outInfo.isCnsa2Aligned = true;
        }
    } else if (!pubKeyOid.isEmpty()) {
        outInfo.keyAlgorithm = pubKeyOid;
    }

    if (weakHash) {
        outInfo.isWeakOrDeprecatedAlg = true;
        outInfo.isCnsa2Aligned = false;
    }
}

CodeSignInfo verifyFile(const QString &filePath)
{
    CodeSignInfo info;
    if (filePath.isEmpty())
        return info;

    const QFileInfo fi(filePath);
    if (!fi.exists() || !fi.isFile())
        return info;

    const QString cacheKey = fi.absoluteFilePath().toLower();
    const qint64 mtimeMs = fi.lastModified().toMSecsSinceEpoch();

    {
        QMutexLocker locker(&g_cacheMutex);
        const auto it = g_signCache.constFind(cacheKey);
        if (it != g_signCache.constEnd() && it->mtimeMs == mtimeMs)
            return it->info;
    }

    const std::wstring wpath = QDir::toNativeSeparators(fi.absoluteFilePath()).toStdWString();

    CertMeta meta = extractCertMetaFromFile(wpath);
    bool usedSha1Cat = false;
    if (!meta.publisher.isEmpty()) {
        info.isSigned = true;
        info.publisher = meta.publisher;
        info.isValid = verifyEmbeddedSignature(wpath);
    } else if (verifyCatalogSignature(wpath, meta, usedSha1Cat)) {
        info.isSigned = true;
        info.isValid = true;
        info.publisher =
                meta.publisher.isEmpty() ? QStringLiteral("Microsoft Windows") : meta.publisher;
    }

    if (info.isSigned) {
        classifySignatureStrength(
                meta.pubKeyOid, meta.curveOid, meta.keyBits, meta.sigAlgOid, info);
        if (usedSha1Cat) {
            info.hashAlgorithm = QStringLiteral("SHA-1");
            info.isWeakOrDeprecatedAlg = true;
            info.isCnsa2Aligned = false;
        }
    }

    info.isMicrosoft = info.isValid && isMicrosoftPublisher(info.publisher);

    {
        QMutexLocker locker(&g_cacheMutex);
        if (g_signCache.size() >= MaxCacheEntries) {
            g_signCache.clear();
        }
        g_signCache.insert(cacheKey, { mtimeMs, info });
    }

    return info;
}

bool isTrustedPublisher(const QString &publisher, const QStringList &trustedPublishers)
{
    const QString trimmed = publisher.trimmed();
    if (trimmed.isEmpty())
        return false;

    for (const QString &trusted : trustedPublishers) {
        const QString t = trusted.trimmed();
        if (t.isEmpty())
            continue;

        if (trimmed.compare(t, Qt::CaseInsensitive) == 0
                || trimmed.startsWith(t, Qt::CaseInsensitive)) {
            return true;
        }
    }
    return false;
}

void clearCache()
{
    QMutexLocker locker(&g_cacheMutex);
    g_signCache.clear();
}

} // namespace CodeSignUtil
