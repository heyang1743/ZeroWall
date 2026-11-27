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

QString extractPublisherFromFile(const std::wstring &wpath)
{
    DWORD encoding = 0;
    DWORD contentType = 0;
    DWORD formatType = 0;
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;

    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, wpath.c_str(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType, &formatType, &hStore,
                &hMsg, nullptr)) {
        return {};
    }

    QString publisher;
    DWORD signerInfoSize = 0;
    if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize)
            && signerInfoSize > 0) {
        QByteArray buf(int(signerInfoSize), '\0');
        auto *signerInfo = reinterpret_cast<PCMSG_SIGNER_INFO>(buf.data());
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, signerInfo, &signerInfoSize)) {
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
                    publisher = QString::fromWCharArray(nameBuf, int(chars - 1)).trimmed();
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

    return publisher;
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
        QString &outPublisher)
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
            wci.hMemberFile = hFile;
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
                outPublisher = extractPublisherFromFile(catInfo.wszCatalogFile);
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

bool verifyCatalogSignature(const std::wstring &wpath, QString &outPublisher)
{
    HANDLE hFile = CreateFileW(wpath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
        return false;

    bool valid = verifyCatalogSignatureWithAlg(wpath, hFile, BCRYPT_SHA256_ALGORITHM, outPublisher);
    if (!valid) {
        valid = verifyCatalogSignatureWithAlg(wpath, hFile, BCRYPT_SHA1_ALGORITHM, outPublisher);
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

    QString publisher = extractPublisherFromFile(wpath);
    if (!publisher.isEmpty()) {
        info.isSigned = true;
        info.publisher = publisher;
        info.isValid = verifyEmbeddedSignature(wpath);
    } else if (verifyCatalogSignature(wpath, publisher)) {
        info.isSigned = true;
        info.isValid = true;
        info.publisher = publisher.isEmpty() ? QStringLiteral("Microsoft Windows") : publisher;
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
