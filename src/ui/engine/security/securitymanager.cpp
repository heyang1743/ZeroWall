#include "securitymanager.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>

#include <common/processhardening.h>
#include <util/dateutil.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

namespace {

const QLoggingCategory LC("engine.security");
const QString GenesisHash = QString(64, QLatin1Char('0'));
constexpr int CurrentSealSchemaVersion = 3; // v3: CNSA 2.0 HMAC-SHA384 config integrity seal
constexpr quint32 LocalSecretPbkdf2Iterations = 100000;

QMutex g_entropyMutex;
QString g_entropyRootPath;
QByteArray g_cachedProfileEntropy;

QByteArray loadOrCreateProfileEntropy(bool createIfMissing)
{
    QMutexLocker locker(&g_entropyMutex);
    if (!g_cachedProfileEntropy.isEmpty())
        return g_cachedProfileEntropy;
    if (g_entropyRootPath.isEmpty())
        return {};

    const QString path = QDir::cleanPath(g_entropyRootPath) + QStringLiteral("/.entropy");
    QFile f(path);
    if (f.exists() && f.open(QIODevice::ReadOnly)) {
        const QByteArray raw = f.readAll();
        if (raw.size() == 32) {
            g_cachedProfileEntropy = raw;
            return g_cachedProfileEntropy;
        }
    }

    if (!createIfMissing)
        return {};

    const QByteArray fresh = SecurityManager::randomBytes(32);
    if (fresh.size() != 32)
        return {};

    QDir().mkpath(QFileInfo(path).absolutePath());
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate) && f.write(fresh) == fresh.size()) {
        f.flush();
        g_cachedProfileEntropy = fresh;
        return g_cachedProfileEntropy;
    }
    return {};
}

QByteArray readLegacyMachineKeyMaterial(bool localMachineScope)
{
    QByteArray material = "ZeroWall-v1.1.7-LocalSecret-Key|";
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0,
                KEY_READ | KEY_WOW64_64KEY, &hKey)
            == ERROR_SUCCESS) {
        wchar_t guidBuf[128] = {};
        DWORD cb = sizeof(guidBuf);
        if (RegQueryValueExW(hKey, L"MachineGuid", nullptr, nullptr,
                    reinterpret_cast<LPBYTE>(guidBuf), &cb)
                == ERROR_SUCCESS) {
            material.append(QString::fromWCharArray(guidBuf).toUtf8());
        }
        RegCloseKey(hKey);
    }
    if (!localMachineScope) {
        wchar_t userBuf[256] = {};
        DWORD len = DWORD(std::size(userBuf));
        if (GetUserNameW(userBuf, &len) && len > 0) {
            material.append('|');
            material.append(QString::fromWCharArray(userBuf, int(len - 1)).toUtf8());
        }
    }
    return QCryptographicHash::hash(material, QCryptographicHash::Sha256);
}

QByteArray deriveHardenedLocalKey(bool localMachineScope, const QByteArray &entropy, bool useSha384)
{
    if (entropy.size() != 32)
        return {};
    const QByteArray machineSeed = readLegacyMachineKeyMaterial(localMachineScope);
    QByteArray secret;
    secret.reserve(machineSeed.size() + entropy.size() + 24);
    secret.append(useSha384 ? "ZeroWall-v1.2.4-CNSA2|" : "ZeroWall-v1.2.2|");
    secret.append(machineSeed);
    secret.append(entropy);
    return useSha384
            ? SecurityManager::derivePbkdf2Sha384(secret, entropy, LocalSecretPbkdf2Iterations)
            : SecurityManager::derivePbkdf2Sha256(secret, entropy, LocalSecretPbkdf2Iterations);
}

constexpr qint64 backoffSecondsForFailures(int failures)
{
    if (failures < 3)
        return 0;
    if (failures == 3)
        return 5;
    if (failures == 4)
        return 15;
    if (failures == 5)
        return 60;
    return 300;
}

} // namespace

SecurityManager::SecurityManager(const QString &profilePath, QObject *parent) :
    QObject(parent), m_profilePath(profilePath), m_lastAuditHash(GenesisHash)
{
}

void SecurityManager::setProfileEntropyRoot(const QString &profilePath)
{
    QMutexLocker locker(&g_entropyMutex);
    const QString cleaned = profilePath.isEmpty() ? QString() : QDir::cleanPath(profilePath);
    if (g_entropyRootPath != cleaned) {
        g_entropyRootPath = cleaned;
        g_cachedProfileEntropy.clear();
    }
}

void SecurityManager::setUp()
{
    if (!m_profilePath.isEmpty()) {
        QDir().mkpath(m_profilePath);
        setProfileEntropyRoot(m_profilePath);
        loadOrCreateProfileEntropy(/*createIfMissing=*/true);
    }

    loadState();

    {
        QMutexLocker locker(&m_mutex);
        loadAuditTailLocked();
    }

    // Verify audit chain & config seal on startup
    int brokenSeq = 0;
    const bool chainOk = verifyAuditChain(nullptr, &brokenSeq);
    if (!chainOk) {
        qCWarning(LC) << "Security audit chain broken at seq:" << brokenSeq;
    }

    QString sealMsg;
    if (!verifyConfigSeal(QByteArray(), sealMsg)) {
        recordAudit(QStringLiteral("critical"), QStringLiteral("CONFIG_SEAL"),
                QStringLiteral("ZeroWallSvc"), sealMsg);
        emit securityAlert(QStringLiteral("CONFIG_SEAL"), sealMsg);
    }
}

void SecurityManager::tearDown()
{
    updateConfigSeal();
}

QByteArray SecurityManager::randomBytes(int count)
{
    if (count <= 0)
        return {};
    QByteArray out(count, Qt::Uninitialized);
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(out.data()), ULONG(out.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG)
            != 0) {
        return {};
    }
    return out;
}

QByteArray SecurityManager::derivePbkdf2Sha256(
        const QByteArray &passwordUtf8, const QByteArray &salt, quint32 iterations)
{
    if (salt.isEmpty() || iterations == 0)
        return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(
                &hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)
            != 0) {
        return {};
    }

    QByteArray derived(DerivedKeyBytes, Qt::Uninitialized);
    const NTSTATUS st = BCryptDeriveKeyPBKDF2(hAlg,
            const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(passwordUtf8.constData())),
            ULONG(passwordUtf8.size()),
            const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(salt.constData())),
            ULONG(salt.size()), ULONGLONG(iterations), reinterpret_cast<PUCHAR>(derived.data()),
            ULONG(derived.size()), 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (st != 0)
        return {};
    return derived;
}

QByteArray SecurityManager::derivePbkdf2Sha384(
        const QByteArray &passwordUtf8, const QByteArray &salt, quint32 iterations)
{
    if (salt.isEmpty() || iterations == 0)
        return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(
                &hAlg, BCRYPT_SHA384_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)
            != 0) {
        return {};
    }

    QByteArray derived(DerivedKeyBytes, Qt::Uninitialized);
    const NTSTATUS st = BCryptDeriveKeyPBKDF2(hAlg,
            const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(passwordUtf8.constData())),
            ULONG(passwordUtf8.size()),
            const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(salt.constData())),
            ULONG(salt.size()), ULONGLONG(iterations), reinterpret_cast<PUCHAR>(derived.data()),
            ULONG(derived.size()), 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (st != 0)
        return {};
    return derived;
}

bool SecurityManager::constantTimeEquals(const QByteArray &a, const QByteArray &b)
{
    if (a.size() != b.size() || a.isEmpty())
        return false;

    volatile unsigned char diff = 0;
    for (qsizetype i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a.at(i) ^ b.at(i));
    }
    return diff == 0;
}

QByteArray SecurityManager::computeHmacSha256(const QByteArray &key, const QByteArray &data)
{
    if (key.isEmpty())
        return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(
                &hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)
            != 0) {
        return {};
    }

    DWORD objLen = 0;
    DWORD cbData = 0;
    QByteArray mac;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen),
                sizeof(objLen), &cbData, 0)
            == 0) {
        QByteArray hashObj(int(objLen), Qt::Uninitialized);
        BCRYPT_HASH_HANDLE hHash = nullptr;
        if (BCryptCreateHash(hAlg, &hHash, reinterpret_cast<PUCHAR>(hashObj.data()), objLen,
                    const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(key.constData())),
                    ULONG(key.size()), 0)
                == 0) {
            if (data.isEmpty()
                    || BCryptHashData(hHash,
                               const_cast<PUCHAR>(
                                       reinterpret_cast<const UCHAR *>(data.constData())),
                               ULONG(data.size()), 0)
                            == 0) {
                mac.resize(32);
                if (BCryptFinishHash(hHash, reinterpret_cast<PUCHAR>(mac.data()), 32, 0) != 0) {
                    mac.clear();
                }
            }
            BCryptDestroyHash(hHash);
        }
    }

    BCryptCloseAlgorithmProvider(hAlg, 0);
    return mac;
}

QByteArray SecurityManager::computeHmacSha384(const QByteArray &key, const QByteArray &data)
{
    if (key.isEmpty())
        return {};
    const std::string raw = ZeroWallSecurity::computeHmacSha384Raw(
            std::string(key.constData(), size_t(key.size())),
            std::string(data.constData(), size_t(data.size())));
    if (raw.size() != 48)
        return {};
    return QByteArray(raw.data(), int(raw.size()));
}

QByteArray SecurityManager::dpapiProtect(const QByteArray &plain, bool localMachineScope)
{
    if (plain.isEmpty())
        return {};

    // Pure CNG AES-256-GCM authenticated encryption (CNSA 2.0, zero CryptUnprotectData import).
    // Wire format v3 (CNSA 2.0: .entropy + PBKDF2-HMAC-SHA384 100k + AES-256-GCM):
    //   [1B flag: 4=user, 5=machine][12B nonce][16B GCM tag][N bytes ciphertext]
    // Wire format v2 (legacy PBKDF2-SHA256): flag 2=user, 3=machine
    // Wire format v1 (fallback when no profile entropy root): flag 0=user, 1=machine
    const QByteArray entropy = loadOrCreateProfileEntropy(/*createIfMissing=*/true);
    const bool useV3 = (entropy.size() == 32);
    const QByteArray key = useV3
            ? deriveHardenedLocalKey(localMachineScope, entropy, /*useSha384=*/true)
            : readLegacyMachineKeyMaterial(localMachineScope);
    const char scopeByte = useV3 ? char(localMachineScope ? 5 : 4)
                                 : char(localMachineScope ? 1 : 0);
    const QByteArray nonce = randomBytes(12);
    if (key.size() != 32 || nonce.size() != 12)
        return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0)
        return {};

    QByteArray out;
    if (BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_GCM)),
                ULONG(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0)
            == 0) {
        BCRYPT_KEY_HANDLE hKey = nullptr;
        if (BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0,
                    const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(key.constData())),
                    ULONG(key.size()), 0)
                == 0) {
            QByteArray tag(16, Qt::Uninitialized);
            QByteArray cipher(plain.size(), Qt::Uninitialized);
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
            BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
            authInfo.pbNonce = const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(nonce.constData()));
            authInfo.cbNonce = ULONG(nonce.size());
            authInfo.pbTag = reinterpret_cast<PUCHAR>(tag.data());
            authInfo.cbTag = ULONG(tag.size());

            ULONG cbResult = 0;
            if (BCryptEncrypt(hKey,
                        const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(plain.constData())),
                        ULONG(plain.size()), &authInfo, nullptr, 0,
                        reinterpret_cast<PUCHAR>(cipher.data()), ULONG(cipher.size()), &cbResult, 0)
                    == 0) {
                out.reserve(1 + 12 + 16 + int(cbResult));
                out.append(scopeByte);
                out.append(nonce);
                out.append(tag);
                out.append(cipher.constData(), int(cbResult));
            }
            BCryptDestroyKey(hKey);
        }
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return out;
}

QByteArray SecurityManager::dpapiUnprotect(const QByteArray &cipher)
{
    if (cipher.size() <= 1 + 12 + 16)
        return {};

    const unsigned char flag = static_cast<unsigned char>(cipher.at(0));
    const bool isV3 = (flag == 4 || flag == 5);
    const bool isV2 = (flag == 2 || flag == 3);
    const bool localMachineScope = (flag == 1 || flag == 3 || flag == 5);
    const QByteArray nonce = cipher.mid(1, 12);
    const QByteArray tag = cipher.mid(13, 16);
    const QByteArray enc = cipher.mid(29);
    const QByteArray key = (isV3 || isV2)
            ? deriveHardenedLocalKey(localMachineScope,
                      loadOrCreateProfileEntropy(/*createIfMissing=*/false), isV3)
            : readLegacyMachineKeyMaterial(localMachineScope);
    if (key.size() != 32)
        return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0)
        return {};

    QByteArray plain;
    if (BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_GCM)),
                ULONG(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0)
            == 0) {
        BCRYPT_KEY_HANDLE hKey = nullptr;
        if (BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0,
                    const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(key.constData())),
                    ULONG(key.size()), 0)
                == 0) {
            plain.resize(enc.size());
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
            BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
            authInfo.pbNonce = const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(nonce.constData()));
            authInfo.cbNonce = ULONG(nonce.size());
            authInfo.pbTag = const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(tag.constData()));
            authInfo.cbTag = ULONG(tag.size());

            ULONG cbResult = 0;
            if (BCryptDecrypt(hKey,
                        const_cast<PUCHAR>(reinterpret_cast<const UCHAR *>(enc.constData())),
                        ULONG(enc.size()), &authInfo, nullptr, 0,
                        reinterpret_cast<PUCHAR>(plain.data()), ULONG(plain.size()), &cbResult, 0)
                    == 0) {
                plain.resize(int(cbResult));
            } else {
                plain.clear();
            }
            BCryptDestroyKey(hKey);
        }
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return plain;
}

QString SecurityManager::computeAuditEntryHash(const SecurityAuditEntry &entry)
{
    const QByteArray payload = QStringLiteral("%1|%2|%3|%4|%5|%6|%7")
                                       .arg(entry.seq)
                                       .arg(entry.timestamp)
                                       .arg(entry.severity, entry.category, entry.actor,
                                               entry.detail, entry.prevHash)
                                       .toUtf8();
    return QString::fromLatin1(
            QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex());
}

bool SecurityManager::isSafeFilePath(const QString &path, QString &errorOut)
{
    if (path.isEmpty()) {
        errorOut = QStringLiteral("Path is empty");
        return false;
    }
    if (path.size() > 1024) {
        errorOut = QStringLiteral("Path exceeds maximum length");
        return false;
    }
    for (QChar ch : path) {
        const ushort u = ch.unicode();
        if (u < 0x20 || u == 0x7F) {
            errorOut = QStringLiteral("Path contains forbidden control characters");
            return false;
        }
    }

    const QString norm = QString(path).replace(QLatin1Char('/'), QLatin1Char('\\'));

    // Allow canonical svchost virtual paths (\svchost\ServiceName) and "System"
    if (norm.compare(QLatin1String("System"), Qt::CaseInsensitive) == 0
            || norm.startsWith(QLatin1String("\\svchost\\"), Qt::CaseInsensitive)) {
        return !norm.contains(QLatin1String(".."));
    }

    // Block UNC network paths (\\server\share) and device paths (\\?\ or \\.\)
    if (norm.startsWith(QLatin1String("\\\\"))) {
        errorOut = QStringLiteral("UNC and raw device paths are not permitted");
        return false;
    }

    // Block parent directory traversal segments
    const QStringList parts = norm.split(QLatin1Char('\\'), Qt::SkipEmptyParts);
    for (const QString &seg : parts) {
        if (seg == QLatin1String("..")) {
            errorOut = QStringLiteral("Path traversal ('..') is not permitted");
            return false;
        }
    }

    // Block NTFS Alternate Data Streams (any colon after drive letter index 1, e.g. ::$DATA)
    const int secondColon = norm.indexOf(QLatin1Char(':'), 2);
    if (secondColon >= 0) {
        errorOut = QStringLiteral("NTFS alternate data streams are not permitted");
        return false;
    }

    return true;
}

QString SecurityManager::stateFilePath() const
{
    if (m_profilePath.isEmpty())
        return {};
    return QDir::cleanPath(m_profilePath) + QLatin1Char('/') + QStringLiteral("security_state.json");
}

QString SecurityManager::sealKeyFilePath() const
{
    if (m_profilePath.isEmpty())
        return {};
    return QDir::cleanPath(m_profilePath) + QLatin1Char('/') + QStringLiteral("security_seal.dat");
}

QString SecurityManager::auditLogFilePath() const
{
    if (m_profilePath.isEmpty())
        return {};
    return QDir::cleanPath(m_profilePath) + QLatin1Char('/') + QStringLiteral("security_audit.jsonl");
}

bool SecurityManager::loadState()
{
    const QString path = stateFilePath();
    if (path.isEmpty())
        return false;

    QFile f(path);
    if (!f.exists())
        return true;
    if (!f.open(QIODevice::ReadOnly))
        return false;

    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject())
        return false;

    const QJsonObject o = doc.object();
    QMutexLocker locker(&m_mutex);
    m_tamperProtectionEnabled = o.value(QStringLiteral("tamperProtectionEnabled")).toBool(true);
    m_passwordEnabled = o.value(QStringLiteral("passwordEnabled")).toBool(false);
    m_passwordSalt = QByteArray::fromHex(o.value(QStringLiteral("passwordSalt")).toString().toLatin1());
    m_passwordHash = QByteArray::fromHex(o.value(QStringLiteral("passwordHash")).toString().toLatin1());
    m_passwordIterations = quint32(
            o.value(QStringLiteral("passwordIterations")).toInt(int(Pbkdf2Iterations)));
    m_lockTimeoutMinutes = qBound(1, o.value(QStringLiteral("lockTimeoutMinutes")).toInt(15), 240);
    m_savedSealHex = o.value(QStringLiteral("configSealHmac")).toString().toLower();
    m_sealedSchemaVersion = o.value(QStringLiteral("configSealSchemaVersion")).toInt(1);
    return true;
}

bool SecurityManager::saveStateLocked() const
{
    const QString path = stateFilePath();
    if (path.isEmpty())
        return false;

    QJsonObject o;
    o.insert(QStringLiteral("version"), 1);
    o.insert(QStringLiteral("tamperProtectionEnabled"), m_tamperProtectionEnabled);
    o.insert(QStringLiteral("passwordEnabled"), m_passwordEnabled);
    o.insert(QStringLiteral("passwordSalt"), QString::fromLatin1(m_passwordSalt.toHex()));
    o.insert(QStringLiteral("passwordHash"), QString::fromLatin1(m_passwordHash.toHex()));
    o.insert(QStringLiteral("passwordIterations"), int(m_passwordIterations));
    o.insert(QStringLiteral("lockTimeoutMinutes"), m_lockTimeoutMinutes);
    o.insert(QStringLiteral("configSealHmac"), m_savedSealHex);
    o.insert(QStringLiteral("configSealSchemaVersion"), m_sealedSchemaVersion);

    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;

    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    return true;
}

bool SecurityManager::isPasswordEnabled() const
{
    QMutexLocker locker(&m_mutex);
    return m_passwordEnabled && !m_passwordHash.isEmpty();
}

bool SecurityManager::isLocked() const
{
    QMutexLocker locker(&m_mutex);
    if (!m_passwordEnabled || m_passwordHash.isEmpty())
        return false;

    const qint64 now = DateUtil::getUnixTime();
    return m_activeSessionToken.isEmpty() || now >= m_sessionExpiresEpoch;
}

bool SecurityManager::isSessionTokenValid(const QString &token) const
{
    QMutexLocker locker(&m_mutex);
    if (!m_passwordEnabled || m_passwordHash.isEmpty())
        return true;

    const qint64 now = DateUtil::getUnixTime();
    if (m_activeSessionToken.isEmpty() || now >= m_sessionExpiresEpoch)
        return false;

    return constantTimeEquals(token.toUtf8(), m_activeSessionToken.toUtf8());
}

bool SecurityManager::setMasterPassword(const QString &currentPassword, const QString &newPassword,
        QString &errorOut, QString *outSessionToken)
{
    if (outSessionToken) {
        outSessionToken->clear();
    }
    {
        QMutexLocker locker(&m_mutex);
        const qint64 now = DateUtil::getUnixTime();
        if (m_passwordEnabled && !m_passwordHash.isEmpty()) {
            if (now < m_lockoutUntilEpoch) {
                errorOut = QStringLiteral("Too many failed attempts; retry in %1s")
                                   .arg(m_lockoutUntilEpoch - now);
                return false;
            }
            const QByteArray check = derivePbkdf2Sha256(
                    currentPassword.toUtf8(), m_passwordSalt, m_passwordIterations);
            if (!constantTimeEquals(check, m_passwordHash)) {
                ++m_failedAttempts;
                const qint64 delay = backoffSecondsForFailures(m_failedAttempts);
                if (delay > 0) {
                    m_lockoutUntilEpoch = now + delay;
                }
                errorOut = QStringLiteral("Current master password is incorrect");
                return false;
            }
        }

        if (newPassword.isEmpty()) {
            m_passwordEnabled = false;
            m_passwordSalt.clear();
            m_passwordHash.clear();
            m_activeSessionToken.clear();
            m_sessionExpiresEpoch = 0;
            m_failedAttempts = 0;
            m_lockoutUntilEpoch = 0;
            saveStateLocked();
        } else {
            if (newPassword.size() < 6) {
                errorOut = QStringLiteral("Master password must be at least 6 characters");
                return false;
            }
            const QByteArray salt = randomBytes(SaltBytes);
            const QByteArray hash =
                    derivePbkdf2Sha256(newPassword.toUtf8(), salt, Pbkdf2Iterations);
            if (salt.isEmpty() || hash.isEmpty()) {
                errorOut = QStringLiteral("CNG PBKDF2 key derivation failed");
                return false;
            }
            m_passwordEnabled = true;
            m_passwordSalt = salt;
            m_passwordHash = hash;
            m_passwordIterations = Pbkdf2Iterations;
            m_failedAttempts = 0;
            m_lockoutUntilEpoch = 0;
            // Keep current caller unlocked for one session window after setting password
            m_activeSessionToken = QString::fromLatin1(randomBytes(32).toHex());
            m_sessionExpiresEpoch = now + qint64(m_lockTimeoutMinutes) * 60LL;
            if (outSessionToken) {
                *outSessionToken = m_activeSessionToken;
            }
            saveStateLocked();
        }
    }

    recordAudit(QStringLiteral("info"), QStringLiteral("PASSWORD"), QStringLiteral("ZeroWallUI"),
            newPassword.isEmpty() ? QStringLiteral("Master password cleared")
                                  : QStringLiteral("Master password updated (PBKDF2-HMAC-SHA256 600k)"));
    emit securityStateChanged();
    return true;
}

bool SecurityManager::unlock(
        const QString &password, QString &outSessionToken, QString &errorOut)
{
    bool ok = false;
    {
        QMutexLocker locker(&m_mutex);
        const qint64 now = DateUtil::getUnixTime();
        if (!m_passwordEnabled || m_passwordHash.isEmpty()) {
            outSessionToken = QString();
            return true;
        }
        if (now < m_lockoutUntilEpoch) {
            errorOut = QStringLiteral("Too many failed attempts; retry in %1s")
                               .arg(m_lockoutUntilEpoch - now);
            return false;
        }

        const QByteArray derived =
                derivePbkdf2Sha256(password.toUtf8(), m_passwordSalt, m_passwordIterations);
        if (constantTimeEquals(derived, m_passwordHash)) {
            m_failedAttempts = 0;
            m_lockoutUntilEpoch = 0;
            m_activeSessionToken = QString::fromLatin1(randomBytes(32).toHex());
            m_sessionExpiresEpoch = now + qint64(m_lockTimeoutMinutes) * 60LL;
            outSessionToken = m_activeSessionToken;
            ok = true;
        } else {
            ++m_failedAttempts;
            const qint64 delay = backoffSecondsForFailures(m_failedAttempts);
            if (delay > 0) {
                m_lockoutUntilEpoch = now + delay;
            }
            errorOut = QStringLiteral("Incorrect master password");
            ok = false;
        }
    }

    if (ok) {
        recordAudit(QStringLiteral("info"), QStringLiteral("PASSWORD"),
                QStringLiteral("ZeroWallUI"), QStringLiteral("Security lock unlocked"));
        emit securityStateChanged();
    } else {
        recordAudit(QStringLiteral("warn"), QStringLiteral("PASSWORD"),
                QStringLiteral("ZeroWallUI"), QStringLiteral("Failed master password unlock attempt"));
    }
    return ok;
}

void SecurityManager::lockNow()
{
    {
        QMutexLocker locker(&m_mutex);
        m_activeSessionToken.clear();
        m_sessionExpiresEpoch = 0;
    }
    recordAudit(QStringLiteral("info"), QStringLiteral("PASSWORD"), QStringLiteral("ZeroWallUI"),
            QStringLiteral("Security lock manually engaged"));
    emit securityStateChanged();
}

bool SecurityManager::setLockTimeoutMinutes(int minutes)
{
    {
        QMutexLocker locker(&m_mutex);
        m_lockTimeoutMinutes = qBound(1, minutes, 240);
        if (!m_activeSessionToken.isEmpty()) {
            m_sessionExpiresEpoch = DateUtil::getUnixTime() + qint64(m_lockTimeoutMinutes) * 60LL;
        }
        saveStateLocked();
    }
    emit securityStateChanged();
    return true;
}

bool SecurityManager::isTamperProtectionEnabled() const
{
    QMutexLocker locker(&m_mutex);
    return m_tamperProtectionEnabled;
}

bool SecurityManager::setTamperProtectionEnabled(bool enabled, QString &errorOut)
{
    Q_UNUSED(errorOut);
    {
        QMutexLocker locker(&m_mutex);
        m_tamperProtectionEnabled = enabled;
        saveStateLocked();
    }

    recordAudit(enabled ? QStringLiteral("info") : QStringLiteral("warn"),
            QStringLiteral("TAMPER_MODE"), QStringLiteral("ZeroWallUI"),
            enabled ? QStringLiteral("Tamper protection enabled")
                    : QStringLiteral("Tamper protection disabled"));
    emit securityStateChanged();
    return true;
}

QByteArray SecurityManager::ensureSealKeyLocked()
{
    if (!m_sealKey.isEmpty())
        return m_sealKey;

    const QString keyPath = sealKeyFilePath();
    if (!keyPath.isEmpty()) {
        QFile f(keyPath);
        if (f.exists() && f.open(QIODevice::ReadOnly)) {
            const QByteArray raw = dpapiUnprotect(f.readAll());
            if (raw.size() == 32) {
                m_sealKey = raw;
                return m_sealKey;
            }
        }
    }

    m_sealKey = randomBytes(32);
    if (!keyPath.isEmpty() && !m_sealKey.isEmpty()) {
        const bool machineScope = ZeroWallSecurity::isCurrentProcessSystem();
        const QByteArray protectedKey = dpapiProtect(m_sealKey, machineScope);
        if (!protectedKey.isEmpty()) {
            QDir().mkpath(QFileInfo(keyPath).absolutePath());
            QFile f(keyPath);
            if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                f.write(protectedKey);
            }
        }
    }
    return m_sealKey;
}

QStringList SecurityManager::defaultSealedFiles() const
{
    if (m_profilePath.isEmpty())
        return {};
    const QString base = QDir::cleanPath(m_profilePath) + QLatin1Char('/');
    return {
        base + QStringLiteral("ZeroWall.ini"),
        base + QStringLiteral("domain_rules.json"),
        base + QStringLiteral("network_profiles.json"),
        base + QStringLiteral("port_services.json"),
    };
}

QByteArray SecurityManager::buildPolicyFilesDigest(
        const QStringList &filePaths, const QByteArray &extraDigest) const
{
    QCryptographicHash h(QCryptographicHash::Sha256);
    for (const QString &p : filePaths) {
        h.addData(QFileInfo(p).fileName().toUtf8());
        h.addData("|");
        QFile f(p);
        if (f.exists() && f.open(QIODevice::ReadOnly)) {
            h.addData(f.readAll());
        } else {
            h.addData("<missing>");
        }
        h.addData("\n");
    }
    if (!extraDigest.isEmpty()) {
        h.addData("EXTRA|");
        h.addData(extraDigest);
    }
    return h.result();
}

bool SecurityManager::sealFileSet(const QStringList &filePaths, const QByteArray &extraDigest)
{
    QMutexLocker locker(&m_mutex);
    const QByteArray key = ensureSealKeyLocked();
    if (key.isEmpty())
        return false;

    const QByteArray digest = buildPolicyFilesDigest(filePaths, extraDigest);
    const QByteArray mac = computeHmacSha384(key, digest);
    if (mac.size() != 48)
        return false;

    m_savedSealHex = QString::fromLatin1(mac.toHex());
    m_sealedSchemaVersion = CurrentSealSchemaVersion;
    m_configSealValid = true;
    m_configSealMessage = QStringLiteral("HMAC-SHA384 (CNSA 2.0) integrity seal verified");
    saveStateLocked();
    return true;
}

bool SecurityManager::verifyFileSet(
        const QStringList &filePaths, const QByteArray &extraDigest, QString &outMessage)
{
    QMutexLocker locker(&m_mutex);
    if (m_savedSealHex.isEmpty()) {
        // First boot before seal exists: initialize seal cleanly
        locker.unlock();
        sealFileSet(filePaths, extraDigest);
        outMessage = QStringLiteral("Initialized baseline HMAC-SHA384 (CNSA 2.0) integrity seal");
        return true;
    }
    if (m_sealedSchemaVersion < CurrentSealSchemaVersion) {
        // Software upgrade expanded or upgraded seal algorithm (v2 SHA-256 -> v3 CNSA 2.0 SHA-384)
        locker.unlock();
        sealFileSet(filePaths, extraDigest);
        outMessage = QStringLiteral("Migrated config integrity seal to CNSA 2.0 HMAC-SHA384");
        return true;
    }

    const QByteArray key = ensureSealKeyLocked();
    if (key.isEmpty()) {
        m_configSealValid = false;
        m_configSealMessage = QStringLiteral("CNG seal key unavailable");
        outMessage = m_configSealMessage;
        return false;
    }

    const QByteArray digest = buildPolicyFilesDigest(filePaths, extraDigest);
    const QByteArray actualMac = computeHmacSha384(key, digest);
    const QByteArray expectedMac = QByteArray::fromHex(m_savedSealHex.toLatin1());

    if (constantTimeEquals(actualMac, expectedMac)) {
        m_configSealValid = true;
        m_configSealMessage = QStringLiteral("HMAC-SHA384 (CNSA 2.0) integrity seal verified");
        outMessage = m_configSealMessage;
        return true;
    }

    m_configSealValid = false;
    m_configSealMessage = QStringLiteral(
            "Offline modification detected in protected configuration files (HMAC mismatch)");
    outMessage = m_configSealMessage;
    return false;
}

bool SecurityManager::updateConfigSeal(const QByteArray &canonicalPolicyDigest)
{
    return sealFileSet(defaultSealedFiles(), canonicalPolicyDigest);
}

bool SecurityManager::verifyConfigSeal(
        const QByteArray &canonicalPolicyDigest, QString &outMessage)
{
    return verifyFileSet(defaultSealedFiles(), canonicalPolicyDigest, outMessage);
}

void SecurityManager::loadAuditTailLocked()
{
    m_lastAuditSeq = 0;
    m_lastAuditHash = GenesisHash;

    const QString path = auditLogFilePath();
    if (path.isEmpty())
        return;

    QFile f(path);
    if (!f.exists() || !f.open(QIODevice::ReadOnly))
        return;

    while (!f.atEnd()) {
        const QByteArray line = f.readLine().trimmed();
        if (line.isEmpty())
            continue;
        const QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject())
            continue;
        const QJsonObject o = doc.object();
        m_lastAuditSeq = qint64(o.value(QStringLiteral("seq")).toDouble(0));
        m_lastAuditHash = o.value(QStringLiteral("entryHash")).toString(GenesisHash);
    }
}

SecurityAuditEntry SecurityManager::recordAudit(const QString &severity, const QString &category,
        const QString &actor, const QString &detail)
{
    SecurityAuditEntry e;
    {
        QMutexLocker locker(&m_mutex);
        e.seq = ++m_lastAuditSeq;
        e.timestamp = DateUtil::getUnixTime();
        e.severity = severity;
        e.category = category;
        e.actor = actor;
        e.detail = detail;
        e.prevHash = m_lastAuditHash.isEmpty() ? GenesisHash : m_lastAuditHash;
        e.entryHash = computeAuditEntryHash(e);
        m_lastAuditHash = e.entryHash;

        const QString path = auditLogFilePath();
        if (!path.isEmpty()) {
            QDir().mkpath(QFileInfo(path).absolutePath());
            QFile f(path);
            if (f.open(QIODevice::WriteOnly | QIODevice::Append)) {
                QJsonObject o;
                o.insert(QStringLiteral("seq"), double(e.seq));
                o.insert(QStringLiteral("timestamp"), double(e.timestamp));
                o.insert(QStringLiteral("severity"), e.severity);
                o.insert(QStringLiteral("category"), e.category);
                o.insert(QStringLiteral("actor"), e.actor);
                o.insert(QStringLiteral("detail"), e.detail);
                o.insert(QStringLiteral("prevHash"), e.prevHash);
                o.insert(QStringLiteral("entryHash"), e.entryHash);
                QByteArray line = QJsonDocument(o).toJson(QJsonDocument::Compact);
                line.append('\n');
                f.write(line);
                f.flush();
            }
        }
    }
    return e;
}

bool SecurityManager::verifyAuditChain(int *outCount, int *outFirstBrokenSeq) const
{
    if (outCount)
        *outCount = 0;
    if (outFirstBrokenSeq)
        *outFirstBrokenSeq = 0;

    const QString path = auditLogFilePath();
    if (path.isEmpty())
        return true;

    QFile f(path);
    if (!f.exists())
        return true;
    if (!f.open(QIODevice::ReadOnly))
        return false;

    QString expectedPrev = GenesisHash;
    qint64 expectedSeq = 1;
    int count = 0;

    while (!f.atEnd()) {
        const QByteArray line = f.readLine().trimmed();
        if (line.isEmpty())
            continue;

        const QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject()) {
            if (outFirstBrokenSeq)
                *outFirstBrokenSeq = int(expectedSeq);
            if (outCount)
                *outCount = count;
            return false;
        }

        const QJsonObject o = doc.object();
        SecurityAuditEntry e;
        e.seq = qint64(o.value(QStringLiteral("seq")).toDouble(0));
        e.timestamp = qint64(o.value(QStringLiteral("timestamp")).toDouble(0));
        e.severity = o.value(QStringLiteral("severity")).toString();
        e.category = o.value(QStringLiteral("category")).toString();
        e.actor = o.value(QStringLiteral("actor")).toString();
        e.detail = o.value(QStringLiteral("detail")).toString();
        e.prevHash = o.value(QStringLiteral("prevHash")).toString();
        e.entryHash = o.value(QStringLiteral("entryHash")).toString();

        const QString recomputed = computeAuditEntryHash(e);
        if (e.seq != expectedSeq || e.prevHash != expectedPrev || e.entryHash != recomputed) {
            if (outFirstBrokenSeq)
                *outFirstBrokenSeq = int(expectedSeq);
            if (outCount)
                *outCount = count;
            return false;
        }

        expectedPrev = e.entryHash;
        ++expectedSeq;
        ++count;
    }

    if (outCount)
        *outCount = count;
    return true;
}

QVector<SecurityAuditEntry> SecurityManager::recentAuditEntries(int limit) const
{
    QVector<SecurityAuditEntry> all;
    const QString path = auditLogFilePath();
    if (path.isEmpty())
        return all;

    QFile f(path);
    if (!f.exists() || !f.open(QIODevice::ReadOnly))
        return all;

    while (!f.atEnd()) {
        const QByteArray line = f.readLine().trimmed();
        if (line.isEmpty())
            continue;
        const QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject())
            continue;
        const QJsonObject o = doc.object();
        SecurityAuditEntry e;
        e.seq = qint64(o.value(QStringLiteral("seq")).toDouble(0));
        e.timestamp = qint64(o.value(QStringLiteral("timestamp")).toDouble(0));
        e.severity = o.value(QStringLiteral("severity")).toString();
        e.category = o.value(QStringLiteral("category")).toString();
        e.actor = o.value(QStringLiteral("actor")).toString();
        e.detail = o.value(QStringLiteral("detail")).toString();
        e.prevHash = o.value(QStringLiteral("prevHash")).toString();
        e.entryHash = o.value(QStringLiteral("entryHash")).toString();
        all.append(std::move(e));
    }

    QVector<SecurityAuditEntry> recent;
    const int n = qBound(1, limit, 500);
    for (int i = all.size() - 1; i >= 0 && recent.size() < n; --i) {
        recent.append(all.at(i));
    }
    return recent;
}

void SecurityManager::noteIpcBlockedAttempt(const QString &actor, const QString &reason)
{
    {
        QMutexLocker locker(&m_mutex);
        ++m_ipcBlockedAttempts;
    }
    recordAudit(QStringLiteral("critical"), QStringLiteral("IPC_AUTH"), actor, reason);
    emit securityAlert(QStringLiteral("IPC_AUTH"), actor + QStringLiteral(": ") + reason);
}

void SecurityManager::noteWfpTamperGuardActive(bool active)
{
    {
        QMutexLocker locker(&m_mutex);
        m_wfpTamperGuardActive = active;
    }
    emit securityStateChanged();
}

void SecurityManager::noteWfpTamperHealed(const QString &detail)
{
    {
        QMutexLocker locker(&m_mutex);
        ++m_wfpTamperHealCount;
    }
    recordAudit(QStringLiteral("critical"), QStringLiteral("WFP_TAMPER"),
            QStringLiteral("WfpTamperGuard"), detail);
    emit securityAlert(QStringLiteral("WFP_TAMPER"), detail);
    emit securityStateChanged();
}

SecurityHealthStatus SecurityManager::healthStatus() const
{
    const auto &hr = ZeroWallSecurity::lastHardeningReport();
    SecurityHealthStatus st;
    st.dllSearchHardened = hr.dllSearchHardened;
    st.strictHandleCheck = hr.strictHandleCheck;
    st.imageLoadPolicy = hr.imageLoadPolicy;
    st.extensionPointDisable = hr.extensionPointDisable;
    st.redirectionTrust = hr.redirectionTrust;
    st.processDaclLocked = hr.processDaclLocked;
    st.processHardened = hr.dllSearchHardened && (hr.imageLoadPolicy || hr.strictHandleCheck);

    int auditCount = 0;
    int brokenSeq = 0;
    st.auditChainValid = verifyAuditChain(&auditCount, &brokenSeq);
    st.auditEntryCount = auditCount;
    st.auditBrokenSeq = brokenSeq;

    QMutexLocker locker(&m_mutex);
    st.ipcMutualAuthActive = true;
    st.ipcBlockedAttempts = m_ipcBlockedAttempts;
    st.wfpTamperGuardActive = m_wfpTamperGuardActive;
    st.wfpTamperHealCount = m_wfpTamperHealCount;
    st.tamperProtectionEnabled = m_tamperProtectionEnabled;
    st.passwordEnabled = m_passwordEnabled && !m_passwordHash.isEmpty();
    const qint64 now = DateUtil::getUnixTime();
    st.unlocked = !st.passwordEnabled
            || (!m_activeSessionToken.isEmpty() && now < m_sessionExpiresEpoch);
    st.lockTimeoutMinutes = m_lockTimeoutMinutes;
    st.lockoutRemainingSec = (now < m_lockoutUntilEpoch) ? (m_lockoutUntilEpoch - now) : 0;
    st.configSealValid = m_configSealValid;
    st.configSealMessage = m_configSealMessage;
    return st;
}
