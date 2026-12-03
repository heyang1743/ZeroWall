#ifndef ZEROWALL_SECURITYMANAGER_H
#define ZEROWALL_SECURITYMANAGER_H

#include <QByteArray>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

struct SecurityAuditEntry
{
    qint64 seq = 0;
    qint64 timestamp = 0;
    QString severity; // "info", "warn", "critical"
    QString category; // "IPC_AUTH", "WFP_TAMPER", "CONFIG_SEAL", "PASSWORD", "UPDATE", "TAMPER_MODE"
    QString actor;
    QString detail;
    QString prevHash;
    QString entryHash;
};

struct SecurityHealthStatus
{
    bool processHardened = false;
    bool dllSearchHardened = false;
    bool strictHandleCheck = false;
    bool imageLoadPolicy = false;
    bool extensionPointDisable = false;
    bool redirectionTrust = false;
    bool processDaclLocked = false;

    bool ipcMutualAuthActive = true;
    int ipcBlockedAttempts = 0;

    bool wfpTamperGuardActive = false;
    int wfpTamperHealCount = 0;

    bool tamperProtectionEnabled = true;
    bool passwordEnabled = false;
    bool unlocked = true;
    int lockTimeoutMinutes = 15;
    qint64 lockoutRemainingSec = 0;

    bool configSealValid = true;
    QString configSealMessage;

    bool auditChainValid = true;
    int auditEntryCount = 0;
    int auditBrokenSeq = 0;
};

class SecurityManager : public QObject, public IocService
{
    Q_OBJECT

public:
    static constexpr quint32 Pbkdf2Iterations = 600000;
    static constexpr int SaltBytes = 16;
    static constexpr int DerivedKeyBytes = 32;

    explicit SecurityManager(const QString &profilePath = QString(), QObject *parent = nullptr);
    CLASS_DELETE_COPY_MOVE(SecurityManager)

    void setUp() override;
    void tearDown() override;

    // --- Pure cryptographic primitives (Windows CNG) ---
    static void setProfileEntropyRoot(const QString &profilePath);
    static QByteArray randomBytes(int count);
    static QByteArray derivePbkdf2Sha256(
            const QByteArray &passwordUtf8, const QByteArray &salt, quint32 iterations = Pbkdf2Iterations);
    static QByteArray derivePbkdf2Sha384(
            const QByteArray &passwordUtf8, const QByteArray &salt, quint32 iterations = Pbkdf2Iterations);
    static bool constantTimeEquals(const QByteArray &a, const QByteArray &b);
    static QByteArray computeHmacSha256(const QByteArray &key, const QByteArray &data);
    static QByteArray computeHmacSha384(const QByteArray &key, const QByteArray &data);
    static QByteArray dpapiProtect(const QByteArray &plain, bool localMachineScope = false);
    static QByteArray dpapiUnprotect(const QByteArray &cipher);
    static QString computeAuditEntryHash(const SecurityAuditEntry &entry);

    // --- Path sanitization ---
    static bool isSafeFilePath(const QString &path, QString &errorOut);

    // --- Master password / tamper lock ---
    bool isPasswordEnabled() const;
    bool isLocked() const;
    bool isSessionTokenValid(const QString &token) const;
    bool setMasterPassword(const QString &currentPassword, const QString &newPassword,
            QString &errorOut, QString *outSessionToken = nullptr);
    bool unlock(const QString &password, QString &outSessionToken, QString &errorOut);
    void lockNow();
    bool setLockTimeoutMinutes(int minutes);

    // --- Tamper protection mode ---
    bool isTamperProtectionEnabled() const;
    bool setTamperProtectionEnabled(bool enabled, QString &errorOut);

    // --- Config / policy integrity HMAC seal ---
    bool updateConfigSeal(const QByteArray &canonicalPolicyDigest = QByteArray());
    bool verifyConfigSeal(const QByteArray &canonicalPolicyDigest, QString &outMessage);
    bool sealFileSet(const QStringList &filePaths, const QByteArray &extraDigest = QByteArray());
    bool verifyFileSet(
            const QStringList &filePaths, const QByteArray &extraDigest, QString &outMessage);

    // --- Tamper-evident hash-chained audit trail ---
    SecurityAuditEntry recordAudit(const QString &severity, const QString &category,
            const QString &actor, const QString &detail);
    bool verifyAuditChain(int *outCount = nullptr, int *outFirstBrokenSeq = nullptr) const;
    QVector<SecurityAuditEntry> recentAuditEntries(int limit = 50) const;
    QString auditLogFilePath() const;

    // --- Runtime counters & status ---
    void noteIpcBlockedAttempt(const QString &actor, const QString &reason);
    void noteWfpTamperGuardActive(bool active);
    void noteWfpTamperHealed(const QString &detail);

    SecurityHealthStatus healthStatus() const;

signals:
    void securityStateChanged();
    void securityAlert(const QString &category, const QString &detail);

private:
    QString stateFilePath() const;
    QString sealKeyFilePath() const;
    bool loadState();
    bool saveStateLocked() const;
    QByteArray ensureSealKeyLocked();
    QByteArray buildPolicyFilesDigest(const QStringList &filePaths, const QByteArray &extraDigest) const;
    QStringList defaultSealedFiles() const;
    void loadAuditTailLocked();

private:
    QString m_profilePath;
    mutable QMutex m_mutex;

    bool m_tamperProtectionEnabled = true;
    bool m_passwordEnabled = false;
    QByteArray m_passwordSalt;
    QByteArray m_passwordHash;
    quint32 m_passwordIterations = Pbkdf2Iterations;
    int m_lockTimeoutMinutes = 15;

    int m_failedAttempts = 0;
    qint64 m_lockoutUntilEpoch = 0;

    QString m_activeSessionToken;
    qint64 m_sessionExpiresEpoch = 0;

    QByteArray m_sealKey;
    QString m_savedSealHex;
    int m_sealedSchemaVersion = 0;
    bool m_configSealValid = true;
    QString m_configSealMessage;

    bool m_wfpTamperGuardActive = false;
    int m_wfpTamperHealCount = 0;
    int m_ipcBlockedAttempts = 0;

    qint64 m_lastAuditSeq = 0;
    QString m_lastAuditHash;
};

#endif // ZEROWALL_SECURITYMANAGER_H
