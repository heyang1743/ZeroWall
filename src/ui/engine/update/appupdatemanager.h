#ifndef APPUPDATEMANAGER_H
#define APPUPDATEMANAGER_H

#include <QMutex>
#include <QObject>
#include <QString>
#include <QTimer>

#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

class QNetworkAccessManager;

struct AppUpdateStatus
{
    QString currentVersion;
    QString latestVersion;
    bool hasUpdate = false;
    bool isPortable = false;
    QString state = QStringLiteral("idle"); // idle, checking, available, up_to_date, downloading, downloaded, error
    int progressPercent = 0;
    qint64 bytesReceived = 0;
    qint64 bytesTotal = 0;
    QString releaseNotes;
    QString releaseUrl;
    QString fileName;
    QString downloadUrl;
    QString sumsUrl;
    QString sumsSigUrl;
    QString expectedSha256;
    QString downloadedPath;
    bool sha256Verified = false;
    bool pqcSignatureVerified = false;
    QString signatureScheme;
    QString error;
    int intervalDays = 1; // 0 = off, 1 = daily, 7 = weekly
    qint64 lastCheckTime = 0;
};

// Pure user-mode auto-updater backed by GitHub Releases API with mandatory SHA-256 verification
// against SHA256SUMS.txt. Upgrades are strictly non-destructive: user rules, domain presets, and
// configuration directories are never deleted on upgrade.
class AppUpdateManager : public QObject, public IocService
{
    Q_OBJECT

public:
    explicit AppUpdateManager(const QString &profilePath = QString(),
            const QString &updateDir = QString(), QObject *parent = nullptr);
    CLASS_DELETE_COPY_MOVE(AppUpdateManager)

    void setUp() override;
    void tearDown() override;

    static QString currentArchTag();
    static bool isAllowedUpdateUrl(const QUrl &url);
    static bool isValidSha256Hex(const QString &hex);
    static bool parseLatestReleaseJson(const QByteArray &json, bool isPortable,
            const QString &archTag, const QString &currentVer, AppUpdateStatus &outStatus,
            QString &outError);
    static QString parseSha256FromSums(const QString &sumsText, const QString &fileName);
    static bool verifyFileBeforeInstall(
            const QString &filePath, const QString &expectedSha256, QString &errorOut);

    bool loadPrefs();
    bool savePrefs() const;

    AppUpdateStatus status() const;
    bool setIntervalDays(int days);

    void checkNow();
    bool startDownload(QString &errorOut);
    bool prepareVerifiedInstall(const QString &clientStagingDir, QString &outLaunchPath,
            QString &outExpectedSha256, bool &outIsPortable, QString &errorOut);
    bool installDownloaded(QString &errorOut);

signals:
    void statusChanged();

private slots:
    void onScheduleTimer();

private:
    QString prefsFilePath() const;
    void ensureNetworkManager();
    void fetchSignatureAndDownload(const QByteArray &sumsData, const QString &fileName);
    void downloadBinaryAfterSums(const QString &expectedSha256);

private:
    QString m_profilePath;
    QString m_updateDir;
    mutable QMutex m_mutex;
    AppUpdateStatus m_status;
    QTimer m_scheduleTimer;
    QNetworkAccessManager *m_nam = nullptr;
};

#endif // APPUPDATEMANAGER_H
