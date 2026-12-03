#ifndef ZEROWALL_VIRUSTOTALMANAGER_H
#define ZEROWALL_VIRUSTOTALMANAGER_H

#include <QHash>
#include <QMutex>
#include <QObject>
#include <QString>
#include <QStringList>

#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

class QNetworkAccessManager;

struct VirusTotalReport
{
    QString targetType; // "file" or "ip"
    QString target; // file path or IP
    QString sha256; // lowercase 64-hex for files
    QString webUrl; // https://www.virustotal.com/gui/...
    QString status; // "clean", "suspicious", "malicious", "not_found", "no_api_key", "loading", "error"
    int malicious = 0;
    int suspicious = 0;
    int harmless = 0;
    int undetected = 0;
    int totalEngines = 0;
    QString threatLabel;
    QString meaningfulName;
    QStringList flaggedEngines; // e.g. "Microsoft: Trojan:Win32/..."
    qint64 lastAnalysisDate = 0;
    qint64 cachedAt = 0;
    QString error;
};

// Privacy-first VirusTotal v3 lookup engine:
// - Never uploads user files; only computes local SHA-256 or queries remote IP reputation.
// - Works out-of-the-box without an API key (computes SHA-256 + direct web report link).
// - When the user configures their own free VT Public API key (encrypted at rest via DPAPI),
//   fetches full 70+ AV engine scan reports with 24h local caching and polite rate limiting.
class VirusTotalManager : public QObject, public IocService
{
    Q_OBJECT

public:
    static constexpr qint64 CacheTtlSeconds = 24 * 60 * 60;
    static constexpr int MaxCacheEntries = 500;

    explicit VirusTotalManager(const QString &profilePath = QString(), QObject *parent = nullptr);
    CLASS_DELETE_COPY_MOVE(VirusTotalManager)

    void setUp() override;
    void tearDown() override;

    static bool isValidApiKeyFormat(const QString &apiKey);
    static bool isQueryablePublicIp(const QString &ip);
    static QString webReportUrlForFile(const QString &sha256);
    static QString webReportUrlForIp(const QString &ip);
    static QString computeFileSha256(const QString &filePath);
    static bool parseFileReportJson(const QByteArray &json, VirusTotalReport &outReport);
    static bool parseIpReportJson(const QByteArray &json, VirusTotalReport &outReport);

    bool hasApiKey() const;
    QString maskedApiKey() const;
    bool setApiKey(const QString &apiKey);
    int cachedReportCount() const;

    // Initiates lookup (or returns fresh cache immediately). Emits reportReady() when async completes.
    VirusTotalReport lookupFile(const QString &filePath, const QString &explicitSha256 = QString());
    VirusTotalReport lookupIp(const QString &ip);

signals:
    void reportReady(const VirusTotalReport &report);
    void configChanged();

private:
    QString configFilePath() const;
    QString cacheFilePath() const;
    void loadConfig();
    void saveConfigLocked() const;
    void loadCache();
    void saveCacheLocked() const;
    void ensureNetworkManager();
    void fetchRemoteReport(const QString &cacheKey, const VirusTotalReport &baseReport,
            const QString &apiPath);

private:
    QString m_profilePath;
    mutable QMutex m_mutex;
    QString m_apiKey;
    QHash<QString, VirusTotalReport> m_cache;
    qint64 m_lastApiCallMs = 0;
    QNetworkAccessManager *m_nam = nullptr;
};

#endif // ZEROWALL_VIRUSTOTALMANAGER_H
