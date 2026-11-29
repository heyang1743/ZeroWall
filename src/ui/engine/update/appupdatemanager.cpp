#include "appupdatemanager.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QNetworkAccessManager>
#include <QNetworkProxyFactory>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcess>
#include <QUrl>
#include <QVersionNumber>

#include <fort_version.h>
#include <fortsettings.h>
#include <util/dateutil.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

namespace {

const QLoggingCategory LC("engine.update");

QString stripTagPrefix(const QString &tag)
{
    QString s = tag.trimmed();
    if (s.startsWith(QLatin1Char('v'), Qt::CaseInsensitive)) {
        s.remove(0, 1);
    }
    return s;
}

} // namespace

AppUpdateManager::AppUpdateManager(
        const QString &profilePath, const QString &updateDir, QObject *parent) :
    QObject(parent), m_profilePath(profilePath), m_updateDir(updateDir)
{
    m_status.currentVersion = QStringLiteral(APP_VERSION_STR);
    m_status.isPortable = FortSettings::isPortable();

    m_scheduleTimer.setInterval(6 * 60 * 60 * 1000);
    connect(&m_scheduleTimer, &QTimer::timeout, this, &AppUpdateManager::onScheduleTimer);
}

void AppUpdateManager::setUp()
{
    loadPrefs();
    m_scheduleTimer.start();
    QTimer::singleShot(20 * 1000, this, &AppUpdateManager::onScheduleTimer);
}

void AppUpdateManager::tearDown()
{
    m_scheduleTimer.stop();
    savePrefs();
}

QString AppUpdateManager::currentArchTag()
{
#if defined(Q_PROCESSOR_ARM_64) || defined(_M_ARM64)
    return QStringLiteral("arm64");
#else
    return QStringLiteral("x64");
#endif
}

QString AppUpdateManager::prefsFilePath() const
{
    if (m_profilePath.isEmpty())
        return {};
    return QDir::cleanPath(m_profilePath) + QLatin1Char('/') + QStringLiteral("update_prefs.json");
}

bool AppUpdateManager::loadPrefs()
{
    const QString path = prefsFilePath();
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
    if (o.contains(QStringLiteral("intervalDays"))) {
        m_status.intervalDays = qBound(0, o.value(QStringLiteral("intervalDays")).toInt(1), 30);
    }
    if (o.contains(QStringLiteral("lastCheckTime"))) {
        m_status.lastCheckTime = qint64(o.value(QStringLiteral("lastCheckTime")).toDouble(0));
    }
    return true;
}

bool AppUpdateManager::savePrefs() const
{
    const QString path = prefsFilePath();
    if (path.isEmpty())
        return false;

    QJsonObject o;
    {
        QMutexLocker locker(&m_mutex);
        o.insert(QStringLiteral("intervalDays"), m_status.intervalDays);
        o.insert(QStringLiteral("lastCheckTime"), m_status.lastCheckTime);
    }

    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;

    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    return true;
}

AppUpdateStatus AppUpdateManager::status() const
{
    QMutexLocker locker(&m_mutex);
    return m_status;
}

bool AppUpdateManager::setIntervalDays(int days)
{
    {
        QMutexLocker locker(&m_mutex);
        m_status.intervalDays = qBound(0, days, 30);
    }
    savePrefs();
    emit statusChanged();
    return true;
}

bool AppUpdateManager::parseLatestReleaseJson(const QByteArray &json, bool isPortable,
        const QString &archTag, const QString &currentVer, AppUpdateStatus &outStatus,
        QString &outError)
{
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        outError = QStringLiteral("Invalid GitHub Release JSON: ") + err.errorString();
        return false;
    }

    const QJsonObject root = doc.object();
    const QString latest = stripTagPrefix(root.value(QStringLiteral("tag_name")).toString());
    if (latest.isEmpty()) {
        outError = QStringLiteral("Missing tag_name in release metadata");
        return false;
    }

    const QVersionNumber curV = QVersionNumber::fromString(currentVer);
    const QVersionNumber latV = QVersionNumber::fromString(latest);
    const bool hasNew = (latV > curV);

    const QString wantedSuffix = isPortable
            ? QStringLiteral("-windows-%1-portable.zip").arg(archTag)
            : QStringLiteral("-windows-%1-setup.exe").arg(archTag);

    QString assetName;
    QString assetUrl;
    qint64 assetSize = 0;
    QString sumsUrl;

    const QJsonArray assets = root.value(QStringLiteral("assets")).toArray();
    for (const QJsonValue &av : assets) {
        const QJsonObject ao = av.toObject();
        const QString name = ao.value(QStringLiteral("name")).toString();
        const QString url = ao.value(QStringLiteral("browser_download_url")).toString();
        if (name.compare(QStringLiteral("SHA256SUMS.txt"), Qt::CaseInsensitive) == 0) {
            sumsUrl = url;
        } else if (name.endsWith(wantedSuffix, Qt::CaseInsensitive)) {
            assetName = name;
            assetUrl = url;
            assetSize = qint64(ao.value(QStringLiteral("size")).toDouble(0));
        }
    }

    outStatus.currentVersion = currentVer;
    outStatus.latestVersion = latest;
    outStatus.hasUpdate = hasNew;
    outStatus.isPortable = isPortable;
    outStatus.releaseUrl = root.value(QStringLiteral("html_url")).toString();
    outStatus.releaseNotes = root.value(QStringLiteral("body")).toString().left(1600);
    outStatus.fileName = assetName;
    outStatus.downloadUrl = assetUrl;
    outStatus.bytesTotal = assetSize;
    outStatus.sumsUrl = sumsUrl;
    outStatus.error.clear();
    outStatus.state = hasNew ? QStringLiteral("available") : QStringLiteral("up_to_date");
    return true;
}

QString AppUpdateManager::parseSha256FromSums(const QString &sumsText, const QString &fileName)
{
    if (fileName.isEmpty())
        return {};

    const QStringList lines = sumsText.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        const QString trimmed = line.trimmed();
        const int sep = trimmed.indexOf(QLatin1Char(' '));
        if (sep != 64)
            continue;
        const QString hash = trimmed.left(64).toLower();
        const QString name = trimmed.mid(sep).trimmed();
        if (name.compare(fileName, Qt::CaseInsensitive) == 0) {
            return hash;
        }
    }
    return {};
}

void AppUpdateManager::ensureNetworkManager()
{
    if (!m_nam) {
        QNetworkProxyFactory::setUseSystemConfiguration(true);
        m_nam = new QNetworkAccessManager(this);
    }
}

void AppUpdateManager::checkNow()
{
    {
        QMutexLocker locker(&m_mutex);
        if (m_status.state == QLatin1String("checking")
                || m_status.state == QLatin1String("downloading")) {
            return;
        }
        m_status.state = QStringLiteral("checking");
        m_status.error.clear();
    }
    emit statusChanged();

    ensureNetworkManager();

    QNetworkRequest req{ QUrl(QStringLiteral(APP_UPDATES_API_URL)) };
    req.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    req.setRawHeader("Accept", "application/vnd.github+json");
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply *reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        const QByteArray body = reply->readAll();
        const bool ok = (reply->error() == QNetworkReply::NoError && !body.isEmpty());
        const QString netErr = reply->errorString();

        {
            QMutexLocker locker(&m_mutex);
            m_status.lastCheckTime = DateUtil::getUnixTime();
            if (!ok) {
                m_status.state = QStringLiteral("error");
                m_status.error = netErr;
            } else {
                AppUpdateStatus parsed = m_status;
                QString parseErr;
                if (parseLatestReleaseJson(body, m_status.isPortable, currentArchTag(),
                            m_status.currentVersion, parsed, parseErr)) {
                    m_status = parsed;
                } else {
                    m_status.state = QStringLiteral("error");
                    m_status.error = parseErr;
                }
            }
        }
        savePrefs();
        emit statusChanged();
    });
}

bool AppUpdateManager::startDownload(QString &errorOut)
{
    QString downloadUrl;
    QString sumsUrl;
    QString fileName;
    {
        QMutexLocker locker(&m_mutex);
        if (m_status.state == QLatin1String("downloading")) {
            return true;
        }
        if (m_status.downloadUrl.isEmpty() || m_status.fileName.isEmpty()) {
            errorOut = QStringLiteral("No downloadable release asset available; check updates first");
            return false;
        }
        m_status.state = QStringLiteral("downloading");
        m_status.progressPercent = 0;
        m_status.bytesReceived = 0;
        m_status.sha256Verified = false;
        m_status.error.clear();
        downloadUrl = m_status.downloadUrl;
        sumsUrl = m_status.sumsUrl;
        fileName = m_status.fileName;
    }
    emit statusChanged();

    ensureNetworkManager();

    if (!sumsUrl.isEmpty()) {
        QNetworkRequest sreq{ QUrl(sumsUrl) };
        sreq.setHeader(QNetworkRequest::UserAgentHeader,
                QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
        sreq.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                QNetworkRequest::NoLessSafeRedirectPolicy);

        QNetworkReply *sreply = m_nam->get(sreq);
        connect(sreply, &QNetworkReply::finished, this, [this, sreply, fileName] {
            sreply->deleteLater();
            QString expected;
            if (sreply->error() == QNetworkReply::NoError) {
                expected = parseSha256FromSums(QString::fromUtf8(sreply->readAll()), fileName);
            }
            downloadBinaryAfterSums(expected);
        });
    } else {
        downloadBinaryAfterSums(QString());
    }
    return true;
}

void AppUpdateManager::downloadBinaryAfterSums(const QString &expectedSha256)
{
    QString url;
    QString fileName;
    {
        QMutexLocker locker(&m_mutex);
        url = m_status.downloadUrl;
        fileName = m_status.fileName;
    }

    const QString baseDir =
            m_updateDir.isEmpty() ? QDir::tempPath() : (QDir::cleanPath(m_updateDir) + "/update");
    QDir().mkpath(baseDir);
    const QString destPath = baseDir + QLatin1Char('/') + fileName;

    QNetworkRequest req{ QUrl(url) };
    req.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply *reply = m_nam->get(req);
    connect(reply, &QNetworkReply::downloadProgress, this,
            [this](qint64 received, qint64 total) {
                QMutexLocker locker(&m_mutex);
                m_status.bytesReceived = received;
                if (total > 0) {
                    m_status.bytesTotal = total;
                    m_status.progressPercent = qBound(0, int((received * 100) / total), 100);
                }
            });

    connect(reply, &QNetworkReply::finished, this, [this, reply, destPath, expectedSha256] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.error = reply->errorString();
            emit statusChanged();
            return;
        }

        const QByteArray payload = reply->readAll();
        const QString actualSha256 = QString::fromLatin1(
                QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex())
                                             .toLower();

        if (!expectedSha256.isEmpty() && actualSha256 != expectedSha256) {
            QFile::remove(destPath);
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.sha256Verified = false;
            m_status.error = QStringLiteral("SHA-256 verification failed! Expected %1, got %2")
                                     .arg(expectedSha256.left(16), actualSha256.left(16));
            emit statusChanged();
            return;
        }

        QFile outFile(destPath);
        if (!outFile.open(QIODevice::WriteOnly | QIODevice::Truncate)
                || outFile.write(payload) != payload.size()) {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.error = QStringLiteral("Failed to write downloaded update file");
            emit statusChanged();
            return;
        }
        outFile.close();

        {
            QMutexLocker locker(&m_mutex);
            m_status.downloadedPath = QDir::toNativeSeparators(destPath);
            m_status.progressPercent = 100;
            m_status.bytesReceived = payload.size();
            m_status.sha256Verified = !expectedSha256.isEmpty();
            m_status.state = QStringLiteral("downloaded");
            m_status.error.clear();
        }
        qCInfo(LC) << "Update downloaded & verified:" << destPath;
        emit statusChanged();
    });
}

bool AppUpdateManager::installDownloaded(QString &errorOut)
{
    QString path;
    bool portable = false;
    {
        QMutexLocker locker(&m_mutex);
        path = m_status.downloadedPath;
        portable = m_status.isPortable;
    }

    if (path.isEmpty() || !QFileInfo::exists(path)) {
        errorOut = QStringLiteral("Downloaded update file not found");
        return false;
    }

    if (portable) {
        // Portable mode: reveal the verified zip in Explorer so the user can extract over binaries
        // while keeping Data/ untouched (never registers a Windows Service).
        return QProcess::startDetached(
                QStringLiteral("explorer.exe"), { QStringLiteral("/select,") + path });
    }

    // Installed mode: launch Inno Setup upgrade installer (automatically preserves all rules,
    // presets, and configs in %ProgramData%\ZeroWall and %LocalAppData%\ZeroWall).
    const std::wstring wpath = path.toStdWString();
    const HINSTANCE res = ShellExecuteW(
            nullptr, L"runas", wpath.c_str(), L"/LAUNCH", nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<intptr_t>(res) <= 32) {
        errorOut = QStringLiteral("Failed to launch installer (UAC cancelled or error)");
        return false;
    }
    return true;
}

void AppUpdateManager::onScheduleTimer()
{
    int intervalDays = 0;
    qint64 lastCheck = 0;
    {
        QMutexLocker locker(&m_mutex);
        intervalDays = m_status.intervalDays;
        lastCheck = m_status.lastCheckTime;
    }
    if (intervalDays <= 0)
        return;

    const qint64 now = DateUtil::getUnixTime();
    if (lastCheck == 0 || (now - lastCheck) >= qint64(intervalDays) * 86400LL) {
        checkNow();
    }
}
