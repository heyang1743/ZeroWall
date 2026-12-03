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
#include <QRegularExpression>
#include <QUrl>
#include <QVersionNumber>

#include <fort_version.h>
#include <fortsettings.h>
#include <common/processhardening.h>
#include <engine/security/securitymanager.h>
#include <engine/security/updatesignature.h>
#include <util/dateutil.h>
#include <util/ioc/ioccontainer.h>
#include <util/net/netdownloader.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

namespace {

const QLoggingCategory LC("engine.update");

constexpr qint64 MaxReleaseJsonBytes = 2 * 1024 * 1024; // 2 MB
constexpr qint64 MaxSumsFileBytes = 256 * 1024; // 256 KB
constexpr qint64 MaxSumsSigFileBytes = 32 * 1024; // 32 KB
constexpr qint64 MaxUpdatePackageBytes = 150 * 1024 * 1024; // 150 MB

bool isSafeUpdateFileName(const QString &fileName)
{
    static const QRegularExpression re(QStringLiteral("^ZeroWall-[0-9A-Za-z._-]+\\.(exe|zip)$"));
    return !fileName.isEmpty() && fileName.size() <= 128 && re.match(fileName).hasMatch();
}

void attachUpdateReplyGuards(QNetworkReply *reply, qint64 maxBytes, const QString &stageLabel)
{
    QObject::connect(reply, &QNetworkReply::redirected, reply, [reply, stageLabel](const QUrl &url) {
        if (!AppUpdateManager::isAllowedUpdateUrl(url)) {
            qCWarning(LC) << "Blocked untrusted update redirect during" << stageLabel << ":" << url;
            if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
                sm->recordAudit(QStringLiteral("critical"), QStringLiteral("UPDATE"),
                        QStringLiteral("AppUpdateManager"),
                        QStringLiteral("Blocked untrusted redirect during %1 to %2")
                                .arg(stageLabel, url.host()));
            }
            reply->abort();
        }
    });
    QObject::connect(reply, &QNetworkReply::downloadProgress, reply,
            [reply, maxBytes, stageLabel](qint64 received, qint64 total) {
                if (received > maxBytes || (total > 0 && total > maxBytes)) {
                    qCWarning(LC) << "Aborted oversized update response during" << stageLabel
                                  << "bytes:" << received << "/" << total;
                    reply->abort();
                }
            });
}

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

bool AppUpdateManager::isAllowedUpdateUrl(const QUrl &url)
{
    if (!url.isValid() || url.scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) != 0)
        return false;
    if (!url.userInfo().isEmpty())
        return false;

    const QString host = url.host().toLower();
    return host == QLatin1String("api.github.com") || host == QLatin1String("github.com")
            || host == QLatin1String("objects.githubusercontent.com")
            || host == QLatin1String("release-assets.githubusercontent.com");
}

bool AppUpdateManager::isValidSha256Hex(const QString &hex)
{
    if (hex.size() != 64)
        return false;
    for (QChar c : hex) {
        const ushort u = c.unicode();
        const bool isHex = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F');
        if (!isHex)
            return false;
    }
    return true;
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
    QString sumsSigUrl;

    const QJsonArray assets = root.value(QStringLiteral("assets")).toArray();
    for (const QJsonValue &av : assets) {
        const QJsonObject ao = av.toObject();
        const QString name = ao.value(QStringLiteral("name")).toString();
        const QString url = ao.value(QStringLiteral("browser_download_url")).toString();
        if (name.compare(QStringLiteral("SHA256SUMS.txt"), Qt::CaseInsensitive) == 0) {
            if (isAllowedUpdateUrl(QUrl(url))) {
                sumsUrl = url;
            }
        } else if (name.compare(QStringLiteral("SHA256SUMS.txt.sig"), Qt::CaseInsensitive) == 0) {
            if (isAllowedUpdateUrl(QUrl(url))) {
                sumsSigUrl = url;
            }
        } else if (name.endsWith(wantedSuffix, Qt::CaseInsensitive)) {
            if (isAllowedUpdateUrl(QUrl(url))) {
                assetName = name;
                assetUrl = url;
                assetSize = qint64(ao.value(QStringLiteral("size")).toDouble(0));
            }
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
    outStatus.sumsSigUrl = sumsSigUrl;
    outStatus.pqcSignatureVerified = false;
    outStatus.signatureScheme = UpdateSignature::hasPinnedPublicKeys()
            ? QString::fromLatin1(UpdateSignature::HybridSchemeName)
            : QString();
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
    NetDownloader::applyHardenedTls(req);
    req.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    req.setRawHeader("Accept", "application/vnd.github+json");
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply *reply = m_nam->get(req);
    attachUpdateReplyGuards(reply, MaxReleaseJsonBytes, QStringLiteral("release-check"));
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        const bool urlSafe = isAllowedUpdateUrl(reply->url());
        const QByteArray body = urlSafe ? reply->read(MaxReleaseJsonBytes + 1) : QByteArray();
        const bool ok = (urlSafe && reply->error() == QNetworkReply::NoError && !body.isEmpty()
                && body.size() <= MaxReleaseJsonBytes);
        const QString netErr = !urlSafe
                ? QStringLiteral("Untrusted redirect URL blocked")
                : (body.size() > MaxReleaseJsonBytes ? QStringLiteral("Release metadata too large")
                                                     : reply->errorString());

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

bool AppUpdateManager::verifyFileBeforeInstall(
        const QString &filePath, const QString &expectedSha256, QString &errorOut)
{
    if (filePath.isEmpty() || !QFileInfo::exists(filePath)) {
        errorOut = QStringLiteral("Downloaded update file not found");
        return false;
    }
    if (!isValidSha256Hex(expectedSha256)) {
        errorOut = QStringLiteral("Missing trusted SHA-256 digest (fail-closed)");
        return false;
    }

    // Open with FILE_SHARE_READ only so no non-privileged writer can swap bytes (TOCTOU guard)
    const std::wstring wpath = QDir::toNativeSeparators(filePath).toStdWString();
    HANDLE hFile = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        errorOut = QStringLiteral("Unable to lock update file for pre-install verification");
        return false;
    }

    QCryptographicHash hasher(QCryptographicHash::Sha256);
    QByteArray ioBuf(64 * 1024, Qt::Uninitialized);
    DWORD bytesRead = 0;
    bool readOk = true;
    while (ReadFile(hFile, ioBuf.data(), DWORD(ioBuf.size()), &bytesRead, nullptr) != FALSE) {
        if (bytesRead == 0)
            break;
        hasher.addData(QByteArrayView(ioBuf.constData(), qsizetype(bytesRead)));
    }
    if (GetLastError() != ERROR_SUCCESS && bytesRead != 0) {
        readOk = false;
    }
    CloseHandle(hFile);

    if (!readOk) {
        errorOut = QStringLiteral("Failed reading update file during integrity check");
        return false;
    }

    const QByteArray actualHex = hasher.result().toHex().toLower();
    const QByteArray expectedHex = expectedSha256.toLower().toLatin1();
    if (!SecurityManager::constantTimeEquals(actualHex, expectedHex)) {
        QFile::remove(filePath);
        errorOut = QStringLiteral("Pre-install SHA-256 mismatch (TOCTOU tampering blocked)");
        return false;
    }
    return true;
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
        // Anti-Rollback: strictly reject any version <= current installed version
        const QVersionNumber curV = QVersionNumber::fromString(m_status.currentVersion);
        const QVersionNumber latV = QVersionNumber::fromString(m_status.latestVersion);
        if (latV <= curV) {
            errorOut = QStringLiteral("Anti-rollback: target version is not newer than current version");
            return false;
        }
        // Fail-Closed Supply Chain: require trusted HTTPS URLs and mandatory SHA256SUMS.txt
        if (!isAllowedUpdateUrl(QUrl(m_status.downloadUrl))) {
            errorOut = QStringLiteral("Untrusted update download URL rejected");
            return false;
        }
        if (m_status.sumsUrl.isEmpty() || !isAllowedUpdateUrl(QUrl(m_status.sumsUrl))) {
            errorOut = QStringLiteral("Release is missing trusted SHA256SUMS.txt (fail-closed)");
            return false;
        }
        if (UpdateSignature::hasPinnedPublicKeys()
                && (m_status.sumsSigUrl.isEmpty()
                        || !isAllowedUpdateUrl(QUrl(m_status.sumsSigUrl)))) {
            errorOut = QStringLiteral(
                    "Fail-closed: release is missing ML-DSA-65+ECDSA-P384 signature (SHA256SUMS.txt.sig)");
            return false;
        }

        m_status.state = QStringLiteral("downloading");
        m_status.progressPercent = 0;
        m_status.bytesReceived = 0;
        m_status.sha256Verified = false;
        m_status.pqcSignatureVerified = false;
        m_status.expectedSha256.clear();
        m_status.error.clear();
        downloadUrl = m_status.downloadUrl;
        sumsUrl = m_status.sumsUrl;
        fileName = m_status.fileName;
    }
    emit statusChanged();

    ensureNetworkManager();

    QNetworkRequest sreq{ QUrl(sumsUrl) };
    NetDownloader::applyHardenedTls(sreq);
    sreq.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    sreq.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply *sreply = m_nam->get(sreq);
    attachUpdateReplyGuards(sreply, MaxSumsFileBytes, QStringLiteral("sha256sums"));
    connect(sreply, &QNetworkReply::finished, this, [this, sreply, fileName] {
        sreply->deleteLater();
        QByteArray sumsData;
        if (sreply->error() == QNetworkReply::NoError && isAllowedUpdateUrl(sreply->url())) {
            sumsData = sreply->read(MaxSumsFileBytes + 1);
        }
        if (sumsData.isEmpty() || sumsData.size() > MaxSumsFileBytes) {
            {
                QMutexLocker locker(&m_mutex);
                m_status.state = QStringLiteral("error");
                m_status.sha256Verified = false;
                m_status.pqcSignatureVerified = false;
                m_status.error = QStringLiteral("Fail-closed: SHA256SUMS.txt unavailable or oversized");
            }
            emit statusChanged();
            return;
        }

        if (UpdateSignature::hasPinnedPublicKeys()) {
            fetchSignatureAndDownload(sumsData, fileName);
            return;
        }

        const QString expected = parseSha256FromSums(QString::fromUtf8(sumsData), fileName);
        if (!isValidSha256Hex(expected)) {
            {
                QMutexLocker locker(&m_mutex);
                m_status.state = QStringLiteral("error");
                m_status.sha256Verified = false;
                m_status.error = QStringLiteral(
                        "Fail-closed: SHA256SUMS.txt unavailable or missing entry for %1")
                                         .arg(fileName);
            }
            emit statusChanged();
            return;
        }
        downloadBinaryAfterSums(expected);
    });
    return true;
}

void AppUpdateManager::fetchSignatureAndDownload(
        const QByteArray &sumsData, const QString &fileName)
{
    QString sigUrl;
    {
        QMutexLocker locker(&m_mutex);
        sigUrl = m_status.sumsSigUrl;
    }
    if (!isAllowedUpdateUrl(QUrl(sigUrl))) {
        {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.pqcSignatureVerified = false;
            m_status.error = QStringLiteral("Untrusted SHA256SUMS.txt.sig URL rejected");
        }
        emit statusChanged();
        return;
    }

    QNetworkRequest sigReq{ QUrl(sigUrl) };
    NetDownloader::applyHardenedTls(sigReq);
    sigReq.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    sigReq.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply *sigReply = m_nam->get(sigReq);
    attachUpdateReplyGuards(sigReply, MaxSumsSigFileBytes, QStringLiteral("pqc-signature"));
    connect(sigReply, &QNetworkReply::finished, this, [this, sigReply, sumsData, fileName] {
        sigReply->deleteLater();
        QByteArray sigData;
        if (sigReply->error() == QNetworkReply::NoError && isAllowedUpdateUrl(sigReply->url())) {
            sigData = sigReply->read(MaxSumsSigFileBytes + 1);
        }

        QString sigErr;
        if (sigData.isEmpty() || sigData.size() > MaxSumsSigFileBytes
                || !UpdateSignature::verifyPayloadWithPinnedKeys(sumsData, sigData, sigErr)) {
            if (sigErr.isEmpty()) {
                sigErr = QStringLiteral("Failed to download SHA256SUMS.txt.sig");
            }
            if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
                sm->recordAudit(QStringLiteral("critical"), QStringLiteral("UPDATE"),
                        QStringLiteral("AppUpdateManager"),
                        QStringLiteral("Blocked release with invalid ML-DSA-65+ECDSA-P384 signature: %1")
                                .arg(sigErr));
            }
            {
                QMutexLocker locker(&m_mutex);
                m_status.state = QStringLiteral("error");
                m_status.pqcSignatureVerified = false;
                m_status.error = QStringLiteral("PQC/CNSA 2.0 signature rejected: ") + sigErr;
            }
            emit statusChanged();
            return;
        }

        {
            QMutexLocker locker(&m_mutex);
            m_status.pqcSignatureVerified = true;
            m_status.signatureScheme = QString::fromLatin1(UpdateSignature::HybridSchemeName);
        }
        if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
            sm->recordAudit(QStringLiteral("info"), QStringLiteral("UPDATE"),
                    QStringLiteral("AppUpdateManager"),
                    QStringLiteral("Verified offline hybrid ML-DSA-65 + ECDSA-P384 release signature"));
        }

        const QString expected = parseSha256FromSums(QString::fromUtf8(sumsData), fileName);
        if (!isValidSha256Hex(expected)) {
            {
                QMutexLocker locker(&m_mutex);
                m_status.state = QStringLiteral("error");
                m_status.sha256Verified = false;
                m_status.error = QStringLiteral(
                        "Fail-closed: signed SHA256SUMS.txt is missing entry for %1")
                                         .arg(fileName);
            }
            emit statusChanged();
            return;
        }
        downloadBinaryAfterSums(expected);
    });
}

void AppUpdateManager::downloadBinaryAfterSums(const QString &expectedSha256)
{
    if (!isValidSha256Hex(expectedSha256)) {
        {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.error = QStringLiteral("Fail-closed: empty or invalid expected SHA-256");
        }
        emit statusChanged();
        return;
    }

    QString url;
    QString fileName;
    bool portable = false;
    {
        QMutexLocker locker(&m_mutex);
        url = m_status.downloadUrl;
        fileName = m_status.fileName;
        portable = m_status.isPortable;
    }

    if (!isAllowedUpdateUrl(QUrl(url))) {
        {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.error = QStringLiteral("Untrusted update download URL rejected");
        }
        emit statusChanged();
        return;
    }

    const QString safeName = QFileInfo(fileName).fileName();
    if (!isSafeUpdateFileName(safeName)) {
        {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.error = QStringLiteral("Unsafe update asset filename rejected");
        }
        emit statusChanged();
        return;
    }

    // Installed mode stages into ACL-hardened %ProgramData%\ZeroWall\updates to block TOCTOU
    QString baseDir;
    if (!portable && !m_profilePath.isEmpty()) {
        baseDir = QDir::cleanPath(m_profilePath) + QStringLiteral("/updates");
    } else {
        baseDir = m_updateDir.isEmpty() ? QDir::tempPath()
                                        : (QDir::cleanPath(m_updateDir) + QStringLiteral("/update"));
    }
    QDir().mkpath(baseDir);
    const QString destPath = baseDir + QLatin1Char('/') + safeName;

    QNetworkRequest req{ QUrl(url) };
    NetDownloader::applyHardenedTls(req);
    req.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply *reply = m_nam->get(req);
    attachUpdateReplyGuards(reply, MaxUpdatePackageBytes, QStringLiteral("package-download"));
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
        if (reply->error() != QNetworkReply::NoError || !isAllowedUpdateUrl(reply->url())) {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.error = !isAllowedUpdateUrl(reply->url())
                    ? QStringLiteral("Untrusted update redirect blocked")
                    : reply->errorString();
            emit statusChanged();
            return;
        }

        const QByteArray payload = reply->read(MaxUpdatePackageBytes + 1);
        if (payload.isEmpty() || payload.size() > MaxUpdatePackageBytes) {
            QMutexLocker locker(&m_mutex);
            m_status.state = QStringLiteral("error");
            m_status.error = QStringLiteral("Update package size out of allowed bounds");
            emit statusChanged();
            return;
        }
        const QString actualSha256 = QString::fromLatin1(
                QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex())
                                             .toLower();

        if (!SecurityManager::constantTimeEquals(
                    actualSha256.toLatin1(), expectedSha256.toLower().toLatin1())) {
            QFile::remove(destPath);
            if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
                sm->recordAudit(QStringLiteral("critical"), QStringLiteral("UPDATE"),
                        QStringLiteral("AppUpdateManager"),
                        QStringLiteral("Blocked tampered update download (SHA-256 mismatch)"));
            }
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
            m_status.expectedSha256 = expectedSha256.toLower();
            m_status.progressPercent = 100;
            m_status.bytesReceived = payload.size();
            m_status.sha256Verified = true;
            m_status.state = QStringLiteral("downloaded");
            m_status.error.clear();
        }
        if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
            sm->recordAudit(QStringLiteral("info"), QStringLiteral("UPDATE"),
                    QStringLiteral("AppUpdateManager"),
                    QStringLiteral("Verified update package SHA-256: %1").arg(actualSha256.left(16)));
        }
        qCInfo(LC) << "Update downloaded & verified:" << destPath;
        emit statusChanged();
    });
}

bool AppUpdateManager::prepareVerifiedInstall(const QString &clientStagingDir,
        QString &outLaunchPath, QString &outExpectedSha256, bool &outIsPortable, QString &errorOut)
{
    QString path;
    QString expectedSha256;
    bool portable = false;
    {
        QMutexLocker locker(&m_mutex);
        path = m_status.downloadedPath;
        expectedSha256 = m_status.expectedSha256;
        portable = m_status.isPortable;
    }

    // TOCTOU elimination: re-verify SHA-256 on disk under read-only share lock
    if (!verifyFileBeforeInstall(path, expectedSha256, errorOut)) {
        if (auto *sm = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr) {
            sm->recordAudit(QStringLiteral("critical"), QStringLiteral("UPDATE"),
                    QStringLiteral("AppUpdateManager"), errorOut);
        }
        return false;
    }

    const QString safeName = QFileInfo(path).fileName();
    if (!isSafeUpdateFileName(safeName)) {
        errorOut = QStringLiteral("Unsafe update filename rejected");
        return false;
    }

    outIsPortable = portable;
    outExpectedSha256 = expectedSha256.toLower();

    // When running in Session 0 as NT AUTHORITY\SYSTEM, %ProgramData%\ZeroWall\updates is
    // ACL-locked to SYSTEM+Admins so non-elevated ZeroWallUI.exe cannot read it directly.
    // Stage a verified copy into the caller's interactive session staging directory so
    // ZeroWallUI.exe can re-verify SHA-256 and launch the UAC installer visibly in user session.
    if (!portable && ZeroWallSecurity::isCurrentProcessSystem() && !clientStagingDir.isEmpty()) {
        QString stageErr;
        if (!SecurityManager::isSafeFilePath(clientStagingDir, stageErr)) {
            errorOut = QStringLiteral("Invalid client staging directory: ") + stageErr;
            return false;
        }
        QDir().mkpath(clientStagingDir);
        const QString stagedPath = QDir::toNativeSeparators(
                QDir::cleanPath(clientStagingDir) + QLatin1Char('/') + safeName);
        if (QFile::exists(stagedPath)) {
            QFile::remove(stagedPath);
        }
        if (!QFile::copy(path, stagedPath)) {
            errorOut = QStringLiteral("Failed to stage verified installer for user session");
            return false;
        }
        if (!verifyFileBeforeInstall(stagedPath, expectedSha256, errorOut)) {
            QFile::remove(stagedPath);
            return false;
        }
        outLaunchPath = stagedPath;
    } else {
        outLaunchPath = QDir::toNativeSeparators(path);
    }

    return true;
}

bool AppUpdateManager::installDownloaded(QString &errorOut)
{
    QString launchPath;
    QString expectedSha;
    bool portable = false;
    if (!prepareVerifiedInstall(QString(), launchPath, expectedSha, portable, errorOut)) {
        return false;
    }

    // Never launch an interactive GUI installer from Session 0 SYSTEM directly
    if (ZeroWallSecurity::isCurrentProcessSystem()) {
        errorOut = QStringLiteral(
                "Update installer must be launched from the interactive user session (ZeroWallUI)");
        return false;
    }

    if (portable) {
        return QProcess::startDetached(
                QStringLiteral("explorer.exe"), { QStringLiteral("/select,") + launchPath });
    }

    const std::wstring wpath = launchPath.toStdWString();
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
