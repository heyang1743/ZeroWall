#include "virustotalmanager.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QNetworkAccessManager>
#include <QNetworkProxyFactory>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRegularExpression>
#include <QUrl>

#include <common/processhardening.h>
#include <engine/security/securitymanager.h>
#include <fort_version.h>
#include <util/dateutil.h>
#include <util/net/netdownloader.h>

namespace {

const QLoggingCategory LC("engine.virustotal");
constexpr qint64 MaxVtResponseBytes = 4 * 1024 * 1024; // 4 MB

bool isPublicRoutableAddress(const QHostAddress &addr)
{
    if (addr.isNull() || addr.isLoopback() || addr.isLinkLocal() || addr.isMulticast()
            || addr.isBroadcast()) {
        return false;
    }
    bool okV4 = false;
    const quint32 ip4 = addr.toIPv4Address(&okV4);
    if (okV4) {
        const quint8 a = quint8((ip4 >> 24) & 0xFF);
        const quint8 b = quint8((ip4 >> 16) & 0xFF);
        if (a == 0 || a == 10 || a == 127 || a >= 224)
            return false;
        if (a == 100 && (b >= 64 && b <= 127))
            return false;
        if (a == 169 && b == 254)
            return false;
        if (a == 172 && (b >= 16 && b <= 31))
            return false;
        if (a == 192 && b == 168)
            return false;
        return true;
    }
    if (addr.protocol() == QAbstractSocket::IPv6Protocol) {
        const Q_IPV6ADDR v6 = addr.toIPv6Address();
        bool allZero = true;
        for (int i = 0; i < 16; ++i) {
            if (v6[i] != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero || (v6[0] & 0xFE) == 0xFC || (v6[0] == 0xFE && (v6[1] & 0xC0) == 0x80)
                || v6[0] == 0xFF) {
            return false;
        }
        return true;
    }
    return false;
}

QString classifyStatus(int malicious, int suspicious)
{
    if (malicious > 0)
        return QStringLiteral("malicious");
    if (suspicious > 0)
        return QStringLiteral("suspicious");
    return QStringLiteral("clean");
}

void parseAnalysisAttributes(const QJsonObject &attrs, VirusTotalReport &outReport)
{
    const QJsonObject stats = attrs.value(QStringLiteral("last_analysis_stats")).toObject();
    outReport.malicious = stats.value(QStringLiteral("malicious")).toInt(0);
    outReport.suspicious = stats.value(QStringLiteral("suspicious")).toInt(0);
    outReport.harmless = stats.value(QStringLiteral("harmless")).toInt(0);
    outReport.undetected = stats.value(QStringLiteral("undetected")).toInt(0);
    const int timeout = stats.value(QStringLiteral("timeout")).toInt(0);
    outReport.totalEngines = outReport.malicious + outReport.suspicious + outReport.harmless
            + outReport.undetected + timeout;
    outReport.lastAnalysisDate =
            qint64(attrs.value(QStringLiteral("last_analysis_date")).toDouble(0));
    outReport.meaningfulName = attrs.value(QStringLiteral("meaningful_name")).toString();

    const QJsonObject ptc =
            attrs.value(QStringLiteral("popular_threat_classification")).toObject();
    outReport.threatLabel = ptc.value(QStringLiteral("suggested_threat_label")).toString();

    outReport.flaggedEngines.clear();
    const QJsonObject results = attrs.value(QStringLiteral("last_analysis_results")).toObject();
    for (auto it = results.constBegin(); it != results.constEnd(); ++it) {
        const QJsonObject eng = it.value().toObject();
        const QString cat = eng.value(QStringLiteral("category")).toString();
        if (cat == QLatin1String("malicious") || cat == QLatin1String("suspicious")) {
            const QString res = eng.value(QStringLiteral("result")).toString();
            outReport.flaggedEngines.append(
                    res.isEmpty() ? it.key() : (it.key() + QStringLiteral(": ") + res));
            if (outReport.flaggedEngines.size() >= 12)
                break;
        }
    }

    outReport.status = classifyStatus(outReport.malicious, outReport.suspicious);
    outReport.error.clear();
}

} // namespace

VirusTotalManager::VirusTotalManager(const QString &profilePath, QObject *parent) :
    QObject(parent), m_profilePath(profilePath)
{
}

void VirusTotalManager::setUp()
{
    if (!m_profilePath.isEmpty()) {
        SecurityManager::setProfileEntropyRoot(m_profilePath);
    }
    loadConfig();
    loadCache();
}

void VirusTotalManager::tearDown()
{
    QMutexLocker locker(&m_mutex);
    saveCacheLocked();
}

bool VirusTotalManager::isValidApiKeyFormat(const QString &apiKey)
{
    const QString s = apiKey.trimmed();
    if (s.isEmpty())
        return true; // Empty clears saved key
    if (s.size() < 16 || s.size() > 128)
        return false;
    for (QChar ch : s) {
        const ushort u = ch.unicode();
        if (u <= 0x20 || u >= 0x7F)
            return false;
    }
    return true;
}

bool VirusTotalManager::isQueryablePublicIp(const QString &ip)
{
    QHostAddress addr;
    return addr.setAddress(ip.trimmed()) && isPublicRoutableAddress(addr);
}

QString VirusTotalManager::webReportUrlForFile(const QString &sha256)
{
    const QString clean = sha256.trimmed().toLower();
    if (clean.size() != 64)
        return QStringLiteral("https://www.virustotal.com/gui/home/search");
    return QStringLiteral("https://www.virustotal.com/gui/file/") + clean;
}

QString VirusTotalManager::webReportUrlForIp(const QString &ip)
{
    const QString clean = ip.trimmed();
    if (clean.isEmpty())
        return QStringLiteral("https://www.virustotal.com/gui/home/search");
    return QStringLiteral("https://www.virustotal.com/gui/ip-address/")
            + QString::fromUtf8(QUrl::toPercentEncoding(clean));
}

QString VirusTotalManager::computeFileSha256(const QString &filePath)
{
    if (filePath.isEmpty())
        return {};
    const std::string hex =
            ZeroWallSecurity::computeFileSha256Hex(QDir::toNativeSeparators(filePath).toStdWString());
    return QString::fromLatin1(hex.data(), int(hex.size()));
}

bool VirusTotalManager::parseFileReportJson(const QByteArray &json, VirusTotalReport &outReport)
{
    const QJsonDocument doc = QJsonDocument::fromJson(json);
    if (!doc.isObject())
        return false;
    const QJsonObject data = doc.object().value(QStringLiteral("data")).toObject();
    const QJsonObject attrs = data.value(QStringLiteral("attributes")).toObject();
    if (attrs.isEmpty())
        return false;

    const QString sha = attrs.value(QStringLiteral("sha256")).toString().toLower();
    if (sha.size() == 64) {
        outReport.sha256 = sha;
        outReport.webUrl = webReportUrlForFile(sha);
    }
    parseAnalysisAttributes(attrs, outReport);
    return true;
}

bool VirusTotalManager::parseIpReportJson(const QByteArray &json, VirusTotalReport &outReport)
{
    const QJsonDocument doc = QJsonDocument::fromJson(json);
    if (!doc.isObject())
        return false;
    const QJsonObject data = doc.object().value(QStringLiteral("data")).toObject();
    const QJsonObject attrs = data.value(QStringLiteral("attributes")).toObject();
    if (attrs.isEmpty())
        return false;

    parseAnalysisAttributes(attrs, outReport);
    if (outReport.meaningfulName.isEmpty()) {
        const QString asOwner = attrs.value(QStringLiteral("as_owner")).toString();
        const QString country = attrs.value(QStringLiteral("country")).toString();
        if (!asOwner.isEmpty()) {
            outReport.meaningfulName = country.isEmpty()
                    ? asOwner
                    : QStringLiteral("%1 (%2)").arg(asOwner, country);
        }
    }
    return true;
}

QString VirusTotalManager::configFilePath() const
{
    if (m_profilePath.isEmpty())
        return {};
    return QDir::cleanPath(m_profilePath) + QLatin1Char('/') + QStringLiteral("vt_config.json");
}

QString VirusTotalManager::cacheFilePath() const
{
    if (m_profilePath.isEmpty())
        return {};
    return QDir::cleanPath(m_profilePath) + QLatin1Char('/') + QStringLiteral("vt_cache.json");
}

void VirusTotalManager::loadConfig()
{
    const QString path = configFilePath();
    if (path.isEmpty())
        return;

    QFile f(path);
    if (!f.exists() || !f.open(QIODevice::ReadOnly))
        return;

    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject())
        return;

    const QString encB64 = doc.object().value(QStringLiteral("apiKeyDpapi")).toString();
    if (encB64.isEmpty())
        return;

    const QByteArray plain = SecurityManager::dpapiUnprotect(QByteArray::fromBase64(encB64.toLatin1()));
    if (!plain.isEmpty()) {
        QMutexLocker locker(&m_mutex);
        m_apiKey = QString::fromUtf8(plain).trimmed();
    }
}

void VirusTotalManager::saveConfigLocked() const
{
    const QString path = configFilePath();
    if (path.isEmpty())
        return;

    QJsonObject o;
    if (!m_apiKey.isEmpty()) {
        const bool machineScope = ZeroWallSecurity::isCurrentProcessSystem();
        const QByteArray cipher = SecurityManager::dpapiProtect(m_apiKey.toUtf8(), machineScope);
        o.insert(QStringLiteral("apiKeyDpapi"), QString::fromLatin1(cipher.toBase64()));
    }

    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    }
}

void VirusTotalManager::loadCache()
{
    const QString path = cacheFilePath();
    if (path.isEmpty())
        return;

    QFile f(path);
    if (!f.exists() || !f.open(QIODevice::ReadOnly))
        return;

    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject())
        return;

    const qint64 now = DateUtil::getUnixTime();
    const QJsonObject root = doc.object();
    QMutexLocker locker(&m_mutex);
    for (auto it = root.constBegin(); it != root.constEnd(); ++it) {
        const QJsonObject o = it.value().toObject();
        const qint64 cachedAt = qint64(o.value(QStringLiteral("cachedAt")).toDouble(0));
        if (cachedAt <= 0 || (now - cachedAt) > CacheTtlSeconds)
            continue;

        VirusTotalReport r;
        r.targetType = o.value(QStringLiteral("targetType")).toString();
        r.target = o.value(QStringLiteral("target")).toString();
        r.sha256 = o.value(QStringLiteral("sha256")).toString();
        r.webUrl = o.value(QStringLiteral("webUrl")).toString();
        r.status = o.value(QStringLiteral("status")).toString();
        r.malicious = o.value(QStringLiteral("malicious")).toInt(0);
        r.suspicious = o.value(QStringLiteral("suspicious")).toInt(0);
        r.harmless = o.value(QStringLiteral("harmless")).toInt(0);
        r.undetected = o.value(QStringLiteral("undetected")).toInt(0);
        r.totalEngines = o.value(QStringLiteral("totalEngines")).toInt(0);
        r.threatLabel = o.value(QStringLiteral("threatLabel")).toString();
        r.meaningfulName = o.value(QStringLiteral("meaningfulName")).toString();
        r.lastAnalysisDate = qint64(o.value(QStringLiteral("lastAnalysisDate")).toDouble(0));
        r.cachedAt = cachedAt;
        for (const QJsonValue &v : o.value(QStringLiteral("flaggedEngines")).toArray()) {
            r.flaggedEngines.append(v.toString());
        }
        m_cache.insert(it.key(), std::move(r));
    }
}

void VirusTotalManager::saveCacheLocked() const
{
    const QString path = cacheFilePath();
    if (path.isEmpty())
        return;

    const qint64 now = DateUtil::getUnixTime();
    QJsonObject root;
    for (auto it = m_cache.constBegin(); it != m_cache.constEnd(); ++it) {
        const VirusTotalReport &r = it.value();
        if (r.cachedAt <= 0 || (now - r.cachedAt) > CacheTtlSeconds)
            continue;
        QJsonObject o;
        o.insert(QStringLiteral("targetType"), r.targetType);
        o.insert(QStringLiteral("target"), r.target);
        o.insert(QStringLiteral("sha256"), r.sha256);
        o.insert(QStringLiteral("webUrl"), r.webUrl);
        o.insert(QStringLiteral("status"), r.status);
        o.insert(QStringLiteral("malicious"), r.malicious);
        o.insert(QStringLiteral("suspicious"), r.suspicious);
        o.insert(QStringLiteral("harmless"), r.harmless);
        o.insert(QStringLiteral("undetected"), r.undetected);
        o.insert(QStringLiteral("totalEngines"), r.totalEngines);
        o.insert(QStringLiteral("threatLabel"), r.threatLabel);
        o.insert(QStringLiteral("meaningfulName"), r.meaningfulName);
        o.insert(QStringLiteral("lastAnalysisDate"), double(r.lastAnalysisDate));
        o.insert(QStringLiteral("cachedAt"), double(r.cachedAt));
        o.insert(QStringLiteral("flaggedEngines"), QJsonArray::fromStringList(r.flaggedEngines));
        root.insert(it.key(), o);
    }

    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        f.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
    }
}

bool VirusTotalManager::hasApiKey() const
{
    QMutexLocker locker(&m_mutex);
    return !m_apiKey.isEmpty();
}

QString VirusTotalManager::maskedApiKey() const
{
    QMutexLocker locker(&m_mutex);
    if (m_apiKey.isEmpty())
        return {};
    if (m_apiKey.size() <= 8)
        return QStringLiteral("****");
    return m_apiKey.left(4) + QStringLiteral("...") + m_apiKey.right(4);
}

bool VirusTotalManager::setApiKey(const QString &apiKey)
{
    const QString trimmed = apiKey.trimmed();
    if (!isValidApiKeyFormat(trimmed)) {
        return false;
    }
    {
        QMutexLocker locker(&m_mutex);
        m_apiKey = trimmed;
        saveConfigLocked();
    }
    emit configChanged();
    return true;
}

int VirusTotalManager::cachedReportCount() const
{
    QMutexLocker locker(&m_mutex);
    return m_cache.size();
}

void VirusTotalManager::ensureNetworkManager()
{
    if (!m_nam) {
        QNetworkProxyFactory::setUseSystemConfiguration(true);
        m_nam = new QNetworkAccessManager(this);
    }
}

VirusTotalReport VirusTotalManager::lookupFile(
        const QString &filePath, const QString &explicitSha256)
{
    VirusTotalReport rep;
    rep.targetType = QStringLiteral("file");
    rep.target = filePath;

    QString sha = explicitSha256.trimmed().toLower();
    static const QRegularExpression shaRe(QStringLiteral("^[0-9a-f]{64}$"));
    if (!shaRe.match(sha).hasMatch()) {
        sha = computeFileSha256(filePath);
    }

    if (sha.size() != 64) {
        rep.status = QStringLiteral("error");
        rep.error = QStringLiteral("Unable to compute SHA-256 for executable file");
        return rep;
    }

    rep.sha256 = sha;
    rep.webUrl = webReportUrlForFile(sha);

    const QString cacheKey = QStringLiteral("file:") + sha;
    const qint64 now = DateUtil::getUnixTime();
    {
        QMutexLocker locker(&m_mutex);
        const auto it = m_cache.constFind(cacheKey);
        if (it != m_cache.constEnd() && (now - it->cachedAt) <= CacheTtlSeconds) {
            VirusTotalReport cached = it.value();
            cached.target = filePath.isEmpty() ? cached.target : filePath;
            return cached;
        }
        if (m_apiKey.isEmpty()) {
            rep.status = QStringLiteral("no_api_key");
            return rep;
        }
    }

    rep.status = QStringLiteral("loading");
    fetchRemoteReport(cacheKey, rep, QStringLiteral("/api/v3/files/") + sha);
    return rep;
}

VirusTotalReport VirusTotalManager::lookupIp(const QString &ip)
{
    VirusTotalReport rep;
    rep.targetType = QStringLiteral("ip");
    rep.target = ip.trimmed();
    rep.webUrl = webReportUrlForIp(rep.target);

    if (rep.target.isEmpty() || !isQueryablePublicIp(rep.target)) {
        rep.status = QStringLiteral("error");
        rep.error = QStringLiteral("Invalid or non-public IP address");
        return rep;
    }

    const QString cacheKey = QStringLiteral("ip:") + rep.target;
    const qint64 now = DateUtil::getUnixTime();
    {
        QMutexLocker locker(&m_mutex);
        const auto it = m_cache.constFind(cacheKey);
        if (it != m_cache.constEnd() && (now - it->cachedAt) <= CacheTtlSeconds) {
            return it.value();
        }
        if (m_apiKey.isEmpty()) {
            rep.status = QStringLiteral("no_api_key");
            return rep;
        }
    }

    rep.status = QStringLiteral("loading");
    fetchRemoteReport(cacheKey, rep,
            QStringLiteral("/api/v3/ip_addresses/")
                    + QString::fromUtf8(QUrl::toPercentEncoding(rep.target)));
    return rep;
}

void VirusTotalManager::fetchRemoteReport(
        const QString &cacheKey, const VirusTotalReport &baseReport, const QString &apiPath)
{
    QString key;
    {
        QMutexLocker locker(&m_mutex);
        key = m_apiKey;
        const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
        // Gentle client-side burst guard (2 seconds) to stay well within VT public limits
        if (m_lastApiCallMs > 0 && (nowMs - m_lastApiCallMs) < 1500) {
            VirusTotalReport rateRep = baseReport;
            rateRep.status = QStringLiteral("error");
            rateRep.error = QStringLiteral("Rate limited: please wait a moment between VirusTotal queries");
            emit reportReady(rateRep);
            return;
        }
        m_lastApiCallMs = nowMs;
    }

    if (key.isEmpty())
        return;

    ensureNetworkManager();

    const QUrl url(QStringLiteral("https://www.virustotal.com") + apiPath);
    QNetworkRequest req(url);
    NetDownloader::applyHardenedTls(req);
    req.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    req.setRawHeader("Accept", "application/json");
    req.setRawHeader("x-apikey", key.toUtf8());
    // Never auto-follow redirects on API requests carrying x-apikey header
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::ManualRedirectPolicy);

    QNetworkReply *reply = m_nam->get(req);
    connect(reply, &QNetworkReply::downloadProgress, reply,
            [reply](qint64 received, qint64 total) {
                if (received > MaxVtResponseBytes || (total > 0 && total > MaxVtResponseBytes)) {
                    reply->abort();
                }
            });
    connect(reply, &QNetworkReply::finished, this, [this, reply, cacheKey, baseReport] {
        reply->deleteLater();
        VirusTotalReport rep = baseReport;
        const int httpStatus =
                reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray body = reply->read(MaxVtResponseBytes + 1);

        if (body.size() > MaxVtResponseBytes) {
            rep.status = QStringLiteral("error");
            rep.error = QStringLiteral("VirusTotal API response exceeded size limit");
        } else if (httpStatus >= 300 && httpStatus < 400) {
            rep.status = QStringLiteral("error");
            rep.error = QStringLiteral("Blocked unexpected HTTP redirect from VirusTotal endpoint");
        } else if (httpStatus == 404) {
            rep.status = QStringLiteral("not_found");
            rep.cachedAt = DateUtil::getUnixTime();
        } else if (httpStatus == 401 || httpStatus == 403) {
            rep.status = QStringLiteral("error");
            rep.error = QStringLiteral("Invalid or unauthorized VirusTotal API Key (HTTP %1)")
                                .arg(httpStatus);
        } else if (httpStatus == 429) {
            rep.status = QStringLiteral("error");
            rep.error = QStringLiteral("VirusTotal API quota exceeded (HTTP 429)");
        } else if (reply->error() != QNetworkReply::NoError || body.isEmpty()) {
            rep.status = QStringLiteral("error");
            rep.error = reply->errorString();
        } else {
            const bool parsed = (rep.targetType == QLatin1String("ip"))
                    ? parseIpReportJson(body, rep)
                    : parseFileReportJson(body, rep);
            if (parsed) {
                rep.cachedAt = DateUtil::getUnixTime();
            } else {
                rep.status = QStringLiteral("error");
                rep.error = QStringLiteral("Failed to parse VirusTotal API response");
            }
        }

        if (rep.cachedAt > 0) {
            QMutexLocker locker(&m_mutex);
            while (m_cache.size() >= MaxCacheEntries) {
                QString oldestKey;
                qint64 oldestTs = LLONG_MAX;
                for (auto it = m_cache.constBegin(); it != m_cache.constEnd(); ++it) {
                    if (it.value().cachedAt < oldestTs) {
                        oldestTs = it.value().cachedAt;
                        oldestKey = it.key();
                    }
                }
                if (oldestKey.isEmpty())
                    break;
                m_cache.remove(oldestKey);
            }
            m_cache.insert(cacheKey, rep);
            saveCacheLocked();
        }
        emit reportReady(rep);
    });
}
