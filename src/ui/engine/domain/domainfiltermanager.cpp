#include "domainfiltermanager.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QNetworkAccessManager>
#include <QNetworkProxyFactory>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSet>
#include <QUrl>

#include <cstring>

#include <fort_version.h>

#include <dns/dnsclientmanager.h>
#include <driver/drivermanager.h>
#include <platform/ifirewallengine.h>
#include <fortglobal.h>
#include <util/dateutil.h>
#include <util/net/netdownloader.h>
#include <util/net/netformatutil.h>
#include <util/processinfo.h>

static void initDomainPresetsResource()
{
    Q_INIT_RESOURCE(conf_whitelist);
}

namespace {

const QLoggingCategory LC("engine.domain");

inline constexpr const char *EmbeddedPresetsPath = ":/domain/domain_presets.json";

template<class T>
T *safeIoC()
{
    auto *c = IoCPinned();
    return c ? c->resolve<T>() : nullptr;
}

QString formatIp6Key(const std::array<quint8, 16> &a)
{
    return QString::fromLatin1(
            QByteArray(reinterpret_cast<const char *>(a.data()), 16).toHex());
}

} // namespace

DomainFilterManager::DomainFilterManager(const QString &filePath, QObject *parent) :
    QObject(parent), m_filePath(filePath), m_presetUpdateUrl(defaultPresetsUpdateUrl())
{
    m_purgeTimer.setInterval(5 * 60 * 1000);
    connect(&m_purgeTimer, &QTimer::timeout, this, &DomainFilterManager::onPurgeTimer);

    m_presetScheduleTimer.setInterval(6 * 60 * 60 * 1000);
    connect(&m_presetScheduleTimer, &QTimer::timeout, this,
            &DomainFilterManager::onPresetScheduleTimer);

    loadPresetsCatalog();
}

QString DomainFilterManager::defaultPresetsUpdateUrl()
{
    return QStringLiteral(
            "https://raw.githubusercontent.com/heyang1743/ZeroWall/main/src/ui/conf/domain/domain_presets.json");
}

bool DomainFilterManager::isAllowedPresetsUrl(const QUrl &url)
{
    if (!url.isValid() || url.scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) != 0)
        return false;
    if (!url.userInfo().isEmpty())
        return false;
    const QString host = url.host().toLower();
    return host == QLatin1String("raw.githubusercontent.com")
            || host == QLatin1String("github.com");
}

void DomainFilterManager::setUp()
{
    load();
    loadPresetsCatalog();

    if (auto *dcm = Fort::dependency<DnsClientManager>()) {
        connect(dcm, &DnsClientManager::dnsAnswerObserved, this,
                &DomainFilterManager::onDnsAnswerObserved);
    }

    m_purgeTimer.start();
    m_presetScheduleTimer.start();

    const QVector<DomainRule> snapshot = rules();
    for (const DomainRule &r : snapshot) {
        if (r.enabled) {
            scheduleLookupForDomain(r.domain);
        }
    }
    syncToWfp();

    // Check scheduled preset update shortly after startup without blocking startup
    QTimer::singleShot(15 * 1000, this, &DomainFilterManager::onPresetScheduleTimer);
}

void DomainFilterManager::tearDown()
{
    m_purgeTimer.stop();
    m_presetScheduleTimer.stop();
    save();
}

QString DomainFilterManager::normalizeDomain(const QString &input)
{
    QString s = input.trimmed().toLower();
    if (s.isEmpty())
        return {};

    if (s.contains(QStringLiteral("://"))) {
        const QUrl u(s);
        if (!u.host().isEmpty()) {
            s = u.host().toLower();
        }
    }

    const int slash = s.indexOf(QLatin1Char('/'));
    if (slash > 0) {
        s = s.left(slash);
    }

    if (s.count(QLatin1Char(':')) == 1) {
        s = s.left(s.indexOf(QLatin1Char(':')));
    }

    while (s.startsWith(QLatin1String("*."))) {
        s.remove(0, 2);
    }
    while (s.startsWith(QLatin1Char('.'))) {
        s.remove(0, 1);
    }
    while (s.endsWith(QLatin1Char('.'))) {
        s.chop(1);
    }

    if (s.isEmpty() || !s.contains(QLatin1Char('.'))) {
        return {};
    }
    return s;
}

bool DomainFilterManager::domainMatchesRule(const QString &queryDomain, const QString &ruleDomain)
{
    if (queryDomain.isEmpty() || ruleDomain.isEmpty())
        return false;

    if (queryDomain == ruleDomain)
        return true;

    return queryDomain.size() > ruleDomain.size()
            && queryDomain.endsWith(ruleDomain)
            && queryDomain.at(queryDomain.size() - ruleDomain.size() - 1) == QLatin1Char('.');
}

QString DomainFilterManager::presetsCacheFilePath() const
{
    if (m_filePath.isEmpty())
        return {};
    const QFileInfo fi(m_filePath);
    return fi.absolutePath() + QLatin1Char('/') + QStringLiteral("domain_presets_cache.json");
}

bool DomainFilterManager::parsePresetsCatalogJson(const QByteArray &jsonData, int &outVersion,
        QString &outUpdatedAt, QVector<DomainPresetCategory> &outCategories, QString &outError)
{
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(jsonData, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        outError = QStringLiteral("Invalid presets JSON: ") + err.errorString();
        return false;
    }

    const QJsonObject root = doc.object();
    const QJsonArray arr = root.value(QStringLiteral("categories")).toArray();
    if (arr.isEmpty()) {
        outError = QStringLiteral("Presets JSON contains no categories");
        return false;
    }

    QVector<DomainPresetCategory> cats;
    constexpr int MaxPresetCategories = 64;
    constexpr int MaxTotalPresetDomains = 5000;
    int totalDomains = 0;
    cats.reserve(qMin(int(arr.size()), MaxPresetCategories));
    for (const QJsonValue &v : arr) {
        if (cats.size() >= MaxPresetCategories || totalDomains >= MaxTotalPresetDomains)
            break;
        const QJsonObject o = v.toObject();
        DomainPresetCategory c;
        c.id = o.value(QStringLiteral("id")).toString().trimmed();
        c.name = o.value(QStringLiteral("name")).toString();
        c.nameZh = o.value(QStringLiteral("nameZh")).toString();
        c.description = o.value(QStringLiteral("description")).toString();
        c.descriptionZh = o.value(QStringLiteral("descriptionZh")).toString();
        c.recommendedProtect = o.value(QStringLiteral("recommendedProtect")).toBool(false);

        QSet<QString> seen;
        for (const QJsonValue &dv : o.value(QStringLiteral("domains")).toArray()) {
            if (totalDomains >= MaxTotalPresetDomains)
                break;
            const QString norm = normalizeDomain(dv.toString());
            if (!norm.isEmpty() && !seen.contains(norm)) {
                seen.insert(norm);
                c.domains.append(norm);
                ++totalDomains;
            }
        }
        if (!c.id.isEmpty() && !c.domains.isEmpty()) {
            cats.append(std::move(c));
        }
    }

    if (cats.isEmpty()) {
        outError = QStringLiteral("No valid preset categories parsed");
        return false;
    }

    outVersion = root.value(QStringLiteral("version")).toInt(1);
    outUpdatedAt = root.value(QStringLiteral("updatedAt")).toString();
    outCategories = std::move(cats);
    return true;
}

void DomainFilterManager::loadPresetsCatalog()
{
    static const bool resInit = [] {
        initDomainPresetsResource();
        return true;
    }();
    Q_UNUSED(resInit);

    int bestVer = 0;
    QString bestDate;
    QVector<DomainPresetCategory> bestCats;
    QString err;

    QFile embedded(QString::fromLatin1(EmbeddedPresetsPath));
    if (embedded.open(QIODevice::ReadOnly)) {
        parsePresetsCatalogJson(embedded.readAll(), bestVer, bestDate, bestCats, err);
    }

    const QString cachePath = presetsCacheFilePath();
    if (!cachePath.isEmpty()) {
        QFile cached(cachePath);
        if (cached.exists() && cached.open(QIODevice::ReadOnly)) {
            int cacheVer = 0;
            QString cacheDate;
            QVector<DomainPresetCategory> cacheCats;
            if (parsePresetsCatalogJson(cached.readAll(), cacheVer, cacheDate, cacheCats, err)
                    && cacheVer >= bestVer) {
                bestVer = cacheVer;
                bestDate = cacheDate;
                bestCats = std::move(cacheCats);
            }
        }
    }

    QMutexLocker locker(&m_mutex);
    m_presetCatalog = std::move(bestCats);
    m_presetStatus.presetVersion = bestVer;
    m_presetStatus.updatedAt = bestDate;
}

bool DomainFilterManager::load()
{
    if (m_filePath.isEmpty())
        return false;

    QFile f(m_filePath);
    if (!f.exists())
        return true;

    if (!f.open(QIODevice::ReadOnly)) {
        qCWarning(LC) << "Cannot open domain rules file:" << m_filePath;
        return false;
    }

    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        qCWarning(LC) << "Invalid domain rules JSON:" << err.errorString();
        return false;
    }

    const QJsonObject root = doc.object();

    QVector<DomainRule> loaded;
    const QJsonArray arr = root.value(QStringLiteral("rules")).toArray();
    for (const QJsonValue &v : arr) {
        const QJsonObject o = v.toObject();
        const QString d = normalizeDomain(o.value(QStringLiteral("domain")).toString());
        if (d.isEmpty())
            continue;

        DomainRule r;
        r.domain = d;
        r.blocked = o.value(QStringLiteral("blocked")).toBool(true);
        r.enabled = o.value(QStringLiteral("enabled")).toBool(true);
        r.auditOnly = o.value(QStringLiteral("auditOnly")).toBool(false);
        r.notes = o.value(QStringLiteral("notes")).toString();
        r.presetId = o.value(QStringLiteral("presetId")).toString();
        loaded.append(std::move(r));
    }

    QHash<QString, AppliedPresetInfo> applied;
    const QJsonObject appliedObj = root.value(QStringLiteral("appliedPresets")).toObject();
    for (auto it = appliedObj.constBegin(); it != appliedObj.constEnd(); ++it) {
        const QJsonObject po = it.value().toObject();
        AppliedPresetInfo info;
        info.blocked = po.value(QStringLiteral("blocked")).toBool(false);
        info.auditOnly = po.value(QStringLiteral("auditOnly")).toBool(false);
        applied.insert(it.key(), info);
    }

    {
        QMutexLocker locker(&m_mutex);
        m_rules = std::move(loaded);
        m_appliedPresets = std::move(applied);
        if (root.contains(QStringLiteral("presetUpdateIntervalDays"))) {
            m_presetStatus.intervalDays =
                    qBound(0, root.value(QStringLiteral("presetUpdateIntervalDays")).toInt(7), 90);
        }
        if (root.contains(QStringLiteral("lastPresetUpdate"))) {
            m_presetStatus.lastUpdateTime =
                    qint64(root.value(QStringLiteral("lastPresetUpdate")).toDouble(0));
        }
        const QString customUrl = root.value(QStringLiteral("presetUpdateUrl")).toString().trimmed();
        if (!customUrl.isEmpty()) {
            m_presetUpdateUrl = customUrl;
        }
    }
    return true;
}

bool DomainFilterManager::save() const
{
    if (m_filePath.isEmpty())
        return false;

    QJsonArray arr;
    QJsonObject appliedObj;
    int intervalDays = 7;
    qint64 lastPresetUpdate = 0;
    QString presetUrl;
    {
        QMutexLocker locker(&m_mutex);
        for (const DomainRule &r : m_rules) {
            QJsonObject o;
            o.insert(QStringLiteral("domain"), r.domain);
            o.insert(QStringLiteral("blocked"), r.blocked);
            o.insert(QStringLiteral("enabled"), r.enabled);
            o.insert(QStringLiteral("auditOnly"), r.auditOnly);
            o.insert(QStringLiteral("notes"), r.notes);
            if (!r.presetId.isEmpty()) {
                o.insert(QStringLiteral("presetId"), r.presetId);
            }
            arr.append(o);
        }
        for (auto it = m_appliedPresets.constBegin(); it != m_appliedPresets.constEnd(); ++it) {
            QJsonObject po;
            po.insert(QStringLiteral("blocked"), it.value().blocked);
            po.insert(QStringLiteral("auditOnly"), it.value().auditOnly);
            appliedObj.insert(it.key(), po);
        }
        intervalDays = m_presetStatus.intervalDays;
        lastPresetUpdate = m_presetStatus.lastUpdateTime;
        presetUrl = m_presetUpdateUrl;
    }

    QJsonObject root;
    root.insert(QStringLiteral("version"), 2);
    root.insert(QStringLiteral("presetUpdateIntervalDays"), intervalDays);
    root.insert(QStringLiteral("lastPresetUpdate"), lastPresetUpdate);
    root.insert(QStringLiteral("presetUpdateUrl"), presetUrl);
    root.insert(QStringLiteral("appliedPresets"), appliedObj);
    root.insert(QStringLiteral("rules"), arr);

    const QFileInfo fi(m_filePath);
    QDir().mkpath(fi.absolutePath());

    QFile f(m_filePath);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        qCWarning(LC) << "Cannot write domain rules file:" << m_filePath;
        return false;
    }

    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return true;
}

bool DomainFilterManager::isEtwActive() const
{
    if (auto *dcm = safeIoC<DnsClientManager>()) {
        return dcm->isEtwActive();
    }
    return false;
}

QVector<DomainRule> DomainFilterManager::rules() const
{
    QMutexLocker locker(&m_mutex);
    return m_rules;
}

QVector<DomainPresetCategory> DomainFilterManager::presetCategories() const
{
    QMutexLocker locker(&m_mutex);
    return m_presetCatalog;
}

QHash<QString, AppliedPresetInfo> DomainFilterManager::appliedPresets() const
{
    QMutexLocker locker(&m_mutex);
    return m_appliedPresets;
}

PresetUpdateStatus DomainFilterManager::presetUpdateStatus() const
{
    QMutexLocker locker(&m_mutex);
    return m_presetStatus;
}

int DomainFilterManager::applyPresetCategory(
        const QString &categoryId, bool blocked, bool auditOnly, bool triggerLookup)
{
    QStringList domainsToAdd;
    QString catLabel;
    {
        QMutexLocker locker(&m_mutex);
        const DomainPresetCategory *cat = nullptr;
        for (const DomainPresetCategory &c : m_presetCatalog) {
            if (c.id == categoryId) {
                cat = &c;
                break;
            }
        }
        if (!cat)
            return 0;

        catLabel = cat->nameZh.isEmpty() ? cat->name : cat->nameZh;
        m_appliedPresets.insert(categoryId, { blocked, auditOnly });

        for (const QString &d : cat->domains) {
            const int idx = findRuleIndexLocked(d);
            if (idx >= 0) {
                // Only update if it came from this same preset; never overwrite custom user rules!
                if (m_rules.at(idx).presetId == categoryId) {
                    m_rules[idx].blocked = blocked;
                    m_rules[idx].auditOnly = auditOnly;
                    m_rules[idx].enabled = true;
                }
                continue;
            }
            DomainRule r;
            r.domain = d;
            r.blocked = blocked;
            r.enabled = true;
            r.auditOnly = auditOnly;
            r.notes = QStringLiteral("Preset: ") + catLabel;
            r.presetId = categoryId;
            m_rules.append(std::move(r));
            domainsToAdd.append(d);
        }
    }

    save();
    if (triggerLookup) {
        for (const QString &d : domainsToAdd) {
            scheduleLookupForDomain(d);
        }
    }
    syncToWfp();
    emit rulesChanged();
    return domainsToAdd.size();
}

int DomainFilterManager::removePresetCategory(const QString &categoryId)
{
    int removed = 0;
    {
        QMutexLocker locker(&m_mutex);
        m_appliedPresets.remove(categoryId);
        for (int i = m_rules.size() - 1; i >= 0; --i) {
            if (m_rules.at(i).presetId == categoryId) {
                m_rules.removeAt(i);
                ++removed;
            }
        }
    }

    save();
    syncToWfp();
    emit rulesChanged();
    return removed;
}

bool DomainFilterManager::setPresetUpdateIntervalDays(int days)
{
    {
        QMutexLocker locker(&m_mutex);
        m_presetStatus.intervalDays = qBound(0, days, 90);
    }
    save();
    return true;
}

bool DomainFilterManager::mergePresetsJson(
        const QByteArray &jsonData, bool saveCache, int &outAddedRules, QString &outError)
{
    outAddedRules = 0;
    int newVer = 0;
    QString newDate;
    QVector<DomainPresetCategory> newCats;
    if (!parsePresetsCatalogJson(jsonData, newVer, newDate, newCats, outError)) {
        return false;
    }

    if (saveCache) {
        const QString cachePath = presetsCacheFilePath();
        if (!cachePath.isEmpty()) {
            QDir().mkpath(QFileInfo(cachePath).absolutePath());
            QFile cf(cachePath);
            if (cf.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                cf.write(jsonData);
            }
        }
    }

    QStringList newlyAddedDomains;
    {
        QMutexLocker locker(&m_mutex);
        m_presetCatalog = std::move(newCats);
        m_presetStatus.presetVersion = newVer;
        m_presetStatus.updatedAt = newDate;
        m_presetStatus.lastUpdateTime = DateUtil::getUnixTime();
        m_presetStatus.lastError.clear();

        // Incremental-only merge: add any brand-new domains to already-applied preset categories
        // without touching, resetting, or deleting any existing user/preset rules!
        for (const DomainPresetCategory &cat : m_presetCatalog) {
            const auto ait = m_appliedPresets.constFind(cat.id);
            if (ait == m_appliedPresets.constEnd())
                continue;

            const AppliedPresetInfo &info = ait.value();
            const QString catLabel = cat.nameZh.isEmpty() ? cat.name : cat.nameZh;
            for (const QString &d : cat.domains) {
                if (findRuleIndexLocked(d) >= 0)
                    continue; // Preserve existing rule untouched!

                DomainRule r;
                r.domain = d;
                r.blocked = info.blocked;
                r.enabled = true;
                r.auditOnly = info.auditOnly;
                r.notes = QStringLiteral("Preset: ") + catLabel;
                r.presetId = cat.id;
                m_rules.append(std::move(r));
                newlyAddedDomains.append(d);
            }
        }

        outAddedRules = newlyAddedDomains.size();
        m_presetStatus.lastAddedCount = outAddedRules;
    }

    save();
    for (const QString &d : newlyAddedDomains) {
        scheduleLookupForDomain(d);
    }
    if (!newlyAddedDomains.isEmpty()) {
        syncToWfp();
        emit rulesChanged();
    }
    emit presetsUpdated();
    return true;
}

void DomainFilterManager::updatePresetsNow()
{
    constexpr qint64 MaxPresetsJsonBytes = 2 * 1024 * 1024; // 2 MB
    QString url;
    {
        QMutexLocker locker(&m_mutex);
        if (m_presetStatus.updating)
            return;
        url = m_presetUpdateUrl;
        if (!isAllowedPresetsUrl(QUrl(url))) {
            m_presetStatus.lastError = QStringLiteral("Untrusted presets update URL rejected");
            locker.unlock();
            emit presetsUpdated();
            return;
        }
        m_presetStatus.updating = true;
        m_presetStatus.lastError.clear();
    }

    if (!m_nam) {
        QNetworkProxyFactory::setUseSystemConfiguration(true);
        m_nam = new QNetworkAccessManager(this);
    }

    QNetworkRequest req{ QUrl(url) };
    NetDownloader::applyHardenedTls(req);
    req.setHeader(QNetworkRequest::UserAgentHeader,
            QStringLiteral("ZeroWall/%1").arg(QLatin1String(APP_VERSION_STR)));
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
            QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply *reply = m_nam->get(req);
    connect(reply, &QNetworkReply::redirected, reply, [reply](const QUrl &redirUrl) {
        if (!isAllowedPresetsUrl(redirUrl)) {
            qCWarning(LC) << "Blocked untrusted presets redirect:" << redirUrl;
            reply->abort();
        }
    });
    connect(reply, &QNetworkReply::downloadProgress, reply,
            [reply](qint64 received, qint64 total) {
                if (received > MaxPresetsJsonBytes || (total > 0 && total > MaxPresetsJsonBytes)) {
                    reply->abort();
                }
            });
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        const bool urlAllowed = isAllowedPresetsUrl(reply->url());
        const QByteArray body = urlAllowed ? reply->read(MaxPresetsJsonBytes + 1) : QByteArray();
        const bool netOk = (urlAllowed && reply->error() == QNetworkReply::NoError && !body.isEmpty()
                && body.size() <= MaxPresetsJsonBytes);
        QString errMsg = !urlAllowed
                ? QStringLiteral("Untrusted redirect blocked")
                : (body.size() > MaxPresetsJsonBytes ? QStringLiteral("Presets JSON too large")
                                                     : reply->errorString());

        if (netOk) {
            int added = 0;
            QString parseErr;
            if (!mergePresetsJson(body, /*saveCache=*/true, added, parseErr)) {
                QMutexLocker locker(&m_mutex);
                m_presetStatus.lastError = parseErr;
            } else {
                qCInfo(LC) << "Domain presets updated incrementally, added domains:" << added;
            }
        } else {
            QMutexLocker locker(&m_mutex);
            m_presetStatus.lastError = errMsg;
            qCWarning(LC) << "Domain presets update failed:" << errMsg;
        }

        {
            QMutexLocker locker(&m_mutex);
            m_presetStatus.updating = false;
        }
        emit presetsUpdated();
    });
}

void DomainFilterManager::onPresetScheduleTimer()
{
    int intervalDays = 0;
    qint64 lastUpd = 0;
    {
        QMutexLocker locker(&m_mutex);
        intervalDays = m_presetStatus.intervalDays;
        lastUpd = m_presetStatus.lastUpdateTime;
    }

    if (intervalDays <= 0)
        return;

    const qint64 now = DateUtil::getUnixTime();
    if (lastUpd == 0 || (now - lastUpd) >= qint64(intervalDays) * 86400LL) {
        updatePresetsNow();
    }
}

QStringList DomainFilterManager::resolvedIpsForRule(const QString &domain, qint64 nowUnixTime) const
{
    const QString norm = normalizeDomain(domain);
    const qint64 now = (nowUnixTime > 0) ? nowUnixTime : DateUtil::getUnixTime();

    QMutexLocker locker(&m_mutex);
    const auto it = m_ipCache.constFind(norm);
    if (it == m_ipCache.constEnd())
        return {};

    QStringList out;
    for (const TimedIp4 &e : it->ip4s) {
        if (e.expireAt > now) {
            out.append(NetFormatUtil::ip4ToText(e.ip));
        }
    }
    for (const TimedIp6 &e : it->ip6s) {
        if (e.expireAt > now) {
            ip6_addr_t ip6 = {};
            std::memcpy(ip6.data, e.ip.data(), 16);
            out.append(NetFormatUtil::ip6ToText(ip6));
        }
    }
    return out;
}

int DomainFilterManager::findRuleIndexLocked(const QString &normDomain) const
{
    for (int i = 0; i < m_rules.size(); ++i) {
        if (m_rules.at(i).domain == normDomain)
            return i;
    }
    return -1;
}

bool DomainFilterManager::upsertRule(const DomainRule &input, bool triggerLookup)
{
    const QString norm = normalizeDomain(input.domain);
    if (norm.isEmpty())
        return false;

    DomainRule r = input;
    r.domain = norm;

    {
        QMutexLocker locker(&m_mutex);
        const int idx = findRuleIndexLocked(norm);
        if (idx >= 0) {
            r.hitCount = m_rules.at(idx).hitCount;
            r.lastHitTime = m_rules.at(idx).lastHitTime;
            m_rules[idx] = r;
        } else {
            m_rules.prepend(r);
        }
    }

    save();
    if (triggerLookup && r.enabled) {
        scheduleLookupForDomain(norm);
    }
    syncToWfp();
    emit rulesChanged();
    return true;
}

bool DomainFilterManager::setRuleEnabled(const QString &domain, bool enabled)
{
    const QString norm = normalizeDomain(domain);
    if (norm.isEmpty())
        return false;

    bool found = false;
    {
        QMutexLocker locker(&m_mutex);
        const int idx = findRuleIndexLocked(norm);
        if (idx >= 0) {
            m_rules[idx].enabled = enabled;
            found = true;
        }
    }
    if (!found)
        return false;

    save();
    if (enabled) {
        scheduleLookupForDomain(norm);
    }
    syncToWfp();
    emit rulesChanged();
    return true;
}

bool DomainFilterManager::setRuleAuditOnly(const QString &domain, bool auditOnly)
{
    const QString norm = normalizeDomain(domain);
    if (norm.isEmpty())
        return false;

    bool found = false;
    {
        QMutexLocker locker(&m_mutex);
        const int idx = findRuleIndexLocked(norm);
        if (idx >= 0) {
            m_rules[idx].auditOnly = auditOnly;
            found = true;
        }
    }
    if (!found)
        return false;

    save();
    syncToWfp();
    emit rulesChanged();
    return true;
}

bool DomainFilterManager::removeRule(const QString &domain)
{
    const QString norm = normalizeDomain(domain);
    if (norm.isEmpty())
        return false;

    bool removed = false;
    {
        QMutexLocker locker(&m_mutex);
        const int idx = findRuleIndexLocked(norm);
        if (idx >= 0) {
            m_rules.removeAt(idx);
            m_ipCache.remove(norm);
            removed = true;
        }
    }
    if (!removed)
        return false;

    save();
    syncToWfp();
    emit rulesChanged();
    return true;
}

QVector<DnsRecentEvent> DomainFilterManager::recentDnsEvents(int limit) const
{
    QMutexLocker locker(&m_mutex);
    const int n = qMin(qMax(1, limit), int(m_recentEvents.size()));
    return m_recentEvents.mid(0, n);
}

const DomainRule *DomainFilterManager::matchBestRuleLocked(const QString &normDomain) const
{
    const DomainRule *bestAllow = nullptr;
    const DomainRule *bestBlock = nullptr;

    for (const DomainRule &r : m_rules) {
        if (!r.enabled)
            continue;
        if (!domainMatchesRule(normDomain, r.domain))
            continue;

        if (!r.blocked) {
            if (!bestAllow || r.domain.size() > bestAllow->domain.size()) {
                bestAllow = &r;
            }
        } else {
            if (!bestBlock || r.domain.size() > bestBlock->domain.size()) {
                bestBlock = &r;
            }
        }
    }

    return bestAllow ? bestAllow : bestBlock;
}

void DomainFilterManager::recordIpsLocked(const QString &ruleDomain, const QVector<quint32> &ip4s,
        const QVector<ip6_addr_t> &ip6s, qint64 expireAt, qint64 nowUnixTime, bool &changed)
{
    RuleIpCache &cache = m_ipCache[ruleDomain];

    cache.ip4s.removeIf([nowUnixTime](const TimedIp4 &e) { return e.expireAt <= nowUnixTime; });
    cache.ip6s.removeIf([nowUnixTime](const TimedIp6 &e) { return e.expireAt <= nowUnixTime; });

    for (quint32 ip : ip4s) {
        if (ip == 0)
            continue;
        bool exists = false;
        for (TimedIp4 &e : cache.ip4s) {
            if (e.ip == ip) {
                e.expireAt = qMax(e.expireAt, expireAt);
                exists = true;
                break;
            }
        }
        if (!exists && cache.ip4s.size() < 256) {
            cache.ip4s.append({ ip, expireAt });
            changed = true;
        }
    }

    for (const ip6_addr_t &ip6 : ip6s) {
        std::array<quint8, 16> arr = {};
        std::memcpy(arr.data(), ip6.data, 16);
        bool exists = false;
        for (TimedIp6 &e : cache.ip6s) {
            if (e.ip == arr) {
                e.expireAt = qMax(e.expireAt, expireAt);
                exists = true;
                break;
            }
        }
        if (!exists && cache.ip6s.size() < 256) {
            cache.ip6s.append({ arr, expireAt });
            changed = true;
        }
    }
}

QString DomainFilterManager::handleDnsAnswer(quint32 pid, const QString &rawDomain,
        const QVector<quint32> &ip4s, const QVector<ip6_addr_t> &ip6s, qint64 nowUnixTime)
{
    const QString norm = normalizeDomain(rawDomain);
    if (norm.isEmpty())
        return {};

    const qint64 now = (nowUnixTime > 0) ? nowUnixTime : DateUtil::getUnixTime();
    const qint64 expireAt = now + DefaultIpTtlSeconds;

    QStringList ipStrs;
    for (quint32 ip : ip4s) {
        if (ip != 0 && ipStrs.size() < 4) {
            ipStrs.append(NetFormatUtil::ip4ToText(ip));
        }
    }
    for (const ip6_addr_t &ip6 : ip6s) {
        if (ipStrs.size() < 4) {
            ipStrs.append(NetFormatUtil::ip6ToText(ip6));
        }
    }

    QString procName;
    if (pid != 0) {
        const QString p = ProcessInfo(pid).path();
        procName = p.isEmpty() ? QString("PID %1").arg(pid) : QFileInfo(p).fileName();
    } else {
        procName = QStringLiteral("ZeroWall");
    }

    QString matchedAction;
    bool wfpChanged = false;

    {
        QMutexLocker locker(&m_mutex);
        if (const DomainRule *matched = matchBestRuleLocked(norm)) {
            const int idx = findRuleIndexLocked(matched->domain);
            if (idx >= 0) {
                m_rules[idx].hitCount += 1;
                m_rules[idx].lastHitTime = now;
            }

            if (!matched->blocked) {
                matchedAction = QStringLiteral("allow");
                recordIpsLocked(matched->domain, ip4s, ip6s, expireAt, now, wfpChanged);
            } else if (matched->auditOnly) {
                matchedAction = QStringLiteral("audit");
                bool unused = false;
                recordIpsLocked(matched->domain, ip4s, ip6s, expireAt, now, unused);
            } else {
                matchedAction = QStringLiteral("block");
                recordIpsLocked(matched->domain, ip4s, ip6s, expireAt, now, wfpChanged);
            }
        }

        if (pid != 0 || !matchedAction.isEmpty()) {
            DnsRecentEvent ev;
            ev.timestamp = now;
            ev.pid = pid;
            ev.processName = procName;
            ev.domain = norm;
            ev.ipsText = ipStrs.join(QStringLiteral(", "));
            ev.matchedAction = matchedAction;

            m_recentEvents.prepend(std::move(ev));
            while (m_recentEvents.size() > MaxRecentEvents) {
                m_recentEvents.removeLast();
            }
        }
    }

    if (wfpChanged) {
        syncToWfp();
    }

    return matchedAction;
}

void DomainFilterManager::computeEffectiveWfpIps(QVector<WfpIp4Range> &allow4,
        QVector<WfpIp6Range> &allow6, QVector<WfpIp4Range> &block4, QVector<WfpIp6Range> &block6,
        qint64 nowUnixTime) const
{
    const qint64 now = (nowUnixTime > 0) ? nowUnixTime : DateUtil::getUnixTime();

    QSet<quint32> allowSet4;
    QSet<QString> allowSet6;
    QSet<quint32> blockSet4;
    QSet<QString> blockSet6;

    QMutexLocker locker(&m_mutex);

    for (const DomainRule &r : m_rules) {
        if (!r.enabled || r.blocked)
            continue;
        const auto it = m_ipCache.constFind(r.domain);
        if (it == m_ipCache.constEnd())
            continue;

        for (const TimedIp4 &e : it->ip4s) {
            if (e.expireAt > now && !allowSet4.contains(e.ip)) {
                allowSet4.insert(e.ip);
                allow4.append({ e.ip, e.ip });
            }
        }
        for (const TimedIp6 &e : it->ip6s) {
            const QString k = formatIp6Key(e.ip);
            if (e.expireAt > now && !allowSet6.contains(k)) {
                allowSet6.insert(k);
                allow6.append({ e.ip, e.ip });
            }
        }
    }

    for (const DomainRule &r : m_rules) {
        if (!r.enabled || !r.blocked || r.auditOnly)
            continue;
        const auto it = m_ipCache.constFind(r.domain);
        if (it == m_ipCache.constEnd())
            continue;

        for (const TimedIp4 &e : it->ip4s) {
            if (e.expireAt > now && !allowSet4.contains(e.ip) && !blockSet4.contains(e.ip)) {
                blockSet4.insert(e.ip);
                block4.append({ e.ip, e.ip });
            }
        }
        for (const TimedIp6 &e : it->ip6s) {
            const QString k = formatIp6Key(e.ip);
            if (e.expireAt > now && !allowSet6.contains(k) && !blockSet6.contains(k)) {
                blockSet6.insert(k);
                block6.append({ e.ip, e.ip });
            }
        }
    }
}

void DomainFilterManager::syncToWfp()
{
    auto *dm = safeIoC<DriverManager>();
    IFirewallEngine *fw = dm ? dm->firewallEngine() : nullptr;
    if (!fw)
        return;

    QVector<WfpIp4Range> allow4;
    QVector<WfpIp6Range> allow6;
    QVector<WfpIp4Range> block4;
    QVector<WfpIp6Range> block6;
    computeEffectiveWfpIps(allow4, allow6, block4, block6);

    fw->updateDomainIps(allow4, allow6, block4, block6);
}

void DomainFilterManager::onDnsAnswerObserved(quint32 pid, const QString &name,
        const QVector<quint32> &ip4s, const QVector<ip6_addr_t> &ip6s)
{
    handleDnsAnswer(pid, name, ip4s, ip6s);
}

void DomainFilterManager::onPurgeTimer()
{
    syncToWfp();
}

void DomainFilterManager::scheduleLookupForDomain(const QString &domain)
{
    const auto doLookup = [this](const QString &host) {
        QHostInfo::lookupHost(host, this, [this, host](const QHostInfo &info) {
            if (info.error() != QHostInfo::NoError || info.addresses().isEmpty())
                return;

            QVector<quint32> ip4s;
            QVector<ip6_addr_t> ip6s;
            for (const QHostAddress &addr : info.addresses()) {
                ip_addr_t ip = {};
                bool isV6 = false;
                if (NetFormatUtil::textToIp(addr.toString(), ip, isV6)) {
                    if (isV6) {
                        ip6s.append(ip.v6);
                    } else if (ip.v4 != 0) {
                        ip4s.append(ip.v4);
                    }
                }
            }
            if (!ip4s.isEmpty() || !ip6s.isEmpty()) {
                handleDnsAnswer(/*pid=*/0, host, ip4s, ip6s);
            }
        });
    };

    doLookup(domain);
    if (!domain.startsWith(QLatin1String("www."))) {
        doLookup(QStringLiteral("www.") + domain);
    }
}
