#include "zerowallapiserver.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocalServer>
#include <QLocalSocket>
#include <QLoggingCategory>
#include <QSet>

#include <fort_version.h>

#include <sqlite/dbquery.h>
#include <sqlite/sqlitedb.h>
#include <sqlite/sqlitestmt.h>

#include <activity/activitymanager.h>
#include <conf/app.h>
#include <conf/confappmanager.h>
#include <conf/confmanager.h>
#include <conf/confspeedlimitmanager.h>
#include <conf/confzonemanager.h>
#include <conf/firewallconf.h>
#include <conf/inioptions.h>
#include <conf/speedlimit.h>
#include <conf/zone.h>
#include <driver/drivermanager.h>
#include <engine/whitelist/whitelistmanager.h>
#include <fortglobal.h>
#include <fortsettings.h>
#include <model/connlistmodel.h>
#include <stat/statconnmanager.h>
#include <stat/statmanager.h>
#include <task/taskinfo.h>
#include <task/taskmanager.h>
#include <util/codesignutil.h>
#include <util/dateutil.h>
#include <util/json/jsonutil.h>
#include <util/net/netdbutil.h>
#include <util/net/netformatutil.h>
#include <util/net/netutil.h>
#include <util/processinfo.h>
#include <util/startuputil.h>

using namespace Fort;

namespace {

const QLoggingCategory LC("zeroWallApi");

inline constexpr int MaxClients = 16;
inline constexpr int MaxLineBytes = 4 * 1024 * 1024;
inline constexpr int TrafficTickIntervalMs = 1000;

template<class T>
T *safeIoC()
{
    auto *c = IoCPinned();
    return c ? c->resolve<T>() : nullptr;
}

QJsonObject makeError(const QJsonValue &id, const QString &message)
{
    QJsonObject obj;
    if (!id.isUndefined() && !id.isNull()) {
        obj.insert("id", id);
    }
    obj.insert("ok", false);
    obj.insert("error", message);
    return obj;
}

QJsonObject makeOk(const QJsonValue &id, const QJsonObject &result)
{
    QJsonObject obj;
    if (!id.isUndefined() && !id.isNull()) {
        obj.insert("id", id);
    }
    obj.insert("ok", true);
    obj.insert("result", result);
    return obj;
}

struct AppCounts
{
    int total = 0;
    int allowed = 0;
    int blocked = 0;
    int alerted = 0;
};

AppCounts queryAppCounts(SqliteDb *db)
{
    AppCounts counts;
    if (!db)
        return counts;

    SqliteStmt stmt;
    const char *sql = "SELECT COUNT(*),"
                      "  COALESCE(SUM(CASE WHEN blocked = 0 THEN 1 ELSE 0 END), 0),"
                      "  COALESCE(SUM(CASE WHEN blocked != 0 THEN 1 ELSE 0 END), 0)"
                      " FROM app;";
    if (DbQuery(db).sql(sql).prepare(stmt) && stmt.step() == SqliteStmt::StepRow) {
        counts.total = stmt.columnInt(0);
        counts.allowed = stmt.columnInt(1);
        counts.blocked = stmt.columnInt(2);
    }

    SqliteStmt alertStmt;
    if (DbQuery(db).sql("SELECT COUNT(*) FROM app_alert;").prepare(alertStmt)
            && alertStmt.step() == SqliteStmt::StepRow) {
        counts.alerted = alertStmt.columnInt(0);
    }
    return counts;
}

struct LiveTrafficSummary
{
    qint64 inSpeed = 0;
    qint64 outSpeed = 0;
    qint64 inBytes = 0;
    qint64 outBytes = 0;
    int activeFlows = 0;
    int activeProcs = 0;
};

LiveTrafficSummary queryLiveTraffic(SqliteDb *db)
{
    LiveTrafficSummary s;
    if (!db)
        return s;

    SqliteStmt stmt;
    const char *sql = "SELECT COALESCE(SUM(in_speed), 0), COALESCE(SUM(out_speed), 0),"
                      "  COALESCE(SUM(in_bytes), 0), COALESCE(SUM(out_bytes), 0),"
                      "  COUNT(*), COUNT(DISTINCT pid)"
                      " FROM flow;";
    if (DbQuery(db).sql(sql).prepare(stmt) && stmt.step() == SqliteStmt::StepRow) {
        s.inSpeed = stmt.columnInt64(0);
        s.outSpeed = stmt.columnInt64(1);
        s.inBytes = stmt.columnInt64(2);
        s.outBytes = stmt.columnInt64(3);
        s.activeFlows = stmt.columnInt(4);
        s.activeProcs = stmt.columnInt(5);
    }
    return s;
}

QString filterModeName(FirewallConf::FilterMode mode)
{
    switch (mode) {
    case FirewallConf::ModeAutoLearn:
        return QStringLiteral("Auto-Learn");
    case FirewallConf::ModeAskToConnect:
        return QStringLiteral("Ask to Connect");
    case FirewallConf::ModeBlockAll:
        return QStringLiteral("Block, if not allowed");
    case FirewallConf::ModeAllowAll:
        return QStringLiteral("Allow, if not blocked");
    case FirewallConf::ModeIgnore:
        return QStringLiteral("Ignore");
    default:
        return QStringLiteral("Unknown");
    }
}

bool parseAppAction(const QString &text, App::Action &outAction)
{
    const QString lower = text.trimmed().toLower();
    if (lower == QLatin1String("allow")) {
        outAction = App::ActionAllow;
        return true;
    }
    if (lower == QLatin1String("block")) {
        outAction = App::ActionBlock;
        return true;
    }
    if (lower == QLatin1String("ask")) {
        outAction = App::ActionAsk;
        return true;
    }
    if (lower == QLatin1String("kill")) {
        outAction = App::ActionKillProcess;
        return true;
    }
    return false;
}

QString computeFileSha256(const QString &filePath)
{
    if (filePath.isEmpty())
        return {};

    QFile f(filePath);
    if (!f.exists() || f.size() <= 0 || f.size() > 150LL * 1024 * 1024)
        return {};
    if (!f.open(QIODevice::ReadOnly))
        return {};

    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!hash.addData(&f))
        return {};
    return QString::fromLatin1(hash.result().toHex());
}

struct LiveProcContext
{
    quint32 pid = 0;
    QString parentName;
    QString parentPath;
    QString cmdline;
    QString remoteInfo;
};

LiveProcContext lookupLiveProcContext(const QString &appPath)
{
    LiveProcContext ctx;
    auto *am = safeIoC<ActivityManager>();
    SqliteDb *db = am ? am->sqliteDb() : nullptr;
    if (!db || appPath.isEmpty())
        return ctx;

    SqliteStmt stmt;
    const char *sql = "SELECT pid, parent_path, cmdline FROM proc"
                      " WHERE lower(path) = lower(?1) ORDER BY pid DESC LIMIT 1;";
    if (DbQuery(db).sql(sql).vars({ appPath }).prepare(stmt)
            && stmt.step() == SqliteStmt::StepRow) {
        ctx.pid = stmt.columnUInt(0);
        ctx.parentPath = stmt.columnText(1);
        ctx.parentName = QFileInfo(ctx.parentPath).fileName();
        ctx.cmdline = stmt.columnText(2);
        if (ctx.cmdline.isEmpty() && ctx.pid != 0) {
            ctx.cmdline = ProcessInfo(ctx.pid).commandLine();
        }

        SqliteStmt fstmt;
        const char *fsql = "SELECT ip_proto, remote_port, remote_ip, remote_ip6, remote_host"
                           " FROM flow WHERE pid = ?1 ORDER BY flow_id DESC LIMIT 1;";
        if (DbQuery(db).sql(fsql).vars({ ctx.pid }).prepare(fstmt)
                && fstmt.step() == SqliteStmt::StepRow) {
            const bool isV6 = NetDbUtil::columnIsIPv6(fstmt, 2);
            const ip_addr_t ip = NetDbUtil::columnIp(fstmt, 2, 3, isV6);
            QString host = fstmt.columnText(4);
            if (host.isEmpty()) {
                host = NetFormatUtil::ipToText(ip, isV6);
            }
            ctx.remoteInfo = NetUtil::protocolName(quint8(fstmt.columnInt(0))) + QLatin1Char(' ')
                    + host + QLatin1Char(':') + QString::number(fstmt.columnInt(1));
        }
    }
    return ctx;
}

quint32 resolveSpeedLimitKbps(quint8 limitId)
{
    if (limitId == 0)
        return 0;
    auto *slm = safeIoC<ConfSpeedLimitManager>();
    if (!slm)
        return 0;
    quint32 kbps = 0;
    slm->walkSpeedLimits([&](const SpeedLimit &lim) {
        if (lim.limitId == limitId && lim.enabled) {
            kbps = lim.kbps;
            return false;
        }
        return true;
    });
    return kbps;
}

quint8 ensureOutboundSpeedLimitId(quint32 kbps)
{
    if (kbps == 0)
        return 0;
    auto *slm = safeIoC<ConfSpeedLimitManager>();
    if (!slm)
        return 0;

    quint8 existingId = 0;
    slm->walkSpeedLimits([&](const SpeedLimit &lim) {
        if (!lim.inbound && lim.enabled && lim.kbps == kbps) {
            existingId = lim.limitId;
            return false;
        }
        return true;
    });
    if (existingId != 0)
        return existingId;

    SpeedLimit lim;
    lim.enabled = true;
    lim.inbound = false;
    lim.periodEnabled = false;
    lim.kbps = kbps;
    lim.name = QStringLiteral("ZeroWall %1 KB/s").arg(qMax<quint32>(1, kbps / 8));
    if (slm->addOrUpdateSpeedLimit(lim)) {
        return lim.limitId;
    }
    return 0;
}

QJsonObject appRowToJson(const SqliteStmt &stmt, bool withSignature)
{
    QJsonObject o;
    const qint64 appId = stmt.columnInt64(0);
    const QString originPath = stmt.columnText(1);
    const QString path = stmt.columnText(2);
    const QString name = stmt.columnText(3);
    const QString notes = stmt.columnText(4);
    const bool isWildcard = stmt.columnBool(5);
    const bool blocked = stmt.columnBool(6);
    const bool ask = stmt.columnBool(7);
    const bool killProcess = stmt.columnBool(8);
    const bool alerted = stmt.columnBool(9);
    const bool lanOnly = stmt.columnBool(10);
    const bool blockInbound = stmt.columnBool(11);
    const bool blockOutbound = stmt.columnBool(12);
    const QString filtersText = stmt.columnText(13);
    const int outLimitId = stmt.columnInt(14);
    const qint64 endTime = stmt.columnInt64(15);

    o.insert("appId", appId);
    o.insert("originPath", originPath);
    o.insert("path", path);
    o.insert("name", name.isEmpty() ? QFileInfo(originPath).fileName() : name);
    o.insert("notes", notes);
    o.insert("isWildcard", isWildcard);
    o.insert("blocked", blocked);
    o.insert("ask", ask);
    o.insert("killProcess", killProcess);
    o.insert("alerted", alerted);
    o.insert("lanOnly", lanOnly);
    o.insert("blockInbound", blockInbound);
    o.insert("blockOutbound", blockOutbound);
    o.insert("hasFilters", !filtersText.trimmed().isEmpty());
    o.insert("outLimitId", outLimitId);
    o.insert("hasTimer", endTime > 0);

    if (withSignature && !isWildcard && !originPath.isEmpty()) {
        const CodeSignInfo sig = CodeSignUtil::verifyFile(originPath);
        o.insert("isSigned", sig.isSigned);
        o.insert("isSignatureValid", sig.isValid);
        o.insert("publisher", sig.publisher);
    } else {
        o.insert("isSigned", false);
        o.insert("isSignatureValid", false);
        o.insert("publisher", QString());
    }
    return o;
}

QJsonObject whitelistEntryToJson(const WhitelistEntry &e)
{
    QJsonObject o;
    o.insert("name", e.name);
    o.insert("path", e.path);
    o.insert("source", e.source);
    o.insert("publisher", e.publisher);
    o.insert("isWildcard", e.isWildcard);
    o.insert("isSigned", e.isSigned);
    o.insert("isSignatureValid", e.isSignatureValid);
    return o;
}

QJsonArray loadZoneSourcesCatalog()
{
    QString err;
    const QVariantList list = JsonUtil::fileToVariant(":/zone/sources.json", err).toList();
    QJsonArray catalog;
    for (const QVariant &v : list) {
        const QVariantMap m = v.toMap();
        const QString url = m.value("url").toString();
        if (url.isEmpty())
            continue;

        QJsonObject item;
        item.insert("code", m.value("code").toString());
        item.insert("title", m.value("title").toString());
        item.insert("zoneType", m.value("zoneType").toString());
        item.insert("url", url);
        item.insert("formData", m.value("formData").toString());
        catalog.append(item);
    }
    return catalog;
}

bool findZoneSourceByCode(const QString &sourceCode, QVariantMap &outSource)
{
    QString err;
    const QVariantList list = JsonUtil::fileToVariant(":/zone/sources.json", err).toList();
    for (const QVariant &v : list) {
        const QVariantMap m = v.toMap();
        if (m.value("code").toString() == sourceCode) {
            outSource = m;
            return true;
        }
    }
    return false;
}

} // namespace

ZeroWallApiServer::ZeroWallApiServer(QObject *parent) : QObject(parent)
{
    m_trafficTimer.setInterval(TrafficTickIntervalMs);
    connect(&m_trafficTimer, &QTimer::timeout, this, &ZeroWallApiServer::onTrafficTick);
}

ZeroWallApiServer::~ZeroWallApiServer()
{
    close();
}

QString ZeroWallApiServer::defaultServerName()
{
    return QStringLiteral("ZeroWallApi");
}

void ZeroWallApiServer::setUp()
{
    setupBackendSignals();
    listen(defaultServerName());
}

void ZeroWallApiServer::tearDown()
{
    close();
}

void ZeroWallApiServer::setupBackendSignals()
{
    if (auto *cm = Fort::dependency<ConfManager>()) {
        connect(cm, &ConfManager::confChanged, this, &ZeroWallApiServer::onStatusChanged);
    }
    if (auto *cam = Fort::dependency<ConfAppManager>()) {
        connect(cam, &ConfAppManager::appAlerted, this, &ZeroWallApiServer::onAppAlerted);
        connect(cam, &ConfAppManager::appsChanged, this, &ZeroWallApiServer::onStatusChanged);
    }
}

bool ZeroWallApiServer::listen(const QString &serverName)
{
    if (m_server) {
        return m_server->isListening();
    }

    const QString name = serverName.isEmpty() ? defaultServerName() : serverName;
    QLocalServer::removeServer(name);

    m_server = new QLocalServer(this);
    m_server->setMaxPendingConnections(MaxClients);
    m_server->setSocketOptions(QLocalServer::WorldAccessOption);

    if (!m_server->listen(name)) {
        qCWarning(LC) << "API pipe listen failed:" << name << m_server->errorString();
        delete m_server;
        m_server = nullptr;
        return false;
    }

    connect(m_server, &QLocalServer::newConnection, this, &ZeroWallApiServer::onNewConnection);
    qCInfo(LC) << "ZeroWall JSON-RPC API listening on:" << m_server->fullServerName();
    return true;
}

void ZeroWallApiServer::close()
{
    m_trafficTimer.stop();

    const auto sockets = m_clients.keys();
    m_clients.clear();
    for (QLocalSocket *s : sockets) {
        s->disconnect(this);
        s->close();
        s->deleteLater();
    }

    if (m_server) {
        m_server->close();
        delete m_server;
        m_server = nullptr;
    }
}

bool ZeroWallApiServer::isListening() const
{
    return m_server && m_server->isListening();
}

void ZeroWallApiServer::onNewConnection()
{
    while (QLocalSocket *socket = m_server->nextPendingConnection()) {
        if (m_clients.size() >= MaxClients) {
            socket->close();
            socket->deleteLater();
            continue;
        }

        m_clients.insert(socket, QByteArray());
        connect(socket, &QLocalSocket::readyRead, this, &ZeroWallApiServer::onClientReadyRead);
        connect(socket, &QLocalSocket::disconnected, this,
                &ZeroWallApiServer::onClientDisconnected);

        if (!m_trafficTimer.isActive()) {
            m_trafficTimer.start();
        }
    }
}

void ZeroWallApiServer::onClientReadyRead()
{
    auto *socket = qobject_cast<QLocalSocket *>(sender());
    if (!socket || !m_clients.contains(socket))
        return;

    QByteArray &buf = m_clients[socket];
    buf.append(socket->readAll());

    if (buf.size() > MaxLineBytes) {
        buf.clear();
        sendJson(socket, makeError(QJsonValue(), QStringLiteral("Request too large")));
        return;
    }

    int nlPos = -1;
    while ((nlPos = buf.indexOf('\n')) >= 0) {
        const QByteArray line = buf.left(nlPos).trimmed();
        buf.remove(0, nlPos + 1);
        if (!line.isEmpty()) {
            processLine(socket, line);
        }
    }
}

void ZeroWallApiServer::onClientDisconnected()
{
    auto *socket = qobject_cast<QLocalSocket *>(sender());
    if (!socket)
        return;

    m_clients.remove(socket);
    socket->deleteLater();

    if (m_clients.isEmpty()) {
        m_trafficTimer.stop();
    }
}

void ZeroWallApiServer::processLine(QLocalSocket *socket, const QByteArray &line)
{
    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(line, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        sendJson(socket, makeError(QJsonValue(), QStringLiteral("Invalid JSON request")));
        return;
    }

    const QJsonObject resp = dispatchRequest(doc.object());
    sendJson(socket, resp);
}

void ZeroWallApiServer::sendJson(QLocalSocket *socket, const QJsonObject &obj)
{
    if (!socket || socket->state() != QLocalSocket::ConnectedState)
        return;

    QByteArray payload = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    payload.append('\n');
    socket->write(payload);
    socket->flush();
}

void ZeroWallApiServer::broadcastEvent(const QString &eventName, const QJsonObject &data)
{
    if (m_clients.isEmpty())
        return;

    QJsonObject msg;
    msg.insert("event", eventName);
    msg.insert("data", data);

    const auto sockets = m_clients.keys();
    for (QLocalSocket *socket : sockets) {
        sendJson(socket, msg);
    }
}

void ZeroWallApiServer::onTrafficTick()
{
    if (m_clients.isEmpty())
        return;

    auto *am = safeIoC<ActivityManager>();
    const LiveTrafficSummary s = queryLiveTraffic(am ? am->sqliteDb() : nullptr);

    QJsonObject data;
    data.insert("inSpeed", s.inSpeed);
    data.insert("outSpeed", s.outSpeed);
    data.insert("inBytes", s.inBytes);
    data.insert("outBytes", s.outBytes);
    data.insert("activeFlows", s.activeFlows);
    data.insert("activeProcs", s.activeProcs);
    broadcastEvent(QStringLiteral("trafficTick"), data);
}

void ZeroWallApiServer::onStatusChanged()
{
    if (m_clients.isEmpty())
        return;

    broadcastEvent(QStringLiteral("statusChanged"), handleStatusGet());
}

void ZeroWallApiServer::onAppAlerted(bool alerted)
{
    if (!alerted || m_clients.isEmpty())
        return;

    auto *cam = safeIoC<ConfAppManager>();
    if (!cam)
        return;

    const qint64 appId = cam->getAlertAppId();
    if (appId <= 0)
        return;

    const App app = cam->appById(appId);
    const LiveProcContext pctx = lookupLiveProcContext(app.appOriginPath);
    QJsonObject data;
    data.insert("appId", app.appId);
    data.insert("name", app.appName.isEmpty() ? QFileInfo(app.appOriginPath).fileName() : app.appName);
    data.insert("path", app.appOriginPath);
    data.insert("notes", app.notes);
    data.insert("blocked", app.blocked);
    data.insert("sha256", computeFileSha256(app.appOriginPath));
    data.insert("parentName", pctx.parentName);
    data.insert("parentPath", pctx.parentPath);
    data.insert("cmdline", pctx.cmdline);
    data.insert("remoteInfo", pctx.remoteInfo);
    broadcastEvent(QStringLiteral("riskAlert"), data);
}

QJsonObject ZeroWallApiServer::dispatchRequest(const QJsonObject &request)
{
    const QJsonValue id = request.value("id");
    const QString method = request.value("method").toString().trimmed();
    if (method.isEmpty()) {
        return makeError(id, QStringLiteral("Missing method"));
    }

    const QJsonObject params = request.value("params").toObject();
    QString errorOut;
    const QJsonObject result = dispatchMethod(method, params, errorOut);
    if (!errorOut.isEmpty()) {
        return makeError(id, errorOut);
    }
    return makeOk(id, result);
}

QJsonObject ZeroWallApiServer::dispatchMethod(
        const QString &method, const QJsonObject &params, QString &errorOut)
{
    if (method == QLatin1String("ping")) {
        QJsonObject r;
        r.insert("pong", true);
        r.insert("version", QStringLiteral(APP_VERSION_STR));
        return r;
    }
    if (method == QLatin1String("status.get"))
        return handleStatusGet();
    if (method == QLatin1String("filter.setEnabled"))
        return handleFilterSetEnabled(params, errorOut);
    if (method == QLatin1String("filter.setMode"))
        return handleFilterSetMode(params, errorOut);
    if (method == QLatin1String("filter.setBlockTraffic"))
        return handleFilterSetBlockTraffic(params, errorOut);
    if (method == QLatin1String("apps.list"))
        return handleAppsList(params);
    if (method == QLatin1String("apps.get"))
        return handleAppsGet(params, errorOut);
    if (method == QLatin1String("apps.update"))
        return handleAppsUpdate(params, errorOut);
    if (method == QLatin1String("apps.setAction"))
        return handleAppsSetAction(params, errorOut);
    if (method == QLatin1String("apps.addPath"))
        return handleAppsAddPath(params, errorOut);
    if (method == QLatin1String("apps.delete"))
        return handleAppsDelete(params, errorOut);
    if (method == QLatin1String("apps.clearAlerts"))
        return handleAppsClearAlerts();
    if (method == QLatin1String("whitelist.presets"))
        return handleWhitelistPresets();
    if (method == QLatin1String("whitelist.scanLocal"))
        return handleWhitelistScanLocal();
    if (method == QLatin1String("whitelist.import"))
        return handleWhitelistImport(params, errorOut);
    if (method == QLatin1String("activity.snapshot"))
        return handleActivitySnapshot();
    if (method == QLatin1String("connections.list"))
        return handleConnectionsList(params);
    if (method == QLatin1String("connections.clear"))
        return handleConnectionsClear();
    if (method == QLatin1String("stats.topApps"))
        return handleStatsTopApps(params);
    if (method == QLatin1String("zones.list"))
        return handleZonesList();
    if (method == QLatin1String("zones.subscribe"))
        return handleZonesSubscribe(params, errorOut);
    if (method == QLatin1String("zones.toggle"))
        return handleZonesToggle(params, errorOut);
    if (method == QLatin1String("zones.delete"))
        return handleZonesDelete(params, errorOut);
    if (method == QLatin1String("zones.updateAll"))
        return handleZonesUpdateAll();
    if (method == QLatin1String("settings.get"))
        return handleSettingsGet();
    if (method == QLatin1String("settings.set"))
        return handleSettingsSet(params, errorOut);
    if (method == QLatin1String("backend.shutdown"))
        return handleBackendShutdown(errorOut);

    errorOut = QStringLiteral("Unknown method: ") + method;
    return {};
}

QJsonObject ZeroWallApiServer::handleStatusGet() const
{
    QJsonObject r;
    r.insert("version", QStringLiteral(APP_VERSION_STR));

    auto *cm = safeIoC<ConfManager>();
    auto *st = safeIoC<FortSettings>();
    auto *dm = safeIoC<DriverManager>();
    auto *am = safeIoC<ActivityManager>();

    if (cm) {
        const FirewallConf &c = cm->conf();
        r.insert("filterEnabled", c.filterEnabled());
        r.insert("filterMode", int(c.filterMode()));
        r.insert("filterModeName", filterModeName(c.filterMode()));
        r.insert("blockTraffic", c.blockTrafficIndex());
        const AppCounts ac = queryAppCounts(cm->sqliteDb());
        r.insert("totalApps", ac.total);
        r.insert("allowedApps", ac.allowed);
        r.insert("blockedApps", ac.blocked);
        r.insert("alertedApps", ac.alerted);
    }

    if (st) {
        const IniOptions &ini = st->iniOpt();
        r.insert("isService", st->isService());
        r.insert("isHeadless", st->isHeadless());
        r.insert("isPortable", FortSettings::isPortable());
        r.insert("isAdmin", st->isUserAdmin());
        r.insert("winFwEnabled", ini.winFirewallEnabled());
        r.insert("smartRiskGuard", ini.progSmartRiskGuard());
        r.insert("trustAllValidSigned", ini.progTrustAllValidSigned());
    }

    r.insert("wfpActive", dm ? dm->isDeviceOpened() : false);

    const LiveTrafficSummary traf = queryLiveTraffic(am ? am->sqliteDb() : nullptr);
    r.insert("inSpeed", traf.inSpeed);
    r.insert("outSpeed", traf.outSpeed);
    r.insert("activeFlows", traf.activeFlows);
    r.insert("activeProcs", traf.activeProcs);
    return r;
}

QJsonObject ZeroWallApiServer::handleFilterSetEnabled(const QJsonObject &params, QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    if (!cm) {
        errorOut = QStringLiteral("ConfManager unavailable");
        return {};
    }

    const bool enabled = params.value("enabled").toBool(true);
    cm->conf().setFilterEnabled(enabled);
    cm->conf().setFlagsEdited(FirewallConf::FlagFilterEnabled);
    if (!cm->saveFlags()) {
        errorOut = QStringLiteral("Failed to save filter state");
        return {};
    }
    return handleStatusGet();
}

QJsonObject ZeroWallApiServer::handleFilterSetMode(const QJsonObject &params, QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    if (!cm) {
        errorOut = QStringLiteral("ConfManager unavailable");
        return {};
    }

    const int modeVal = params.value("mode").toInt(-1);
    if (modeVal < int(FirewallConf::ModeAutoLearn) || modeVal > int(FirewallConf::ModeIgnore)) {
        errorOut = QStringLiteral("Invalid filter mode");
        return {};
    }

    cm->conf().setFilterMode(FirewallConf::FilterMode(modeVal));
    cm->conf().setFlagsEdited(FirewallConf::FlagFilterMode);
    if (!cm->saveFlags()) {
        errorOut = QStringLiteral("Failed to save filter mode");
        return {};
    }
    return handleStatusGet();
}

QJsonObject ZeroWallApiServer::handleFilterSetBlockTraffic(
        const QJsonObject &params, QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    if (!cm) {
        errorOut = QStringLiteral("ConfManager unavailable");
        return {};
    }

    const int idx = params.value("index").toInt(-1);
    if (idx < int(FirewallConf::BlockTrafficNone) || idx > int(FirewallConf::BlockTrafficAll)) {
        errorOut = QStringLiteral("Invalid blockTraffic index");
        return {};
    }

    cm->conf().setBlockTrafficIndex(idx);
    cm->conf().setFlagsEdited(FirewallConf::FlagBlockTraffic);
    if (!cm->saveFlags()) {
        errorOut = QStringLiteral("Failed to save blockTraffic");
        return {};
    }
    return handleStatusGet();
}

QJsonObject ZeroWallApiServer::handleAppsList(const QJsonObject &params) const
{
    QJsonObject r;
    QJsonArray items;

    auto *cm = safeIoC<ConfManager>();
    SqliteDb *db = cm ? cm->sqliteDb() : nullptr;
    if (!db) {
        r.insert("items", items);
        r.insert("total", 0);
        return r;
    }

    const QString search = params.value("search").toString().trimmed();
    const QString filter = params.value("filter").toString(QStringLiteral("all")).toLower();
    const bool withSigs = params.value("withSignatures").toBool(false);
    const int limit = qBound(1, params.value("limit").toInt(200), 500);
    const int offset = qMax(0, params.value("offset").toInt(0));

    QStringList where;
    QVariantList vars;
    if (filter == QLatin1String("allowed")) {
        where.append(QStringLiteral("t.blocked = 0"));
    } else if (filter == QLatin1String("blocked")) {
        where.append(QStringLiteral("t.blocked != 0"));
    } else if (filter == QLatin1String("alerted")) {
        where.append(QStringLiteral("alert.app_id IS NOT NULL"));
    }

    if (!search.isEmpty()) {
        const QString like = QLatin1Char('%') + search + QLatin1Char('%');
        where.append(QStringLiteral(
                "(t.name LIKE ? OR t.origin_path LIKE ? OR t.notes LIKE ?)"));
        vars << like << like << like;
    }

    const QString whereSql = where.isEmpty() ? QString()
                                             : (QStringLiteral(" WHERE ") + where.join(" AND "));

    const QString sql = QStringLiteral(
                                "SELECT t.app_id, t.origin_path, t.path, t.name, t.notes,"
                                "  t.is_wildcard, t.blocked, t.ask, t.kill_process,"
                                "  (alert.app_id IS NOT NULL) AS alerted,"
                                "  t.lan_only, t.block_inbound, t.block_outbound,"
                                "  t.filters_text, COALESCE(t.out_limit_id, 0),"
                                "  COALESCE(t.end_time, 0)"
                                " FROM app t"
                                " LEFT JOIN app_alert alert ON alert.app_id = t.app_id")
            + whereSql
            + QStringLiteral(" ORDER BY alerted DESC, t.app_id DESC LIMIT ? OFFSET ?;");
    vars << limit << offset;

    SqliteStmt stmt;
    if (DbQuery(db).sql(sql).vars(vars).prepare(stmt)) {
        while (stmt.step() == SqliteStmt::StepRow) {
            items.append(appRowToJson(stmt, withSigs));
        }
    }

    r.insert("items", items);
    r.insert("total", items.size());
    return r;
}

QJsonObject ZeroWallApiServer::handleAppsGet(const QJsonObject &params, QString &errorOut) const
{
    auto *cam = safeIoC<ConfAppManager>();
    if (!cam) {
        errorOut = QStringLiteral("ConfAppManager unavailable");
        return {};
    }

    const qint64 appId = qint64(params.value("appId").toDouble(0));
    if (appId <= 0) {
        errorOut = QStringLiteral("Invalid appId");
        return {};
    }

    const App app = cam->appById(appId);
    if (!app.isValid()) {
        errorOut = QStringLiteral("Program not found");
        return {};
    }

    QJsonObject r;
    r.insert("appId", app.appId);
    r.insert("name", app.appName.isEmpty() ? QFileInfo(app.appOriginPath).fileName() : app.appName);
    r.insert("originPath", app.appOriginPath);
    r.insert("notes", app.notes);
    r.insert("isWildcard", app.isWildcard);
    r.insert("blocked", app.blocked);
    r.insert("ask", app.ask);
    r.insert("killProcess", app.killProcess);
    r.insert("alerted", app.alerted);
    r.insert("lanOnly", app.lanOnly);
    r.insert("blockInbound", app.blockInbound);
    r.insert("blockOutbound", app.blockOutbound);
    r.insert("filtersText", app.filtersText);

    const quint32 kbps = app.outLimitEnabled ? resolveSpeedLimitKbps(app.speedLimits.out_limit_id) : 0;
    r.insert("outLimitKBps", qint64(kbps / 8));

    int timerMinsLeft = 0;
    if (app.scheduleTime.isValid()) {
        const qint64 secs = DateUtil::now().secsTo(app.scheduleTime);
        if (secs > 0) {
            timerMinsLeft = int((secs + 59) / 60);
        }
    }
    r.insert("timerMinutesLeft", timerMinsLeft);

    if (!app.isWildcard && !app.appOriginPath.isEmpty()) {
        const CodeSignInfo sig = CodeSignUtil::verifyFile(app.appOriginPath);
        r.insert("isSigned", sig.isSigned);
        r.insert("isSignatureValid", sig.isValid);
        r.insert("publisher", sig.publisher);
        r.insert("sha256", computeFileSha256(app.appOriginPath));
    } else {
        r.insert("isSigned", false);
        r.insert("isSignatureValid", false);
        r.insert("publisher", QString());
        r.insert("sha256", QString());
    }
    return r;
}

QJsonObject ZeroWallApiServer::handleAppsUpdate(const QJsonObject &params, QString &errorOut)
{
    auto *cam = safeIoC<ConfAppManager>();
    if (!cam) {
        errorOut = QStringLiteral("ConfAppManager unavailable");
        return {};
    }

    const qint64 appId = qint64(params.value("appId").toDouble(0));
    if (appId <= 0) {
        errorOut = QStringLiteral("Invalid appId");
        return {};
    }

    App app = cam->appById(appId);
    if (!app.isValid()) {
        errorOut = QStringLiteral("Program not found");
        return {};
    }

    if (params.contains("name")) {
        app.appName = params.value("name").toString().trimmed();
    }
    if (params.contains("notes")) {
        app.notes = params.value("notes").toString();
    }
    if (params.contains("action")) {
        App::Action act = App::ActionAllow;
        if (!parseAppAction(params.value("action").toString(), act)) {
            errorOut = QStringLiteral("Invalid action");
            return {};
        }
        app.setAction(act);
    }
    if (params.contains("lanOnly")) {
        app.lanOnly = params.value("lanOnly").toBool();
    }
    if (params.contains("blockInbound")) {
        app.blockInbound = params.value("blockInbound").toBool();
    }
    if (params.contains("blockOutbound")) {
        app.blockOutbound = params.value("blockOutbound").toBool();
    }
    if (params.contains("filtersText")) {
        app.filtersText = params.value("filtersText").toString();
    }
    if (params.contains("outLimitKBps")) {
        const int kbPerSec = qMax(0, params.value("outLimitKBps").toInt(0));
        if (kbPerSec == 0) {
            app.speedLimits.out_limit_id = 0;
        } else {
            app.speedLimits.out_limit_id = ensureOutboundSpeedLimitId(quint32(kbPerSec) * 8u);
            app.outLimitEnabled = true;
        }
    }

    const int timerMinutes = params.contains("timerMinutes") ? params.value("timerMinutes").toInt(-1) : -1;
    if (timerMinutes == 0) {
        app.scheduleTime = QDateTime();
    }

    if (!cam->updateApp(app)) {
        errorOut = QStringLiteral("Failed to update program");
        return {};
    }

    if (timerMinutes > 0) {
        cam->updateAppsTimer({ appId }, timerMinutes);
    }

    return handleAppsGet(params, errorOut);
}

QJsonObject ZeroWallApiServer::handleAppsSetAction(const QJsonObject &params, QString &errorOut)
{
    auto *cam = safeIoC<ConfAppManager>();
    if (!cam) {
        errorOut = QStringLiteral("ConfAppManager unavailable");
        return {};
    }

    const qint64 appId = qint64(params.value("appId").toDouble(0));
    App::Action action = App::ActionAllow;
    if (appId <= 0 || !parseAppAction(params.value("action").toString(), action)) {
        errorOut = QStringLiteral("Invalid appId or action");
        return {};
    }

    if (!cam->updateAppsBlocked({ appId }, action)) {
        errorOut = QStringLiteral("Failed to update app action");
        return {};
    }

    QJsonObject r;
    r.insert("appId", appId);
    r.insert("updated", true);
    return r;
}

QJsonObject ZeroWallApiServer::handleAppsAddPath(const QJsonObject &params, QString &errorOut)
{
    auto *cam = safeIoC<ConfAppManager>();
    if (!cam) {
        errorOut = QStringLiteral("ConfAppManager unavailable");
        return {};
    }

    const QString path = params.value("path").toString().trimmed();
    App::Action action = App::ActionAllow;
    if (path.isEmpty()
            || !parseAppAction(params.value("action").toString(QStringLiteral("allow")), action)) {
        errorOut = QStringLiteral("Invalid path or action");
        return {};
    }

    if (!cam->addOrUpdateAppPath(path, action)) {
        errorOut = QStringLiteral("Failed to add app path");
        return {};
    }

    QJsonObject r;
    r.insert("path", path);
    r.insert("added", true);
    return r;
}

QJsonObject ZeroWallApiServer::handleAppsDelete(const QJsonObject &params, QString &errorOut)
{
    auto *cam = safeIoC<ConfAppManager>();
    if (!cam) {
        errorOut = QStringLiteral("ConfAppManager unavailable");
        return {};
    }

    const qint64 appId = qint64(params.value("appId").toDouble(0));
    if (appId <= 0) {
        errorOut = QStringLiteral("Invalid appId");
        return {};
    }

    if (!cam->deleteApps({ appId })) {
        errorOut = QStringLiteral("Failed to delete app");
        return {};
    }

    QJsonObject r;
    r.insert("deleted", true);
    return r;
}

QJsonObject ZeroWallApiServer::handleAppsClearAlerts()
{
    auto *cam = safeIoC<ConfAppManager>();
    const bool ok = cam ? cam->clearAlerts() : false;
    QJsonObject r;
    r.insert("cleared", ok);
    return r;
}

QJsonObject ZeroWallApiServer::handleWhitelistPresets() const
{
    const QVector<WhitelistCategory> cats = WhitelistManager::loadPresetCategories();
    QJsonArray catArr;
    for (const WhitelistCategory &cat : cats) {
        QJsonObject c;
        c.insert("id", cat.id);
        c.insert("name", cat.name);
        c.insert("description", cat.description);
        c.insert("defaultSelected", cat.defaultSelected);

        QJsonArray entryArr;
        for (const WhitelistEntry &e : cat.entries) {
            entryArr.append(whitelistEntryToJson(e));
        }
        c.insert("entries", entryArr);
        catArr.append(c);
    }

    QJsonObject r;
    r.insert("categories", catArr);
    return r;
}

QJsonObject ZeroWallApiServer::handleWhitelistScanLocal() const
{
    QVector<WhitelistEntry> all;
    all += WhitelistManager::scanActiveNetworkApps();
    all += WhitelistManager::scanWindowsFirewallAllowedApps();
    all += WhitelistManager::scanInstalledApps();

    QSet<QString> seen;
    QJsonArray arr;
    for (const WhitelistEntry &e : all) {
        const QString key = e.path.toLower();
        if (key.isEmpty() || seen.contains(key))
            continue;
        seen.insert(key);
        arr.append(whitelistEntryToJson(e));
    }

    QJsonObject r;
    r.insert("entries", arr);
    return r;
}

QJsonObject ZeroWallApiServer::handleWhitelistImport(const QJsonObject &params, QString &errorOut)
{
    auto *cam = safeIoC<ConfAppManager>();
    if (!cam) {
        errorOut = QStringLiteral("ConfAppManager unavailable");
        return {};
    }

    const QJsonArray arr = params.value("entries").toArray();
    QVector<WhitelistEntry> entries;
    entries.reserve(arr.size());
    for (const QJsonValue &v : arr) {
        const QJsonObject o = v.toObject();
        WhitelistEntry e;
        e.name = o.value("name").toString();
        e.path = o.value("path").toString().trimmed();
        e.isWildcard = o.value("isWildcard").toBool(false);
        if (!e.path.isEmpty()) {
            entries.append(e);
        }
    }

    const int imported = WhitelistManager::importEntries(cam, entries);
    QJsonObject r;
    r.insert("imported", imported);
    return r;
}

QJsonObject ZeroWallApiServer::handleActivitySnapshot() const
{
    QJsonObject r;
    QJsonArray procArr;
    qint64 totalIn = 0;
    qint64 totalOut = 0;

    auto *am = safeIoC<ActivityManager>();
    SqliteDb *db = am ? am->sqliteDb() : nullptr;
    if (!db) {
        r.insert("totalInSpeed", 0);
        r.insert("totalOutSpeed", 0);
        r.insert("procs", procArr);
        return r;
    }

    struct ProcAgg
    {
        quint32 pid = 0;
        quint32 parentPid = 0;
        qint64 appId = 0;
        qint64 inSpeed = 0;
        qint64 outSpeed = 0;
        qint64 inBytes = 0;
        qint64 outBytes = 0;
        QString path;
        QString parentPath;
        QString cmdline;
        QJsonArray flows;
    };

    QHash<quint32, ProcAgg> procs;
    SqliteStmt procStmt;
    if (DbQuery(db).sql("SELECT pid, app_id, path, COALESCE(parent_pid, 0), parent_path, cmdline FROM proc;")
                    .prepare(procStmt)) {
        while (procStmt.step() == SqliteStmt::StepRow) {
            ProcAgg p;
            p.pid = procStmt.columnUInt(0);
            p.appId = procStmt.columnInt64(1);
            p.path = procStmt.columnText(2);
            p.parentPid = procStmt.columnUInt(3);
            p.parentPath = procStmt.columnText(4);
            p.cmdline = procStmt.columnText(5);
            procs.insert(p.pid, p);
        }
    }

    SqliteStmt flowStmt;
    const char *flowSql = "SELECT flow_id, pid, inbound, ip_proto, local_port, remote_port,"
                          "  remote_ip, remote_ip6, remote_host,"
                          "  in_bytes, out_bytes, in_speed, out_speed"
                          " FROM flow ORDER BY (in_speed + out_speed) DESC LIMIT 300;";
    if (DbQuery(db).sql(flowSql).prepare(flowStmt)) {
        while (flowStmt.step() == SqliteStmt::StepRow) {
            const quint32 pid = flowStmt.columnUInt(1);
            const bool isIPv6 = NetDbUtil::columnIsIPv6(flowStmt, 6);
            const ip_addr_t remoteIp = NetDbUtil::columnIp(flowStmt, 6, 7, isIPv6);
            const qint64 inBytes = flowStmt.columnInt64(9);
            const qint64 outBytes = flowStmt.columnInt64(10);
            const qint64 inSpeed = flowStmt.columnInt64(11);
            const qint64 outSpeed = flowStmt.columnInt64(12);

            QJsonObject f;
            f.insert("flowId", qint64(flowStmt.columnUInt64(0)));
            f.insert("inbound", flowStmt.columnBool(2));
            f.insert("proto", NetUtil::protocolName(quint8(flowStmt.columnInt(3))));
            f.insert("localPort", flowStmt.columnInt(4));
            f.insert("remotePort", flowStmt.columnInt(5));
            f.insert("remoteIp", NetFormatUtil::ipToText(remoteIp, isIPv6));
            f.insert("remoteHost", flowStmt.columnText(8));
            f.insert("inBytes", inBytes);
            f.insert("outBytes", outBytes);
            f.insert("inSpeed", inSpeed);
            f.insert("outSpeed", outSpeed);

            ProcAgg &agg = procs[pid];
            agg.pid = pid;
            agg.inSpeed += inSpeed;
            agg.outSpeed += outSpeed;
            agg.inBytes += inBytes;
            agg.outBytes += outBytes;
            agg.flows.append(f);

            totalIn += inSpeed;
            totalOut += outSpeed;
        }
    }

    for (auto it = procs.cbegin(); it != procs.cend(); ++it) {
        const ProcAgg &p = it.value();
        if (p.flows.isEmpty())
            continue;

        QString cmdline = p.cmdline;
        if (cmdline.isEmpty() && p.pid != 0) {
            cmdline = ProcessInfo(p.pid).commandLine();
        }

        QJsonObject po;
        po.insert("pid", qint64(p.pid));
        po.insert("parentPid", qint64(p.parentPid));
        po.insert("parentName", QFileInfo(p.parentPath).fileName());
        po.insert("parentPath", p.parentPath);
        po.insert("cmdline", cmdline);
        po.insert("appId", p.appId);
        po.insert("name", QFileInfo(p.path).fileName());
        po.insert("path", p.path);
        po.insert("inSpeed", p.inSpeed);
        po.insert("outSpeed", p.outSpeed);
        po.insert("inBytes", p.inBytes);
        po.insert("outBytes", p.outBytes);
        po.insert("flowCount", p.flows.size());
        po.insert("flows", p.flows);
        procArr.append(po);
    }

    r.insert("totalInSpeed", totalIn);
    r.insert("totalOutSpeed", totalOut);
    r.insert("procs", procArr);
    return r;
}

QJsonObject ZeroWallApiServer::handleConnectionsList(const QJsonObject &params) const
{
    QJsonObject r;
    QJsonArray items;

    auto *scm = safeIoC<StatConnManager>();
    SqliteDb *db = scm ? (scm->roSqliteDb() ? scm->roSqliteDb() : scm->sqliteDb()) : nullptr;
    if (!db) {
        r.insert("items", items);
        return r;
    }

    const QString search = params.value("search").toString().trimmed();
    const QString filter = params.value("filter").toString(QStringLiteral("all")).toLower();
    const int limit = qBound(1, params.value("limit").toInt(200), 500);

    QStringList where;
    QVariantList vars;
    if (filter == QLatin1String("blocked")) {
        where.append(QStringLiteral("t.blocked != 0"));
    } else if (filter == QLatin1String("allowed")) {
        where.append(QStringLiteral("t.blocked = 0"));
    } else if (filter == QLatin1String("alerted")) {
        where.append(QStringLiteral("t.alerted != 0"));
    }

    if (!search.isEmpty()) {
        const QString like = QLatin1Char('%') + search + QLatin1Char('%');
        where.append(QStringLiteral("(a.path LIKE ? OR a.name LIKE ? OR t.remote_host LIKE ?)"));
        vars << like << like << like;
    }

    const QString whereSql = where.isEmpty() ? QString()
                                             : (QStringLiteral(" WHERE ") + where.join(" AND "));
    const QString sql = QStringLiteral(
                                "SELECT t.conn_id, t.conn_time, t.process_id, t.reason,"
                                "  t.blocked, t.alerted, t.inbound, t.ip_proto,"
                                "  t.local_port, t.remote_port, t.remote_ip, t.remote_ip6,"
                                "  t.remote_host, a.path, a.name"
                                " FROM conn t"
                                " JOIN app a ON a.app_id = t.app_id")
            + whereSql + QStringLiteral(" ORDER BY t.conn_id DESC LIMIT ?;");
    vars << limit;

    SqliteStmt stmt;
    if (DbQuery(db).sql(sql).vars(vars).prepare(stmt)) {
        while (stmt.step() == SqliteStmt::StepRow) {
            const bool isV6 = NetDbUtil::columnIsIPv6(stmt, 10);
            const ip_addr_t remoteIp = NetDbUtil::columnIp(stmt, 10, 11, isV6);
            const QString path = stmt.columnText(13);
            const QString appName = stmt.columnText(14);
            const qint64 connTime = stmt.columnInt64(1);
            const quint8 reason = quint8(stmt.columnInt(3));

            QJsonObject o;
            o.insert("connId", stmt.columnInt64(0));
            o.insert("timeText",
                    QDateTime::fromSecsSinceEpoch(connTime).toString(QStringLiteral("MM-dd HH:mm:ss")));
            o.insert("pid", qint64(stmt.columnUInt(2)));
            o.insert("reason", ConnListModel::reasonText(FortConnReason(reason)));
            o.insert("blocked", stmt.columnBool(4));
            o.insert("alerted", stmt.columnBool(5));
            o.insert("inbound", stmt.columnBool(6));
            o.insert("proto", NetUtil::protocolName(quint8(stmt.columnInt(7))));
            o.insert("localPort", stmt.columnInt(8));
            o.insert("remotePort", stmt.columnInt(9));
            o.insert("remoteIp", NetFormatUtil::ipToText(remoteIp, isV6));
            o.insert("remoteHost", stmt.columnText(12));
            o.insert("path", path);
            o.insert("appName", appName.isEmpty() ? QFileInfo(path).fileName() : appName);
            items.append(o);
        }
    }

    r.insert("items", items);
    return r;
}

QJsonObject ZeroWallApiServer::handleConnectionsClear()
{
    auto *scm = safeIoC<StatConnManager>();
    if (scm) {
        scm->deleteConn(0);
    }
    QJsonObject r;
    r.insert("cleared", scm != nullptr);
    return r;
}

QJsonObject ZeroWallApiServer::handleStatsTopApps(const QJsonObject &params) const
{
    QJsonObject r;
    QJsonArray items;
    qint64 grandTotal = 0;

    const QString period = params.value("period").toString(QStringLiteral("today")).toLower();
    const int limit = qBound(1, params.value("limit").toInt(30), 100);

    auto *sm = safeIoC<StatManager>();
    SqliteDb *db = sm ? sm->sqliteDb() : nullptr;
    if (!db) {
        r.insert("period", period);
        r.insert("grandTotalBytes", 0);
        r.insert("items", items);
        return r;
    }

    const qint64 nowSec = DateUtil::getUnixTime();
    QString sql;
    QVariantList vars;
    if (period == QLatin1String("today")) {
        sql = QStringLiteral(
                "SELECT a.path, a.name, COALESCE(SUM(t.in_bytes), 0), COALESCE(SUM(t.out_bytes), 0)"
                " FROM traffic_app_day t"
                " JOIN app a ON a.app_id = t.app_id"
                " WHERE t.traf_time = ?"
                " GROUP BY a.app_id"
                " ORDER BY (SUM(t.in_bytes) + SUM(t.out_bytes)) DESC LIMIT ?;");
        vars << DateUtil::getUnixDay(nowSec) << limit;
    } else if (period == QLatin1String("month")) {
        auto *st = safeIoC<FortSettings>();
        const int monthStart = st ? st->iniOpt().monthStart() : 1;
        sql = QStringLiteral(
                "SELECT a.path, a.name, COALESCE(SUM(t.in_bytes), 0), COALESCE(SUM(t.out_bytes), 0)"
                " FROM traffic_app_month t"
                " JOIN app a ON a.app_id = t.app_id"
                " WHERE t.traf_time = ?"
                " GROUP BY a.app_id"
                " ORDER BY (SUM(t.in_bytes) + SUM(t.out_bytes)) DESC LIMIT ?;");
        vars << DateUtil::getUnixMonth(nowSec, monthStart) << limit;
    } else {
        sql = QStringLiteral(
                "SELECT a.path, a.name, COALESCE(t.in_bytes, 0), COALESCE(t.out_bytes, 0)"
                " FROM traffic_app t"
                " JOIN app a ON a.app_id = t.app_id"
                " ORDER BY (t.in_bytes + t.out_bytes) DESC LIMIT ?;");
        vars << limit;
    }

    SqliteStmt stmt;
    if (DbQuery(db).sql(sql).vars(vars).prepare(stmt)) {
        while (stmt.step() == SqliteStmt::StepRow) {
            const QString path = stmt.columnText(0);
            const QString name = stmt.columnText(1);
            const qint64 inB = stmt.columnInt64(2);
            const qint64 outB = stmt.columnInt64(3);
            const qint64 tot = inB + outB;
            if (tot <= 0)
                continue;
            grandTotal += tot;

            QJsonObject o;
            o.insert("path", path);
            o.insert("appName", name.isEmpty() ? QFileInfo(path).fileName() : name);
            o.insert("inBytes", inB);
            o.insert("outBytes", outB);
            o.insert("totalBytes", tot);
            items.append(o);
        }
    }

    r.insert("period", period);
    r.insert("grandTotalBytes", grandTotal);
    r.insert("items", items);
    return r;
}

QJsonObject ZeroWallApiServer::handleZonesList() const
{
    QJsonObject r;
    QJsonArray configured;

    auto *cm = safeIoC<ConfManager>();
    auto *st = safeIoC<FortSettings>();
    SqliteDb *db = cm ? cm->sqliteDb() : nullptr;

    const quint32 blockInetMask =
            cm ? cm->conf().addressListZones(FirewallConf::AddressListBlockInet) : 0;
    const quint32 dnsBlockMask = st ? st->iniOpt().dnsBlockZones() : 0;

    if (db) {
        SqliteStmt stmt;
        const char *sql = "SELECT zone_id, name, enabled, source_code, url,"
                          "  address_count, last_success"
                          " FROM zone ORDER BY zone_id;";
        if (DbQuery(db).sql(sql).prepare(stmt)) {
            while (stmt.step() == SqliteStmt::StepRow) {
                const int zoneId = stmt.columnInt(0);
                const quint32 bit = Zone::zoneBit(zoneId);
                QJsonObject z;
                z.insert("zoneId", zoneId);
                z.insert("name", stmt.columnText(1));
                z.insert("enabled", stmt.columnBool(2));
                z.insert("sourceCode", stmt.columnText(3));
                z.insert("url", stmt.columnText(4));
                z.insert("addressCount", stmt.columnInt(5));
                z.insert("lastSuccess", stmt.columnInt64(6));
                z.insert("globalBlock", ((blockInetMask | dnsBlockMask) & bit) != 0);
                configured.append(z);
            }
        }
    }

    r.insert("configured", configured);
    r.insert("catalog", loadZoneSourcesCatalog());
    return r;
}

QJsonObject ZeroWallApiServer::handleZonesSubscribe(const QJsonObject &params, QString &errorOut)
{
    auto *czm = safeIoC<ConfZoneManager>();
    auto *cm = safeIoC<ConfManager>();
    if (!czm || !cm) {
        errorOut = QStringLiteral("Zone manager unavailable");
        return {};
    }

    const QString sourceCode = params.value("sourceCode").toString().trimmed();
    QVariantMap src;
    if (!findZoneSourceByCode(sourceCode, src)) {
        errorOut = QStringLiteral("Unknown zone source: ") + sourceCode;
        return {};
    }

    Zone zone;
    zone.enabled = true;
    zone.zoneName = params.value("name").toString().trimmed();
    if (zone.zoneName.isEmpty()) {
        zone.zoneName = src.value("title").toString();
    }
    zone.sourceCode = sourceCode;
    zone.url = src.value("url").toString();
    zone.formData = src.value("formData").toString();

    if (!czm->addOrUpdateZone(zone)) {
        errorOut = QStringLiteral("Failed to add zone");
        return {};
    }

    const bool enableGlobalBlock = params.value("enableGlobalBlock").toBool(true);
    if (enableGlobalBlock && zone.zoneId > 0) {
        const quint32 bit = Zone::zoneBit(zone.zoneId);
        const QString zoneType = src.value("zoneType").toString();
        auto *st = safeIoC<FortSettings>();
        if (zoneType == QLatin1String("host") || zoneType == QLatin1String("hosts_file")) {
            if (st) {
                st->iniOpt().setDnsBlockZones(st->iniOpt().dnsBlockZones() | bit);
                cm->conf().setIniEdited();
                cm->saveConf(cm->conf(), st->iniOpt());
            }
        } else {
            const quint32 cur = cm->conf().addressListZones(FirewallConf::AddressListBlockInet);
            cm->conf().setAddressListZones(FirewallConf::AddressListBlockInet, cur | bit);
            cm->conf().setOptEdited();
            if (st) {
                cm->saveConf(cm->conf(), st->iniOpt());
            }
        }
    }

    if (auto *tm = safeIoC<TaskManager>()) {
        tm->runZonesTask(Zone::zoneBit(zone.zoneId));
    }

    QJsonObject r;
    r.insert("zoneId", zone.zoneId);
    r.insert("name", zone.zoneName);
    return r;
}

QJsonObject ZeroWallApiServer::handleZonesToggle(const QJsonObject &params, QString &errorOut)
{
    auto *czm = safeIoC<ConfZoneManager>();
    if (!czm) {
        errorOut = QStringLiteral("Zone manager unavailable");
        return {};
    }

    const int zoneId = params.value("zoneId").toInt(0);
    if (zoneId <= 0) {
        errorOut = QStringLiteral("Invalid zoneId");
        return {};
    }

    const bool enabled = params.value("enabled").toBool(true);
    if (!czm->updateZoneEnabled(quint8(zoneId), enabled)) {
        errorOut = QStringLiteral("Failed to update zone");
        return {};
    }

    QJsonObject r;
    r.insert("zoneId", zoneId);
    r.insert("enabled", enabled);
    return r;
}

QJsonObject ZeroWallApiServer::handleZonesDelete(const QJsonObject &params, QString &errorOut)
{
    auto *czm = safeIoC<ConfZoneManager>();
    if (!czm) {
        errorOut = QStringLiteral("Zone manager unavailable");
        return {};
    }

    const int zoneId = params.value("zoneId").toInt(0);
    if (zoneId <= 0) {
        errorOut = QStringLiteral("Invalid zoneId");
        return {};
    }

    if (!czm->deleteZone(quint8(zoneId))) {
        errorOut = QStringLiteral("Failed to delete zone");
        return {};
    }

    QJsonObject r;
    r.insert("deleted", true);
    return r;
}

QJsonObject ZeroWallApiServer::handleZonesUpdateAll()
{
    if (auto *tm = safeIoC<TaskManager>()) {
        tm->runTask(TaskInfo::ZoneDownloader);
    }

    QJsonObject r;
    r.insert("started", true);
    return r;
}

QJsonObject ZeroWallApiServer::handleSettingsGet() const
{
    QJsonObject r;
    auto *cm = safeIoC<ConfManager>();
    auto *st = safeIoC<FortSettings>();

    if (cm) {
        const FirewallConf &c = cm->conf();
        r.insert("bootFilter", c.bootFilter());
        r.insert("stealthMode", c.stealthMode());
        r.insert("filterLocalNet", c.filterLocalNet());
        r.insert("blockLanTraffic", c.blockLanTraffic());
    }

    if (st) {
        const IniOptions &ini = st->iniOpt();
        r.insert("smartRiskGuard", ini.progSmartRiskGuard());
        r.insert("trustAllValidSigned", ini.progTrustAllValidSigned());
        r.insert("trustMicrosoftSigned", ini.progTrustMicrosoftSigned());
        r.insert("trustSignedPublishers", ini.progTrustSignedPublishers());
        r.insert("winFirewallEnabled", ini.winFirewallEnabled());
    }

    r.insert("autoRunMode", int(StartupUtil::autoRunMode()));
    r.insert("isServiceInstalled", StartupUtil::isServiceInstalled());
    r.insert("isServiceRunning", StartupUtil::isServiceRunning());
    r.insert("isPortable", FortSettings::isPortable());
    r.insert("isHeadless", st ? st->isHeadless() : false);
    return r;
}

QJsonObject ZeroWallApiServer::handleSettingsSet(const QJsonObject &params, QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    auto *st = safeIoC<FortSettings>();
    if (!cm || !st) {
        errorOut = QStringLiteral("Settings unavailable");
        return {};
    }

    FirewallConf &c = cm->conf();
    IniOptions &ini = st->iniOpt();
    bool needSave = false;

    if (params.contains("bootFilter")) {
        c.setBootFilter(params.value("bootFilter").toBool());
        c.setOptEdited();
        needSave = true;
    }
    if (params.contains("stealthMode")) {
        c.setStealthMode(params.value("stealthMode").toBool());
        c.setOptEdited();
        needSave = true;
    }
    if (params.contains("filterLocalNet")) {
        c.setFilterLocalNet(params.value("filterLocalNet").toBool());
        c.setOptEdited();
        needSave = true;
    }
    if (params.contains("blockLanTraffic")) {
        c.setBlockLanTraffic(params.value("blockLanTraffic").toBool());
        c.setFlagsEdited(FirewallConf::FlagBlockTraffic);
        needSave = true;
    }
    if (params.contains("smartRiskGuard")) {
        ini.setProgSmartRiskGuard(params.value("smartRiskGuard").toBool());
        c.setIniEdited();
        needSave = true;
    }
    if (params.contains("trustAllValidSigned")) {
        ini.setProgTrustAllValidSigned(params.value("trustAllValidSigned").toBool());
        c.setIniEdited();
        needSave = true;
    }
    if (params.contains("trustMicrosoftSigned")) {
        ini.setProgTrustMicrosoftSigned(params.value("trustMicrosoftSigned").toBool());
        c.setIniEdited();
        needSave = true;
    }
    if (params.contains("trustSignedPublishers")) {
        ini.setProgTrustSignedPublishers(params.value("trustSignedPublishers").toBool());
        c.setIniEdited();
        needSave = true;
    }
    if (params.contains("winFirewallEnabled")) {
        ini.setWinFirewallEnabled(params.value("winFirewallEnabled").toBool());
        c.setIniEdited();
        needSave = true;
    }

    if (params.contains("autoRunMode")) {
        StartupUtil::setAutoRunMode(params.value("autoRunMode").toInt(0));
    }

    if (needSave && !cm->saveConf(c, ini)) {
        errorOut = QStringLiteral("Failed to save settings");
        return {};
    }

    return handleSettingsGet();
}

QJsonObject ZeroWallApiServer::handleBackendShutdown(QString &errorOut)
{
    auto *st = safeIoC<FortSettings>();
    if (!st || st->isService()) {
        errorOut = QStringLiteral("Shutdown RPC is only permitted for portable/headless backend");
        return {};
    }

    QTimer::singleShot(50, QCoreApplication::instance(), &QCoreApplication::quit);

    QJsonObject r;
    r.insert("shuttingDown", true);
    return r;
}
