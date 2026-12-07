#include "zerowallapiserver.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLibrary>
#include <QLocalServer>
#include <QLocalSocket>
#include <QLoggingCategory>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>

#include <cstring>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <common/processhardening.h>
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
#include <dns/dnsmanager.h>
#include <driver/drivermanager.h>
#include <engine/domain/domainfiltermanager.h>
#include <engine/network/networkprofilemanager.h>
#include <engine/network/portservicemanager.h>
#include <engine/security/securitymanager.h>
#include <engine/security/updatesignature.h>
#include <engine/security/virustotalmanager.h>
#include <engine/telemetry/iphelpersnapshot.h>
#include <engine/update/appupdatemanager.h>
#include <platform/icodesignverifier.h>
#include <platform/ifirewallengine.h>
#include <platform/platformfactory.h>
#include <engine/wfp/wfprulecompiler.h>
#include <engine/whitelist/whitelistmanager.h>
#include <fortglobal.h>
#include <fortsettings.h>
#include <manager/servicemanager.h>
#include <model/connlistmodel.h>
#include <stat/statconnmanager.h>
#include <stat/statmanager.h>
#include <task/taskinfo.h>
#include <task/taskinfozonedownloader.h>
#include <task/taskmanager.h>
#include <util/codesignutil.h>
#include <util/dateutil.h>
#include <util/json/jsonutil.h>
#include <util/net/iprange.h>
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
        const CodeSignInfo sig = PlatformFactory::codeSignVerifier()->verifyFile(originPath);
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
        item.insert("riskLevel", m.value("riskLevel", QStringLiteral("moderate")).toString());
        item.insert("warning", m.value("warning").toString());
        item.insert("warningZh", m.value("warningZh").toString());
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

    m_watchdogTimer.setInterval(15000);
    connect(&m_watchdogTimer, &QTimer::timeout, this, &ZeroWallApiServer::onWatchdogTick);

    m_pauseTimer.setSingleShot(true);
    connect(&m_pauseTimer, &QTimer::timeout, this, [this] {
        m_pauseEndEpoch = 0;
        if (auto *cm = safeIoC<ConfManager>()) {
            cm->conf().setFilterEnabled(true);
            cm->conf().setFlagsEdited(FirewallConf::FlagFilterEnabled);
            cm->saveFlags();
        }
        onStatusChanged();
    });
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
    if (auto *um = safeIoC<AppUpdateManager>()) {
        connect(um, &AppUpdateManager::statusChanged, this, [this] {
            if (!m_clients.isEmpty()) {
                broadcastEvent(QStringLiteral("updateStatus"), handleUpdateStatus());
            }
        });
    }
    if (auto *dfm = safeIoC<DomainFilterManager>()) {
        connect(dfm, &DomainFilterManager::presetsUpdated, this, [this] {
            if (!m_clients.isEmpty()) {
                broadcastEvent(QStringLiteral("domainPresetsUpdated"), handleDomainsPresets());
            }
        });
    }
    if (auto *tm = safeIoC<TaskManager>()) {
        connect(tm, &TaskManager::zonesDownloaded, this, [this](const QStringList &zoneNames) {
            if (!m_clients.isEmpty()) {
                QJsonObject payload = handleZonesList();
                payload.insert("updatedNames", QJsonArray::fromStringList(zoneNames));
                broadcastEvent(QStringLiteral("zonesUpdated"), payload);
            }
        });
    }
    if (auto *czm = safeIoC<ConfZoneManager>()) {
        connect(czm, &ConfZoneManager::zoneUpdated, this, [this] {
            if (!m_clients.isEmpty()) {
                broadcastEvent(QStringLiteral("zonesUpdated"), handleZonesList());
            }
        });
    }
    if (auto *sm = safeIoC<SecurityManager>()) {
        connect(sm, &SecurityManager::securityStateChanged, this, [this] {
            if (!m_clients.isEmpty()) {
                broadcastEvent(QStringLiteral("securityStatus"), handleSecurityStatus());
            }
        });
        connect(sm, &SecurityManager::securityAlert, this,
                [this](const QString &category, const QString &detail) {
                    if (!m_clients.isEmpty()) {
                        QJsonObject ev;
                        ev.insert("category", category);
                        ev.insert("detail", detail);
                        ev.insert("timestamp", double(DateUtil::getUnixTime()));
                        broadcastEvent(QStringLiteral("securityAlert"), ev);
                    }
                });
        if (auto *cm = safeIoC<ConfManager>()) {
            connect(cm, &ConfManager::confChanged, sm, [sm] { sm->updateConfigSeal(); });
        }
        if (auto *dfm = safeIoC<DomainFilterManager>()) {
            connect(dfm, &DomainFilterManager::rulesChanged, sm, [sm] { sm->updateConfigSeal(); });
        }
        if (auto *npm = safeIoC<NetworkProfileManager>()) {
            connect(npm, &NetworkProfileManager::policyChanged, sm,
                    [sm] { sm->updateConfigSeal(); });
        }
        if (auto *psm = safeIoC<PortServiceManager>()) {
            connect(psm, &PortServiceManager::rulesChanged, sm, [sm] { sm->updateConfigSeal(); });
        }
    }
    if (auto *npm = safeIoC<NetworkProfileManager>()) {
        connect(npm, &NetworkProfileManager::networkStateChanged, this, [this] {
            if (!m_clients.isEmpty()) {
                broadcastEvent(QStringLiteral("networkStatus"), handleNetworkStatus());
            }
            onStatusChanged();
        });
    }
    if (auto *psm = safeIoC<PortServiceManager>()) {
        connect(psm, &PortServiceManager::rulesChanged, this, [this] {
            if (!m_clients.isEmpty()) {
                broadcastEvent(QStringLiteral("portsChanged"), handlePortsList());
            }
            onStatusChanged();
        });
    }
    if (auto *vtm = safeIoC<VirusTotalManager>()) {
        connect(vtm, &VirusTotalManager::reportReady, this, [this](const VirusTotalReport &rep) {
            if (m_clients.isEmpty())
                return;
            QJsonObject o;
            o.insert("targetType", rep.targetType);
            o.insert("target", rep.target);
            o.insert("sha256", rep.sha256);
            o.insert("webUrl", rep.webUrl);
            o.insert("status", rep.status);
            o.insert("malicious", rep.malicious);
            o.insert("suspicious", rep.suspicious);
            o.insert("harmless", rep.harmless);
            o.insert("undetected", rep.undetected);
            o.insert("totalEngines", rep.totalEngines);
            o.insert("threatLabel", rep.threatLabel);
            o.insert("meaningfulName", rep.meaningfulName);
            o.insert("flaggedEngines", QJsonArray::fromStringList(rep.flaggedEngines));
            o.insert("lastAnalysisDate", double(rep.lastAnalysisDate));
            o.insert("error", rep.error);
            broadcastEvent(QStringLiteral("vtReportReady"), o);
        });
    }
}

bool ZeroWallApiServer::listen(const QString &serverName)
{
    if (m_server) {
        return m_server->isListening();
    }

    const QString name = serverName.isEmpty() ? defaultServerName() : serverName;
    QLocalServer::removeServer(name);

    // Pre-compute trusted sibling executable SHA-256 digests for zero-trust peer verification
    const std::wstring selfPath = ZeroWallSecurity::currentExecutablePath();
    if (!selfPath.empty()) {
        const std::string selfHex = ZeroWallSecurity::computeFileSha256Hex(selfPath);
        m_expectedSelfSha256 = QString::fromLatin1(selfHex.data(), int(selfHex.size()));
    }
    const std::wstring selfDir = ZeroWallSecurity::currentExecutableDir();
    if (!selfDir.empty()) {
        const std::string uiHex =
                ZeroWallSecurity::computeFileSha256Hex(selfDir + L"\\ZeroWallUI.exe");
        m_expectedUiSha256 = QString::fromLatin1(uiHex.data(), int(uiHex.size()));
    }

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
    m_watchdogTimer.start();

    qCInfo(LC) << "ZeroWall Zero-Trust JSON-RPC API listening on:" << m_server->fullServerName();
    return true;
}

void ZeroWallApiServer::wipeClientState(ClientState &state)
{
    ZeroWallSecurity::secureZeroString(state.sessionKey);
    ZeroWallSecurity::secureZeroString(state.serverNonce);
    ZeroWallSecurity::secureZeroString(state.sessionId);
    state.unlockedSessionToken.fill(QLatin1Char('\0'));
    state.unlockedSessionToken.clear();
    state.authenticated = false;
}

void ZeroWallApiServer::clearAllClientUnlockTokens(QLocalSocket *exceptSocket)
{
    for (auto it = m_clients.begin(); it != m_clients.end(); ++it) {
        if (it.key() == exceptSocket)
            continue;
        it.value().unlockedSessionToken.fill(QLatin1Char('\0'));
        it.value().unlockedSessionToken.clear();
    }
}

void ZeroWallApiServer::close()
{
    m_trafficTimer.stop();
    m_watchdogTimer.stop();

    for (auto it = m_clients.begin(); it != m_clients.end(); ++it) {
        wipeClientState(it.value());
    }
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

        // Zero-Trust Peer Verification BEFORE reading a single byte:
        // verifies local PID (implicitly blocks remote SMB), integrity >= Medium,
        // same installation directory, and trusted ZeroWallUI.exe / ZeroWall.exe SHA-256.
        HANDLE pipeHandle = reinterpret_cast<HANDLE>(socket->socketDescriptor());
        ZeroWallSecurity::PeerProcessInfo peerInfo = {};
        const bool peerOk = ZeroWallSecurity::verifyNamedPipePeerProcess(pipeHandle,
                /*isServerSide=*/true, /*strictSameDir=*/m_strictPeerAuth,
                /*requireSystemServer=*/false, /*expectedSha256=*/{}, peerInfo);

        std::string peerHex;
        bool hashOk = peerOk;
        if (hashOk) {
            peerHex = ZeroWallSecurity::computeFileSha256Hex(peerInfo.imagePath);
            if (peerHex.size() != 64) {
                hashOk = false;
                peerInfo.rejectReason = "Failed to compute client executable SHA-256";
            }
        }
        if (hashOk && m_strictPeerAuth) {
            if (m_expectedUiSha256.isEmpty()) {
                const std::wstring selfDir = ZeroWallSecurity::currentExecutableDir();
                if (!selfDir.empty()) {
                    const std::string uiHex =
                            ZeroWallSecurity::computeFileSha256Hex(selfDir + L"\\ZeroWallUI.exe");
                    m_expectedUiSha256 = QString::fromLatin1(uiHex.data(), int(uiHex.size()));
                }
            }
            const QString peerSha = QString::fromLatin1(peerHex.data(), int(peerHex.size()));
            const bool matchesUi = !m_expectedUiSha256.isEmpty() && peerSha == m_expectedUiSha256;
            const bool matchesSelf =
                    !m_expectedSelfSha256.isEmpty() && peerSha == m_expectedSelfSha256;
            if (!matchesUi && !matchesSelf) {
                hashOk = false;
                peerInfo.rejectReason =
                        "Client executable SHA-256 does not match trusted ZeroWall binaries";
            }
        }

        if (!hashOk) {
            const QString actor = QStringLiteral("PID %1 (%2)")
                                          .arg(peerInfo.pid)
                                          .arg(QString::fromStdWString(peerInfo.imagePath));
            const QString reason = QString::fromStdString(peerInfo.rejectReason);
            qCWarning(LC) << "Rejected unauthorized IPC client:" << actor << "-" << reason;
            if (auto *sm = safeIoC<SecurityManager>()) {
                sm->noteIpcBlockedAttempt(actor, reason);
            }
            socket->abort();
            socket->deleteLater();
            continue;
        }

        ClientState st;
        st.peerPid = peerInfo.pid;
        st.peerImage = QString::fromStdWString(peerInfo.imagePath);
        st.peerSha256 = peerHex;
        st.lastRefillMs = QDateTime::currentMSecsSinceEpoch();
        st.sessionId = ZeroWallSecurity::randomHexBytes(16);
        st.serverNonce = ZeroWallSecurity::randomHexBytes(32);
        if (st.sessionId.size() != 32 || st.serverNonce.size() != 64) {
            socket->abort();
            socket->deleteLater();
            continue;
        }

        QJsonObject challenge;
        challenge.insert("type", QStringLiteral("auth.challenge"));
        challenge.insert("proto", 3);
        challenge.insert("cipher", QStringLiteral("HMAC-SHA384"));
        challenge.insert("sessionId",
                QString::fromLatin1(st.sessionId.data(), int(st.sessionId.size())));
        challenge.insert("serverNonce",
                QString::fromLatin1(st.serverNonce.data(), int(st.serverNonce.size())));

        m_clients.insert(socket, std::move(st));

        connect(socket, &QLocalSocket::readyRead, this, &ZeroWallApiServer::onClientReadyRead);
        connect(socket, &QLocalSocket::disconnected, this,
                &ZeroWallApiServer::onClientDisconnected);

        sendRawJson(socket, challenge);

        // Require cryptographic handshake completion within 5 seconds
        QTimer::singleShot(5000, this, [this, socket]() {
            auto it = m_clients.find(socket);
            if (it == m_clients.end() || it.value().authenticated)
                return;
            const QString actor = QStringLiteral("PID %1 (%2)")
                                          .arg(it.value().peerPid)
                                          .arg(it.value().peerImage);
            qCWarning(LC) << "IPC handshake timeout:" << actor;
            if (auto *sm = safeIoC<SecurityManager>()) {
                sm->noteIpcBlockedAttempt(actor, QStringLiteral("IPC handshake timed out"));
            }
            socket->abort();
        });

        if (!m_trafficTimer.isActive()) {
            m_trafficTimer.start();
        }
    }
}

bool ZeroWallApiServer::consumeRateToken(ClientState &state)
{
    constexpr double MaxTokens = 120.0;
    constexpr double RefillPerSec = 60.0;

    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    if (state.lastRefillMs > 0 && nowMs > state.lastRefillMs) {
        const double elapsedSec = double(nowMs - state.lastRefillMs) / 1000.0;
        state.tokens = qMin(MaxTokens, state.tokens + elapsedSec * RefillPerSec);
    }
    state.lastRefillMs = nowMs;
    if (state.tokens < 1.0)
        return false;
    state.tokens -= 1.0;
    return true;
}

bool ZeroWallApiServer::methodRequiresUnlock(const QString &method)
{
    static const QSet<QString> protectedMethods = {
        QStringLiteral("filter.setEnabled"),
        QStringLiteral("filter.pause"),
        QStringLiteral("filter.setMode"),
        QStringLiteral("filter.setBlockTraffic"),
        QStringLiteral("apps.update"),
        QStringLiteral("apps.setAction"),
        QStringLiteral("apps.addPath"),
        QStringLiteral("apps.delete"),
        QStringLiteral("apps.clearAlerts"),
        QStringLiteral("whitelist.import"),
        QStringLiteral("connections.clear"),
        QStringLiteral("zones.subscribe"),
        QStringLiteral("zones.toggle"),
        QStringLiteral("zones.delete"),
        QStringLiteral("zones.updateAll"),
        QStringLiteral("zones.disableAll"),
        QStringLiteral("netguard.addAllowIp"),
        QStringLiteral("netguard.removeAllowIp"),
        QStringLiteral("domains.upsert"),
        QStringLiteral("domains.toggle"),
        QStringLiteral("domains.delete"),
        QStringLiteral("domains.applyPreset"),
        QStringLiteral("domains.removePreset"),
        QStringLiteral("domains.setPresetInterval"),
        QStringLiteral("domains.updatePresets"),
        QStringLiteral("update.download"),
        QStringLiteral("update.install"),
        QStringLiteral("update.setInterval"),
        QStringLiteral("diagnostics.cleanNrpt"),
        QStringLiteral("settings.set"),
        QStringLiteral("security.setTamperProtection"),
        QStringLiteral("security.setLockTimeout"),
        QStringLiteral("security.reseal"),
        QStringLiteral("vt.setApiKey"),
        QStringLiteral("network.setProfile"),
        QStringLiteral("network.setPolicy"),
        QStringLiteral("network.addTrustedSubnet"),
        QStringLiteral("network.removeTrustedSubnet"),
        QStringLiteral("ports.upsert"),
        QStringLiteral("ports.toggle"),
        QStringLiteral("ports.delete"),
        QStringLiteral("ports.setNoiseFilter"),
        QStringLiteral("config.import"),
        QStringLiteral("backend.shutdown"),
    };
    return protectedMethods.contains(method);
}

void ZeroWallApiServer::onWatchdogTick()
{
    auto *sm = safeIoC<SecurityManager>();
    if (sm && !sm->isTamperProtectionEnabled())
        return;

    if (auto *dm = safeIoC<DriverManager>()) {
        if (IFirewallEngine *fw = dm->firewallEngine()) {
            fw->verifyIntegrityAndHeal();
        }
    }
}

void ZeroWallApiServer::onClientReadyRead()
{
    auto *socket = qobject_cast<QLocalSocket *>(sender());
    if (!socket || !m_clients.contains(socket))
        return;

    ClientState &state = m_clients[socket];
    state.buffer.append(socket->readAll());

    if (state.buffer.size() > MaxLineBytes) {
        state.buffer.clear();
        if (state.authenticated) {
            sendSignedJson(socket, state, makeError(QJsonValue(), QStringLiteral("Request too large")));
        } else {
            socket->abort();
        }
        return;
    }

    int nlPos = -1;
    while ((nlPos = state.buffer.indexOf('\n')) >= 0) {
        const QByteArray line = state.buffer.left(nlPos).trimmed();
        state.buffer.remove(0, nlPos + 1);
        if (!line.isEmpty()) {
            if (!consumeRateToken(state)) {
                if (state.authenticated) {
                    sendSignedJson(socket, state,
                            makeError(QJsonValue(), QStringLiteral("Rate limit exceeded")));
                } else {
                    socket->abort();
                    return;
                }
                continue;
            }
            processLine(socket, line);
            if (!m_clients.contains(socket) || socket->state() != QLocalSocket::ConnectedState) {
                return;
            }
        }
    }
}

void ZeroWallApiServer::onClientDisconnected()
{
    auto *socket = qobject_cast<QLocalSocket *>(sender());
    if (!socket)
        return;

    auto it = m_clients.find(socket);
    if (it != m_clients.end()) {
        // If this socket owned the active master-password unlock session, re-lock immediately
        if (!it.value().unlockedSessionToken.isEmpty()) {
            if (auto *sm = safeIoC<SecurityManager>()) {
                if (sm->isPasswordEnabled()
                        && sm->isSessionTokenValid(it.value().unlockedSessionToken)) {
                    sm->lockNow();
                }
            }
        }
        wipeClientState(it.value());
        m_clients.erase(it);
    }
    socket->deleteLater();

    if (m_clients.isEmpty()) {
        m_trafficTimer.stop();
    }
}

void ZeroWallApiServer::processHandshake(
        QLocalSocket *socket, ClientState &state, const QJsonObject &obj)
{
    const auto rejectHandshake = [&](const QString &reason) {
        const QString actor = QStringLiteral("PID %1 (%2)").arg(state.peerPid).arg(state.peerImage);
        qCWarning(LC) << "Rejected IPC handshake:" << actor << "-" << reason;
        if (auto *sm = safeIoC<SecurityManager>()) {
            sm->noteIpcBlockedAttempt(actor, reason);
        }
        QJsonObject fail;
        fail.insert("type", QStringLiteral("auth.fail"));
        fail.insert("error", reason);
        sendRawJson(socket, fail);
        socket->abort();
    };

    if (obj.value("type").toString() != QLatin1String("auth.handshake")) {
        rejectHandshake(QStringLiteral("Unauthenticated IPC message before handshake"));
        return;
    }

    const std::string sid = obj.value("sessionId").toString().toStdString();
    const std::string clientNonce = obj.value("clientNonce").toString().toStdString();
    const std::string proof = obj.value("proof").toString().toStdString();
    if (!ZeroWallSecurity::constantTimeEquals(sid, state.sessionId) || clientNonce.size() != 64
            || proof.size() != ZeroWallSecurity::IpcMacHexLen) {
        rejectHandshake(QStringLiteral("Malformed IPC handshake parameters"));
        return;
    }

    std::string sessionKey = ZeroWallSecurity::deriveIpcSessionKey(state.serverNonce, clientNonce,
            static_cast<uint32_t>(GetCurrentProcessId()), state.peerPid,
            m_expectedSelfSha256.toStdString(), state.peerSha256);
    if (sessionKey.size() != ZeroWallSecurity::IpcSessionKeyBytes) {
        rejectHandshake(QStringLiteral("Failed to derive IPC session key"));
        return;
    }

    const std::string expectedProof = ZeroWallSecurity::computeIpcHandshakeProof(
            sessionKey, "C2S_AUTH", state.sessionId, state.serverNonce, clientNonce);
    if (!ZeroWallSecurity::constantTimeEquals(proof, expectedProof)) {
        ZeroWallSecurity::secureZeroString(sessionKey);
        rejectHandshake(QStringLiteral("IPC handshake HMAC proof mismatch (possible spoofing)"));
        return;
    }

    const std::string serverProof = ZeroWallSecurity::computeIpcHandshakeProof(
            sessionKey, "S2C_AUTH", state.sessionId, clientNonce, state.serverNonce);
    state.sessionKey = std::move(sessionKey);
    state.authenticated = true;
    state.lastClientSeq = 0;
    state.nextServerSeq = 1;

    QJsonObject okObj;
    okObj.insert("type", QStringLiteral("auth.ok"));
    okObj.insert("proto", 3);
    okObj.insert("cipher", QStringLiteral("HMAC-SHA384"));
    okObj.insert("sessionId",
            QString::fromLatin1(state.sessionId.data(), int(state.sessionId.size())));
    okObj.insert("serverProof",
            QString::fromLatin1(serverProof.data(), int(serverProof.size())));
    sendRawJson(socket, okObj);
}

void ZeroWallApiServer::processLine(QLocalSocket *socket, const QByteArray &line)
{
    auto it = m_clients.find(socket);
    if (it == m_clients.end())
        return;
    ClientState &state = it.value();

    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(line, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        if (!state.authenticated) {
            socket->abort();
            return;
        }
        sendSignedJson(socket, state, makeError(QJsonValue(), QStringLiteral("Invalid JSON request")));
        return;
    }

    const QJsonObject obj = doc.object();
    if (!state.authenticated) {
        processHandshake(socket, state, obj);
        return;
    }

    // Authenticated channel: verify strict monotonic seq (anti-replay) + HMAC-SHA384 (anti-tamper)
    const QJsonValue seqVal = obj.value("seq");
    const QJsonValue payloadVal = obj.value("payload");
    const QJsonValue macVal = obj.value("mac");
    const double seqDouble = seqVal.toDouble(-1.0);
    const bool validSeq = seqVal.isDouble() && seqDouble >= 1.0 && seqDouble <= 9007199254740991.0
            && double(quint64(seqDouble)) == seqDouble;
    const quint64 seq = validSeq ? quint64(seqDouble) : 0;
    const QByteArray payloadUtf8 = payloadVal.isString() ? payloadVal.toString().toUtf8() : QByteArray();
    const std::string receivedMac = macVal.isString() ? macVal.toString().toStdString() : std::string();

    if (!validSeq || seq <= state.lastClientSeq || payloadUtf8.isEmpty()
            || receivedMac.size() != ZeroWallSecurity::IpcMacHexLen) {
        const QString actor = QStringLiteral("PID %1 (%2)").arg(state.peerPid).arg(state.peerImage);
        const QString reason = (!validSeq || seq <= state.lastClientSeq)
                ? QStringLiteral("IPC replay/out-of-order sequence detected (seq=%1, last=%2)")
                          .arg(seq)
                          .arg(state.lastClientSeq)
                : QStringLiteral("Unsigned or malformed IPC envelope rejected");
        qCWarning(LC) << "IPC integrity violation:" << actor << "-" << reason;
        if (auto *sm = safeIoC<SecurityManager>()) {
            sm->noteIpcBlockedAttempt(actor, reason);
        }
        socket->abort();
        return;
    }

    const std::string expectedMac = ZeroWallSecurity::computeIpcFrameMac(state.sessionKey, "C2S",
            seq, std::string(payloadUtf8.constData(), size_t(payloadUtf8.size())));
    if (!ZeroWallSecurity::constantTimeEquals(receivedMac, expectedMac)) {
        const QString actor = QStringLiteral("PID %1 (%2)").arg(state.peerPid).arg(state.peerImage);
        const QString reason =
                QStringLiteral("IPC message HMAC-SHA384 mismatch (tampering detected at seq=%1)")
                        .arg(seq);
        qCWarning(LC) << "IPC tamper violation:" << actor << "-" << reason;
        if (auto *sm = safeIoC<SecurityManager>()) {
            sm->noteIpcBlockedAttempt(actor, reason);
        }
        socket->abort();
        return;
    }

    state.lastClientSeq = seq;

    QJsonParseError innerErr;
    const QJsonDocument innerDoc = QJsonDocument::fromJson(payloadUtf8, &innerErr);
    if (innerErr.error != QJsonParseError::NoError || !innerDoc.isObject()) {
        sendSignedJson(
                socket, state, makeError(QJsonValue(), QStringLiteral("Invalid inner JSON request")));
        return;
    }

    const QJsonObject resp = dispatchRequestInternal(innerDoc.object(), &state);
    sendSignedJson(socket, state, resp);
}

void ZeroWallApiServer::sendRawJson(QLocalSocket *socket, const QJsonObject &obj)
{
    if (!socket || socket->state() != QLocalSocket::ConnectedState)
        return;

    QByteArray payload = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    payload.append('\n');
    socket->write(payload);
    socket->flush();
}

void ZeroWallApiServer::sendSignedJson(
        QLocalSocket *socket, ClientState &state, const QJsonObject &obj)
{
    if (!socket || socket->state() != QLocalSocket::ConnectedState || !state.authenticated
            || state.sessionKey.size() != ZeroWallSecurity::IpcSessionKeyBytes) {
        return;
    }

    const QByteArray payloadUtf8 = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    const quint64 seq = state.nextServerSeq++;
    const std::string mac = ZeroWallSecurity::computeIpcFrameMac(state.sessionKey, "S2C", seq,
            std::string(payloadUtf8.constData(), size_t(payloadUtf8.size())));
    if (mac.size() != ZeroWallSecurity::IpcMacHexLen)
        return;

    QJsonObject env;
    env.insert("seq", double(seq));
    env.insert("payload", QString::fromUtf8(payloadUtf8));
    env.insert("mac", QString::fromLatin1(mac.data(), int(mac.size())));
    sendRawJson(socket, env);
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
        auto it = m_clients.find(socket);
        if (it != m_clients.end() && it.value().authenticated) {
            sendSignedJson(socket, it.value(), msg);
        }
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
    return dispatchRequestInternal(request, nullptr);
}

QJsonObject ZeroWallApiServer::dispatchRequestInternal(
        const QJsonObject &request, ClientState *client)
{
    const QJsonValue id = request.value("id");
    const QString method = request.value("method").toString().trimmed();
    if (method.isEmpty()) {
        return makeError(id, QStringLiteral("Missing method"));
    }

    const QJsonObject params = request.value("params").toObject();
    const QString authToken = request.value("authToken").toString();
    QString errorOut;
    const QJsonObject result = dispatchMethod(method, params, authToken, client, errorOut);
    if (!errorOut.isEmpty()) {
        return makeError(id, errorOut);
    }
    return makeOk(id, result);
}

QJsonObject ZeroWallApiServer::dispatchMethod(const QString &method, const QJsonObject &params,
        const QString &authToken, ClientState *client, QString &errorOut)
{
    if (methodRequiresUnlock(method)) {
        if (auto *sm = safeIoC<SecurityManager>()) {
            if (sm->isPasswordEnabled()) {
                if (sm->isLocked()) {
                    errorOut = QStringLiteral(
                            "Security lock active: please unlock with master password first");
                    return {};
                }
                if (client) {
                    const bool boundValid = !client->unlockedSessionToken.isEmpty()
                            && sm->isSessionTokenValid(client->unlockedSessionToken)
                            && SecurityManager::constantTimeEquals(
                                    authToken.toUtf8(), client->unlockedSessionToken.toUtf8());
                    if (!boundValid) {
                        errorOut = QStringLiteral(
                                "Security lock active: session token missing or not bound to this connection");
                        return {};
                    }
                } else if (!sm->isSessionTokenValid(authToken)) {
                    errorOut = QStringLiteral(
                            "Security lock active: valid session token required");
                    return {};
                }
            }
        }
    }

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
    if (method == QLatin1String("filter.pause"))
        return handleFilterPause(params, errorOut);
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
    if (method == QLatin1String("zones.disableAll"))
        return handleZonesDisableAll(errorOut);
    if (method == QLatin1String("netguard.allowList"))
        return handleNetGuardAllowList();
    if (method == QLatin1String("netguard.addAllowIp"))
        return handleNetGuardAddAllowIp(params, errorOut);
    if (method == QLatin1String("netguard.removeAllowIp"))
        return handleNetGuardRemoveAllowIp(params, errorOut);
    if (method == QLatin1String("domains.list"))
        return handleDomainsList();
    if (method == QLatin1String("domains.upsert"))
        return handleDomainsUpsert(params, errorOut);
    if (method == QLatin1String("domains.toggle"))
        return handleDomainsToggle(params, errorOut);
    if (method == QLatin1String("domains.delete"))
        return handleDomainsDelete(params, errorOut);
    if (method == QLatin1String("domains.presets"))
        return handleDomainsPresets();
    if (method == QLatin1String("domains.applyPreset"))
        return handleDomainsApplyPreset(params, errorOut);
    if (method == QLatin1String("domains.removePreset"))
        return handleDomainsRemovePreset(params, errorOut);
    if (method == QLatin1String("domains.setPresetInterval"))
        return handleDomainsSetPresetInterval(params, errorOut);
    if (method == QLatin1String("domains.updatePresets"))
        return handleDomainsUpdatePresets();
    if (method == QLatin1String("update.status"))
        return handleUpdateStatus();
    if (method == QLatin1String("update.check"))
        return handleUpdateCheck();
    if (method == QLatin1String("update.download"))
        return handleUpdateDownload(errorOut);
    if (method == QLatin1String("update.install"))
        return handleUpdateInstall(params, errorOut);
    if (method == QLatin1String("update.setInterval"))
        return handleUpdateSetInterval(params, errorOut);
    if (method == QLatin1String("diagnostics.checkWebsite"))
        return handleDiagnosticsCheckWebsite(params, errorOut);
    if (method == QLatin1String("diagnostics.cleanNrpt"))
        return handleDiagnosticsCleanNrpt();
    if (method == QLatin1String("settings.get"))
        return handleSettingsGet();
    if (method == QLatin1String("settings.set"))
        return handleSettingsSet(params, errorOut);
    if (method == QLatin1String("backend.shutdown"))
        return handleBackendShutdown(errorOut);
    if (method == QLatin1String("security.status"))
        return handleSecurityStatus(client);
    if (method == QLatin1String("security.setTamperProtection"))
        return handleSecuritySetTamperProtection(params, errorOut);
    if (method == QLatin1String("security.setPassword"))
        return handleSecuritySetPassword(params, client, errorOut);
    if (method == QLatin1String("security.unlock"))
        return handleSecurityUnlock(params, client, errorOut);
    if (method == QLatin1String("security.lock"))
        return handleSecurityLock();
    if (method == QLatin1String("security.setLockTimeout"))
        return handleSecuritySetLockTimeout(params, errorOut);
    if (method == QLatin1String("security.auditList"))
        return handleSecurityAuditList(params);
    if (method == QLatin1String("security.verifySeal"))
        return handleSecurityVerifySeal();
    if (method == QLatin1String("security.reseal"))
        return handleSecurityReseal();
    if (method == QLatin1String("vt.status"))
        return handleVtStatus();
    if (method == QLatin1String("vt.setApiKey"))
        return handleVtSetApiKey(params, errorOut);
    if (method == QLatin1String("vt.lookupFile"))
        return handleVtLookupFile(params, errorOut);
    if (method == QLatin1String("vt.lookupIp"))
        return handleVtLookupIp(params, errorOut);
    if (method == QLatin1String("network.status"))
        return handleNetworkStatus();
    if (method == QLatin1String("network.refresh"))
        return handleNetworkRefresh();
    if (method == QLatin1String("network.setProfile"))
        return handleNetworkSetProfile(params, errorOut);
    if (method == QLatin1String("network.setPolicy"))
        return handleNetworkSetPolicy(params, errorOut);
    if (method == QLatin1String("network.addTrustedSubnet"))
        return handleNetworkAddTrustedSubnet(params, errorOut);
    if (method == QLatin1String("network.removeTrustedSubnet"))
        return handleNetworkRemoveTrustedSubnet(params, errorOut);
    if (method == QLatin1String("ports.list"))
        return handlePortsList();
    if (method == QLatin1String("ports.upsert"))
        return handlePortsUpsert(params, errorOut);
    if (method == QLatin1String("ports.toggle"))
        return handlePortsToggle(params, errorOut);
    if (method == QLatin1String("ports.delete"))
        return handlePortsDelete(params, errorOut);
    if (method == QLatin1String("ports.listening"))
        return handlePortsListening();
    if (method == QLatin1String("ports.setNoiseFilter"))
        return handlePortsSetNoiseFilter(params, errorOut);
    if (method == QLatin1String("config.export"))
        return handleConfigExport();
    if (method == QLatin1String("config.import"))
        return handleConfigImport(params, errorOut);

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

    const PlatformCapabilities caps = PlatformFactory::capabilities();
    QJsonObject plat;
    plat.insert("os", caps.osName);
    plat.insert("firewallEngine", caps.firewallEngineName);
    plat.insert("telemetryBackend", caps.telemetryBackendName);
    plat.insert("codeSignBackend", caps.codeSignBackendName);
    plat.insert("ipcTransport", caps.ipcTransportName);
    plat.insert("serviceHost", caps.serviceHostName);
    plat.insert("supportsSecondaryFirewall", caps.supportsSecondaryFirewall);
    plat.insert("supportsQos", caps.supportsQos);
    r.insert("platform", plat);

    int pausedMinsLeft = 0;
    if (m_pauseEndEpoch > 0) {
        const qint64 rem = m_pauseEndEpoch - DateUtil::getUnixTime();
        if (rem > 0) {
            pausedMinsLeft = int((rem + 59) / 60);
        }
    }
    r.insert("pausedMinutesLeft", pausedMinsLeft);
    r.insert("hasNrptRule", DnsManager::hasNrptRule());

    if (auto *npm = safeIoC<NetworkProfileManager>()) {
        r.insert("networkProfile", npm->activeProfile());
        const auto pa = npm->primaryAdapter();
        r.insert("activeNetworkName",
                pa.friendlyName.isEmpty() ? QString() : pa.friendlyName);
    }
    if (auto *psm = safeIoC<PortServiceManager>()) {
        r.insert("noiseIgnoreEnabled", psm->noiseIgnoreEnabled());
        r.insert("noisePortsSpec", psm->noisePortsSpec());
        r.insert("activePortRulesCount", psm->compiledActiveRules().size());
    }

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
    if (enabled) {
        m_pauseTimer.stop();
        m_pauseEndEpoch = 0;
    }
    cm->conf().setFilterEnabled(enabled);
    cm->conf().setFlagsEdited(FirewallConf::FlagFilterEnabled);
    if (!cm->saveFlags()) {
        errorOut = QStringLiteral("Failed to save filter state");
        return {};
    }
    return handleStatusGet();
}

QJsonObject ZeroWallApiServer::handleFilterPause(const QJsonObject &params, QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    if (!cm) {
        errorOut = QStringLiteral("ConfManager unavailable");
        return {};
    }

    const int minutes = qBound(0, params.value("minutes").toInt(15), 240);
    if (minutes <= 0) {
        m_pauseTimer.stop();
        m_pauseEndEpoch = 0;
        cm->conf().setFilterEnabled(true);
    } else {
        m_pauseEndEpoch = DateUtil::getUnixTime() + qint64(minutes) * 60;
        m_pauseTimer.start(minutes * 60 * 1000);
        cm->conf().setFilterEnabled(false);
    }

    cm->conf().setFlagsEdited(FirewallConf::FlagFilterEnabled);
    if (!cm->saveFlags()) {
        errorOut = QStringLiteral("Failed to pause/resume filter");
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
        const CodeSignInfo sig = PlatformFactory::codeSignVerifier()->verifyFile(app.appOriginPath);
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
    QString pathErr;
    if (!SecurityManager::isSafeFilePath(path, pathErr)) {
        errorOut = pathErr;
        return {};
    }
    App::Action action = App::ActionAllow;
    if (!parseAppAction(params.value("action").toString(QStringLiteral("allow")), action)) {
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

    constexpr int MaxWhitelistImportEntries = 500;
    const QJsonArray arr = params.value("entries").toArray();
    if (arr.size() > MaxWhitelistImportEntries) {
        errorOut = QStringLiteral("Whitelist import exceeds maximum limit of 500 entries");
        return {};
    }

    QVector<WhitelistEntry> entries;
    entries.reserve(arr.size());
    for (const QJsonValue &v : arr) {
        const QJsonObject o = v.toObject();
        WhitelistEntry e;
        e.name = o.value("name").toString().left(256);
        e.path = o.value("path").toString().trimmed();
        e.isWildcard = o.value("isWildcard").toBool(false);
        if (e.path.isEmpty())
            continue;
        QString pathErr;
        if (!SecurityManager::isSafeFilePath(e.path, pathErr)) {
            continue;
        }
        entries.append(e);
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
    auto *psm = safeIoC<PortServiceManager>();
    const bool ignoreNoise = params.contains("ignoreNoise")
            ? params.value("ignoreNoise").toBool(true)
            : (psm ? psm->noiseIgnoreEnabled() : false);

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
    vars << (ignoreNoise ? qMin(limit * 3, 1500) : limit);

    SqliteStmt stmt;
    int skippedNoise = 0;
    if (DbQuery(db).sql(sql).vars(vars).prepare(stmt)) {
        while (stmt.step() == SqliteStmt::StepRow) {
            const quint16 localPort = quint16(stmt.columnInt(8));
            const quint16 remotePort = quint16(stmt.columnInt(9));
            if (ignoreNoise && psm
                    && (psm->isNoisePort(localPort) || psm->isNoisePort(remotePort))) {
                ++skippedNoise;
                continue;
            }
            if (items.size() >= limit)
                break;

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
            o.insert("localPort", int(localPort));
            o.insert("remotePort", int(remotePort));
            o.insert("remoteIp", NetFormatUtil::ipToText(remoteIp, isV6));
            o.insert("remoteHost", stmt.columnText(12));
            o.insert("path", path);
            o.insert("appName", appName.isEmpty() ? QFileInfo(path).fileName() : appName);
            items.append(o);
        }
    }

    r.insert("items", items);
    r.insert("noiseIgnoreEnabled", ignoreNoise);
    r.insert("noisePortsSpec", psm ? psm->noisePortsSpec() : QString());
    r.insert("skippedNoiseCount", skippedNoise);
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

QJsonObject ZeroWallApiServer::handleZonesDisableAll(QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    auto *czm = safeIoC<ConfZoneManager>();
    auto *st = safeIoC<FortSettings>();
    if (!cm || !czm) {
        errorOut = QStringLiteral("Zone manager unavailable");
        return {};
    }

    int disabledCount = 0;
    if (SqliteDb *db = cm->sqliteDb()) {
        SqliteStmt stmt;
        QVector<quint8> enabledIds;
        if (DbQuery(db).sql("SELECT zone_id FROM zone WHERE enabled != 0;").prepare(stmt)) {
            while (stmt.step() == SqliteStmt::StepRow) {
                enabledIds.append(quint8(stmt.columnInt(0)));
            }
        }
        for (quint8 zid : enabledIds) {
            if (czm->updateZoneEnabled(zid, false)) {
                ++disabledCount;
            }
        }
    }

    cm->conf().setAddressListZones(FirewallConf::AddressListBlockInet, 0);
    cm->conf().setOptEdited();
    if (st) {
        st->iniOpt().setDnsBlockZones(0);
        cm->conf().setIniEdited();
        cm->saveConf(cm->conf(), st->iniOpt());
    }

    QJsonObject r;
    r.insert("disabledCount", disabledCount);
    return r;
}

QJsonObject ZeroWallApiServer::handleNetGuardAllowList() const
{
    QJsonObject r;
    QJsonArray items;
    if (auto *cm = safeIoC<ConfManager>()) {
        const QString text = cm->conf().addressListText(FirewallConf::AddressListAllowInet);
        const QStringList lines = text.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        for (const QString &line : lines) {
            const QString trimmed = line.trimmed();
            if (!trimmed.isEmpty() && !trimmed.startsWith(QLatin1Char('#'))) {
                items.append(trimmed);
            }
        }
    }
    r.insert("items", items);
    return r;
}

QJsonObject ZeroWallApiServer::handleNetGuardAddAllowIp(
        const QJsonObject &params, QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    auto *st = safeIoC<FortSettings>();
    if (!cm || !st) {
        errorOut = QStringLiteral("ConfManager unavailable");
        return {};
    }

    const QString raw = params.value("ip").toString().trimmed();
    if (raw.isEmpty()) {
        errorOut = QStringLiteral("IP address or CIDR is empty");
        return {};
    }

    QStringList existing;
    QSet<QString> seen;
    const QString curText = cm->conf().addressListText(FirewallConf::AddressListAllowInet);
    for (const QString &l : curText.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QString t = l.trimmed();
        if (!t.isEmpty()) {
            existing.append(t);
            seen.insert(t.toLower());
        }
    }

    QStringList incoming;
    for (const QString &part : raw.split(QRegularExpression(QStringLiteral("[,;\\s]+")),
                 Qt::SkipEmptyParts)) {
        const QString t = part.trimmed();
        if (t.isEmpty())
            continue;
        IpRange testRange;
        if (!testRange.fromText(t)) {
            errorOut = QStringLiteral("Invalid IP/CIDR: ") + t;
            return {};
        }
        if (!seen.contains(t.toLower())) {
            existing.append(t);
            seen.insert(t.toLower());
            incoming.append(t);
        }
    }

    if (!incoming.isEmpty()) {
        cm->conf().setAddressListText(
                FirewallConf::AddressListAllowInet, existing.join(QLatin1Char('\n')) + QLatin1Char('\n'));
        cm->conf().setOptEdited();
        if (!cm->save(cm->conf(), st->iniOpt())) {
            errorOut = QStringLiteral("Failed to save IP allowlist");
            return {};
        }
    }

    QJsonObject r = handleNetGuardAllowList();
    r.insert("addedCount", incoming.size());
    return r;
}

QJsonObject ZeroWallApiServer::handleNetGuardRemoveAllowIp(
        const QJsonObject &params, QString &errorOut)
{
    auto *cm = safeIoC<ConfManager>();
    auto *st = safeIoC<FortSettings>();
    if (!cm || !st) {
        errorOut = QStringLiteral("ConfManager unavailable");
        return {};
    }

    const QString target = params.value("ip").toString().trimmed().toLower();
    if (target.isEmpty()) {
        errorOut = QStringLiteral("Missing IP entry");
        return {};
    }

    QStringList kept;
    const QString curText = cm->conf().addressListText(FirewallConf::AddressListAllowInet);
    for (const QString &l : curText.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QString t = l.trimmed();
        if (!t.isEmpty() && t.toLower() != target) {
            kept.append(t);
        }
    }

    cm->conf().setAddressListText(FirewallConf::AddressListAllowInet,
            kept.isEmpty() ? QString() : (kept.join(QLatin1Char('\n')) + QLatin1Char('\n')));
    cm->conf().setOptEdited();
    if (!cm->save(cm->conf(), st->iniOpt())) {
        errorOut = QStringLiteral("Failed to update IP allowlist");
        return {};
    }
    return handleNetGuardAllowList();
}

QJsonObject ZeroWallApiServer::handleDomainsList() const
{
    QJsonObject r;
    QJsonArray rulesArr;
    QJsonArray recentArr;
    bool etwActive = false;

    if (auto *dfm = safeIoC<DomainFilterManager>()) {
        etwActive = dfm->isEtwActive();
        for (const DomainRule &rule : dfm->rules()) {
            QJsonObject o;
            o.insert("domain", rule.domain);
            o.insert("blocked", rule.blocked);
            o.insert("enabled", rule.enabled);
            o.insert("auditOnly", rule.auditOnly);
            o.insert("notes", rule.notes);
            o.insert("hitCount", rule.hitCount);
            o.insert("resolvedCount", dfm->resolvedIpsForRule(rule.domain).size());
            rulesArr.append(o);
        }

        for (const DnsRecentEvent &ev : dfm->recentDnsEvents(80)) {
            QJsonObject eo;
            eo.insert("timeText",
                    QDateTime::fromSecsSinceEpoch(ev.timestamp)
                            .toString(QStringLiteral("HH:mm:ss")));
            eo.insert("pid", qint64(ev.pid));
            eo.insert("processName", ev.processName);
            eo.insert("domain", ev.domain);
            eo.insert("ipsText", ev.ipsText);
            eo.insert("matchedAction", ev.matchedAction);
            recentArr.append(eo);
        }
    }

    r.insert("etwActive", etwActive);
    r.insert("rules", rulesArr);
    r.insert("recentDns", recentArr);
    return r;
}

QJsonObject ZeroWallApiServer::handleDomainsUpsert(const QJsonObject &params, QString &errorOut)
{
    auto *dfm = safeIoC<DomainFilterManager>();
    if (!dfm) {
        errorOut = QStringLiteral("DomainFilterManager unavailable");
        return {};
    }

    const QString domain = DomainFilterManager::normalizeDomain(params.value("domain").toString());
    if (domain.isEmpty()) {
        errorOut = QStringLiteral("Invalid domain (example: bilibili.com or ads.example.com)");
        return {};
    }

    DomainRule rule;
    rule.domain = domain;
    rule.blocked = params.value("blocked").toBool(true);
    rule.enabled = params.value("enabled").toBool(true);
    rule.auditOnly = params.value("auditOnly").toBool(false);
    rule.notes = params.value("notes").toString().trimmed();

    if (!dfm->upsertRule(rule)) {
        errorOut = QStringLiteral("Failed to save domain rule");
        return {};
    }
    return handleDomainsList();
}

QJsonObject ZeroWallApiServer::handleDomainsToggle(const QJsonObject &params, QString &errorOut)
{
    auto *dfm = safeIoC<DomainFilterManager>();
    if (!dfm) {
        errorOut = QStringLiteral("DomainFilterManager unavailable");
        return {};
    }

    const QString domain = params.value("domain").toString();
    bool ok = false;
    if (params.contains("enabled")) {
        ok = dfm->setRuleEnabled(domain, params.value("enabled").toBool(true));
    }
    if (params.contains("auditOnly")) {
        ok = dfm->setRuleAuditOnly(domain, params.value("auditOnly").toBool(false)) || ok;
    }
    if (!ok) {
        errorOut = QStringLiteral("Domain rule not found");
        return {};
    }
    return handleDomainsList();
}

QJsonObject ZeroWallApiServer::handleDomainsDelete(const QJsonObject &params, QString &errorOut)
{
    auto *dfm = safeIoC<DomainFilterManager>();
    if (!dfm) {
        errorOut = QStringLiteral("DomainFilterManager unavailable");
        return {};
    }

    if (!dfm->removeRule(params.value("domain").toString())) {
        errorOut = QStringLiteral("Domain rule not found");
        return {};
    }
    return handleDomainsList();
}

QJsonObject ZeroWallApiServer::handleDomainsPresets() const
{
    QJsonObject r;
    QJsonArray cats;

    if (auto *dfm = safeIoC<DomainFilterManager>()) {
        const PresetUpdateStatus st = dfm->presetUpdateStatus();
        const auto applied = dfm->appliedPresets();

        r.insert("presetVersion", st.presetVersion);
        r.insert("updatedAt", st.updatedAt);
        r.insert("intervalDays", st.intervalDays);
        r.insert("updating", st.updating);
        r.insert("lastAddedCount", st.lastAddedCount);
        r.insert("lastError", st.lastError);
        r.insert("lastUpdateText",
                st.lastUpdateTime > 0
                        ? QDateTime::fromSecsSinceEpoch(st.lastUpdateTime)
                                  .toString(QStringLiteral("yyyy-MM-dd HH:mm"))
                        : QString());

        for (const DomainPresetCategory &c : dfm->presetCategories()) {
            QJsonObject o;
            o.insert("id", c.id);
            o.insert("name", c.name);
            o.insert("nameZh", c.nameZh);
            o.insert("description", c.description);
            o.insert("descriptionZh", c.descriptionZh);
            o.insert("recommendedProtect", c.recommendedProtect);
            o.insert("domainCount", c.domains.size());
            o.insert("domainsPreview", c.domains.join(QStringLiteral(", ")));
            const auto ait = applied.constFind(c.id);
            if (ait != applied.constEnd()) {
                o.insert("appliedAction",
                        !ait->blocked ? QStringLiteral("allow")
                                      : (ait->auditOnly ? QStringLiteral("audit")
                                                        : QStringLiteral("block")));
            } else {
                o.insert("appliedAction", QString());
            }
            cats.append(o);
        }
    }

    r.insert("categories", cats);
    return r;
}

QJsonObject ZeroWallApiServer::handleDomainsApplyPreset(
        const QJsonObject &params, QString &errorOut)
{
    auto *dfm = safeIoC<DomainFilterManager>();
    if (!dfm) {
        errorOut = QStringLiteral("DomainFilterManager unavailable");
        return {};
    }

    const QString categoryId = params.value("categoryId").toString().trimmed();
    const bool blocked = params.value("blocked").toBool(false);
    const bool auditOnly = params.value("auditOnly").toBool(false);
    if (categoryId.isEmpty()) {
        errorOut = QStringLiteral("Missing categoryId");
        return {};
    }

    const int added = dfm->applyPresetCategory(categoryId, blocked, auditOnly);
    QJsonObject r = handleDomainsPresets();
    r.insert("addedCount", added);
    return r;
}

QJsonObject ZeroWallApiServer::handleDomainsRemovePreset(
        const QJsonObject &params, QString &errorOut)
{
    auto *dfm = safeIoC<DomainFilterManager>();
    if (!dfm) {
        errorOut = QStringLiteral("DomainFilterManager unavailable");
        return {};
    }

    const QString categoryId = params.value("categoryId").toString().trimmed();
    if (categoryId.isEmpty()) {
        errorOut = QStringLiteral("Missing categoryId");
        return {};
    }

    const int removed = dfm->removePresetCategory(categoryId);
    QJsonObject r = handleDomainsPresets();
    r.insert("removedCount", removed);
    return r;
}

QJsonObject ZeroWallApiServer::handleDomainsSetPresetInterval(
        const QJsonObject &params, QString &errorOut)
{
    auto *dfm = safeIoC<DomainFilterManager>();
    if (!dfm) {
        errorOut = QStringLiteral("DomainFilterManager unavailable");
        return {};
    }

    dfm->setPresetUpdateIntervalDays(params.value("intervalDays").toInt(7));
    return handleDomainsPresets();
}

QJsonObject ZeroWallApiServer::handleDomainsUpdatePresets()
{
    if (auto *dfm = safeIoC<DomainFilterManager>()) {
        dfm->updatePresetsNow();
    }
    return handleDomainsPresets();
}

QJsonObject ZeroWallApiServer::handleUpdateStatus() const
{
    QJsonObject r;
    r.insert("currentVersion", QStringLiteral(APP_VERSION_STR));
    r.insert("isPortable", FortSettings::isPortable());

    if (auto *um = safeIoC<AppUpdateManager>()) {
        const AppUpdateStatus st = um->status();
        r.insert("latestVersion", st.latestVersion);
        r.insert("hasUpdate", st.hasUpdate);
        r.insert("state", st.state);
        r.insert("progressPercent", st.progressPercent);
        r.insert("bytesReceived", st.bytesReceived);
        r.insert("bytesTotal", st.bytesTotal);
        r.insert("releaseNotes", st.releaseNotes);
        r.insert("releaseUrl", st.releaseUrl);
        r.insert("fileName", st.fileName);
        r.insert("sha256Verified", st.sha256Verified);
        r.insert("pqcSignatureVerified", st.pqcSignatureVerified);
        r.insert("signatureScheme", st.signatureScheme);
        r.insert("error", st.error);
        r.insert("intervalDays", st.intervalDays);
        r.insert("lastCheckText",
                st.lastCheckTime > 0
                        ? QDateTime::fromSecsSinceEpoch(st.lastCheckTime)
                                  .toString(QStringLiteral("yyyy-MM-dd HH:mm"))
                        : QString());
    } else {
        r.insert("latestVersion", QString());
        r.insert("hasUpdate", false);
        r.insert("state", QStringLiteral("idle"));
        r.insert("progressPercent", 0);
        r.insert("intervalDays", 1);
    }
    return r;
}

QJsonObject ZeroWallApiServer::handleUpdateCheck()
{
    if (auto *um = safeIoC<AppUpdateManager>()) {
        um->checkNow();
    }
    return handleUpdateStatus();
}

QJsonObject ZeroWallApiServer::handleUpdateDownload(QString &errorOut)
{
    auto *um = safeIoC<AppUpdateManager>();
    if (!um) {
        errorOut = QStringLiteral("AppUpdateManager unavailable");
        return {};
    }
    if (!um->startDownload(errorOut)) {
        return {};
    }
    return handleUpdateStatus();
}

QJsonObject ZeroWallApiServer::handleUpdateInstall(const QJsonObject &params, QString &errorOut)
{
    auto *um = safeIoC<AppUpdateManager>();
    if (!um) {
        errorOut = QStringLiteral("AppUpdateManager unavailable");
        return {};
    }

    const QString clientStagingDir = params.value("clientStagingDir").toString().trimmed();
    QString launchPath;
    QString expectedSha256;
    bool isPortable = false;
    if (!um->prepareVerifiedInstall(
                clientStagingDir, launchPath, expectedSha256, isPortable, errorOut)) {
        return {};
    }

    QJsonObject r = handleUpdateStatus();
    r.insert("launchInClient", true);
    r.insert("installerPath", launchPath);
    r.insert("expectedSha256", expectedSha256);
    r.insert("isPortable", isPortable);
    r.insert("launched", true);
    return r;
}

QJsonObject ZeroWallApiServer::handleUpdateSetInterval(const QJsonObject &params, QString &errorOut)
{
    auto *um = safeIoC<AppUpdateManager>();
    if (!um) {
        errorOut = QStringLiteral("AppUpdateManager unavailable");
        return {};
    }
    um->setIntervalDays(params.value("intervalDays").toInt(1));
    return handleUpdateStatus();
}

namespace {

bool ip4MatchesRanges(quint32 ip, const QVector<WfpIp4Range> &ranges)
{
    for (const WfpIp4Range &r : ranges) {
        if (ip >= r.from && ip <= r.to)
            return true;
    }
    return false;
}

bool ip6MatchesRanges(const ip6_addr_t &ip, const QVector<WfpIp6Range> &ranges)
{
    for (const WfpIp6Range &r : ranges) {
        if (std::memcmp(ip.data, r.from.data(), 16) >= 0
                && std::memcmp(ip.data, r.to.data(), 16) <= 0) {
            return true;
        }
    }
    return false;
}

bool ipMatchesRangeObj(const IpRange &range, const ip_addr_t &ip, bool isV6)
{
    if (!isV6) {
        for (int i = 0; i < range.ip4Size(); ++i) {
            if (range.ip4At(i) == ip.v4)
                return true;
        }
        for (int i = 0; i < range.pair4Size(); ++i) {
            const Ip4Pair p = range.pair4At(i);
            if (ip.v4 >= p.from && ip.v4 <= p.to)
                return true;
        }
    } else {
        for (int i = 0; i < range.ip6Size(); ++i) {
            const ip6_addr_t a = range.ip6At(i);
            if (std::memcmp(ip.v6.data, a.data, 16) == 0)
                return true;
        }
        for (int i = 0; i < range.pair6Size(); ++i) {
            const Ip6Pair p = range.pair6At(i);
            if (std::memcmp(ip.v6.data, p.from.data, 16) >= 0
                    && std::memcmp(ip.v6.data, p.to.data, 16) <= 0) {
                return true;
            }
        }
    }
    return false;
}

QString normalizeDiagnosticHost(const QString &input)
{
    QString s = input.trimmed();
    if (s.isEmpty())
        return {};
    if (s.contains(QStringLiteral("://"))) {
        const QUrl u(s);
        if (!u.host().isEmpty()) {
            return u.host().trimmed();
        }
    }
    const int slash = s.indexOf(QLatin1Char('/'));
    if (slash > 0) {
        s = s.left(slash);
    }
    // Strip :port for IPv4/hostnames (not raw IPv6)
    if (s.count(QLatin1Char(':')) == 1) {
        s = s.left(s.indexOf(QLatin1Char(':')));
    }
    return s.trimmed();
}

} // namespace

QJsonObject ZeroWallApiServer::handleDiagnosticsCheckWebsite(
        const QJsonObject &params, QString &errorOut) const
{
    const QString host = normalizeDiagnosticHost(params.value("target").toString());
    if (host.isEmpty()) {
        errorOut = QStringLiteral("Please enter a domain or IP address");
        return {};
    }

    QJsonObject r;
    r.insert("host", host);

    auto *cm = safeIoC<ConfManager>();
    auto *czm = safeIoC<ConfZoneManager>();
    auto *tm = safeIoC<TaskManager>();
    auto *dm = safeIoC<DnsManager>();

    const bool hasNrpt = DnsManager::hasNrptRule();
    const bool dnsFwdOn = cm ? cm->conf().dnsForwarderEnabled() : false;
    const bool hasStaleNrpt = hasNrpt && !dnsFwdOn;

    QStringList findingsZh;
    QStringList findingsEn;
    bool hasBlocking = false;
    bool hasWarning = false;

    if (hasStaleNrpt) {
        hasBlocking = true;
        findingsZh.append(QStringLiteral(
                "[严重] 检测到系统存在旧版 Fort/ZeroWall 残留的 NRPT DNS 劫持规则，可能导致大量网页无法解析或打开！请点击下方「清理残留 NRPT」。"));
        findingsEn.append(QStringLiteral(
                "[Critical] Stale Windows NRPT DNS hijack rule detected while DNS Forwarder is off. Click 'Clean Stale NRPT' below."));
    }

    if (cm) {
        const FirewallConf &c = cm->conf();
        if (c.blockTraffic() || c.blockInetTraffic()) {
            hasBlocking = true;
            findingsZh.append(QStringLiteral(
                    "[拦截] 当前已开启全局断网 / 拦截互联网流量（紧急锁定模式）。"));
            findingsEn.append(QStringLiteral(
                    "[Blocked] Global Internet / All Traffic lockdown is currently active."));
        }
        if (c.filterEnabled() && c.filterMode() == FirewallConf::ModeBlockAll) {
            hasWarning = true;
            findingsZh.append(QStringLiteral(
                    "[提示] 当前为「默认拦截（白名单）」模式，未加入白名单的浏览器、代理或 Dnscache 服务将被阻止访问网站。"));
            findingsEn.append(QStringLiteral(
                    "[Notice] Firewall is in strict Block-All mode; browsers, proxies, or Dnscache must be explicitly allowed."));
        }
    }

    // Resolve host -> IPv4 / IPv6
    QStringList resolvedIpStrings;
    QVector<QPair<ip_addr_t, bool>> resolvedAddrs;

    QHostAddress directAddr;
    if (directAddr.setAddress(host)) {
        ip_addr_t ip = {};
        bool isV6 = false;
        if (NetFormatUtil::textToIp(host, ip, isV6)) {
            resolvedIpStrings.append(host);
            resolvedAddrs.append({ ip, isV6 });
        }
    } else {
        const QHostInfo hi = QHostInfo::fromName(host);
        if (hi.error() != QHostInfo::NoError || hi.addresses().isEmpty()) {
            hasWarning = true;
            findingsZh.append(QStringLiteral("[DNS] 无法解析域名 %1：%2（请检查网络、代理或残留 NRPT）。")
                                      .arg(host, hi.errorString()));
            findingsEn.append(QStringLiteral("[DNS] Failed to resolve %1: %2.")
                                      .arg(host, hi.errorString()));
        } else {
            QSet<QString> seenIps;
            for (const QHostAddress &addr : hi.addresses()) {
                const QString ipStr = addr.toString();
                if (seenIps.contains(ipStr))
                    continue;
                seenIps.insert(ipStr);
                ip_addr_t ip = {};
                bool isV6 = false;
                if (NetFormatUtil::textToIp(ipStr, ip, isV6)) {
                    resolvedIpStrings.append(ipStr);
                    resolvedAddrs.append({ ip, isV6 });
                }
            }
        }
    }

    // Check Allow/Block text lists & active IP Zones
    IpRange allowRange;
    IpRange blockRange;
    quint32 blockInetZoneMask = 0;
    if (cm) {
        allowRange.fromText(cm->conf().addressListText(FirewallConf::AddressListAllowInet));
        blockRange.fromText(cm->conf().addressListText(FirewallConf::AddressListBlockInet));
        blockInetZoneMask = cm->conf().addressListZones(FirewallConf::AddressListBlockInet);
    }

    QJsonArray blockingZonesArr;
    QSet<int> reportedZoneIds;

    // Check passive ETW Domain Filter rules
    if (auto *dfm = safeIoC<DomainFilterManager>()) {
        const QString normHost = DomainFilterManager::normalizeDomain(host);
        if (!normHost.isEmpty()) {
            for (const DomainRule &dr : dfm->rules()) {
                if (!dr.enabled || !DomainFilterManager::domainMatchesRule(normHost, dr.domain))
                    continue;
                if (!dr.blocked) {
                    findingsZh.append(QStringLiteral(
                            "[已受域名白名单保护] %1 命中放行保护规则「*.%2」，自动优先放行。")
                                              .arg(host, dr.domain));
                    findingsEn.append(QStringLiteral(
                            "[Protected Domain] %1 matches allow rule '*.%2' (auto-whitelisted).")
                                              .arg(host, dr.domain));
                } else if (dr.auditOnly) {
                    hasWarning = true;
                    findingsZh.append(QStringLiteral(
                            "[观察模式] %1 命中域名规则「*.%2」（当前仅记录不拦截）。")
                                              .arg(host, dr.domain));
                    findingsEn.append(QStringLiteral(
                            "[Audit Mode] %1 matches domain rule '*.%2' (observe-only, not blocked).")
                                              .arg(host, dr.domain));
                } else {
                    hasBlocking = true;
                    findingsZh.append(QStringLiteral(
                            "[命中无侵入域名拦截] %1 被自定义域名规则「*.%2」拦截（ETW 动态规则）。")
                                              .arg(host, dr.domain));
                    findingsEn.append(QStringLiteral(
                            "[Passive Domain Block] %1 is blocked by custom rule '*.%2'.")
                                              .arg(host, dr.domain));
                }
            }
        }
    }

    // Check DNS Block Zones if DNS manager active
    if (dm && dnsFwdOn) {
        HostMatch hm;
        const quint32 dnsBlkMask = dm->matchName(host, /*matchRefs=*/false, hm);
        if (dnsBlkMask != 0) {
            hasBlocking = true;
            for (int i = 0; i < FORT_CONF_ZONE_MAX; ++i) {
                if ((dnsBlkMask & (1u << i)) == 0)
                    continue;
                const int zid = i + 1;
                const QString zname = czm ? czm->zoneNameById(quint8(zid)) : QString("Zone #%1").arg(zid);
                if (!reportedZoneIds.contains(zid)) {
                    reportedZoneIds.insert(zid);
                    QJsonObject zo;
                    zo.insert("zoneId", zid);
                    zo.insert("name", zname);
                    blockingZonesArr.append(zo);
                }
                findingsZh.append(QStringLiteral("[命中域名黑名单] %1 被威胁情报源「%2」拦截！").arg(host, zname));
                findingsEn.append(QStringLiteral("[DNS Zone Block] %1 is blocked by feed '%2'.").arg(host, zname));
            }
        }
    }

    // Check active IP Zones against resolved IPs
    bool allWhitelisted = !resolvedAddrs.isEmpty();
    QVector<QPair<int, QPair<QVector<WfpIp4Range>, QVector<WfpIp6Range>>>> zoneRanges;
    if (blockInetZoneMask != 0 && tm && tm->taskInfoZoneDownloader()) {
        const ZonesData zd = tm->taskInfoZoneDownloader()->loadZonesData();
        const quint32 activeMask = blockInetZoneMask & zd.dataZonesMask & zd.enabledMask;
        int dataIdx = 0;
        for (int i = 0; i < FORT_CONF_ZONE_MAX; ++i) {
            const quint32 bit = (1u << i);
            if ((zd.dataZonesMask & bit) == 0)
                continue;
            const QByteArray zbuf = (dataIdx < zd.zonesData.size()) ? zd.zonesData.at(dataIdx) : QByteArray();
            ++dataIdx;
            if ((activeMask & bit) == 0 || zbuf.size() < int(sizeof(FORT_CONF_ADDR_LIST)))
                continue;
            QVector<WfpIp4Range> ip4s;
            QVector<WfpIp6Range> ip6s;
            WfpRuleCompiler::extractAddrList(
                    reinterpret_cast<PCFORT_CONF_ADDR_LIST>(zbuf.constData()), ip4s, ip6s);
            zoneRanges.append({ i + 1, { std::move(ip4s), std::move(ip6s) } });
        }
    }

    for (int idx = 0; idx < resolvedAddrs.size(); ++idx) {
        const auto &[ip, isV6] = resolvedAddrs.at(idx);
        const QString &ipStr = resolvedIpStrings.at(idx);
        const bool isAllowed = ipMatchesRangeObj(allowRange, ip, isV6);
        if (!isAllowed) {
            allWhitelisted = false;
        } else {
            findingsZh.append(QStringLiteral("[已加白] %1 已在全局放行白名单中，优先于黑名单放行。").arg(ipStr));
            findingsEn.append(QStringLiteral("[Whitelisted] %1 is explicitly allowed in global exceptions.").arg(ipStr));
            continue;
        }

        if (ipMatchesRangeObj(blockRange, ip, isV6)) {
            hasBlocking = true;
            findingsZh.append(QStringLiteral("[拦截] IP %1 命中了手动配置的全局 IP 黑名单。").arg(ipStr));
            findingsEn.append(QStringLiteral("[Blocked] IP %1 matches manual global IP blocklist.").arg(ipStr));
        }

        for (const auto &zr : zoneRanges) {
            const int zid = zr.first;
            const bool hit = isV6 ? ip6MatchesRanges(ip.v6, zr.second.second)
                                  : ip4MatchesRanges(ip.v4, zr.second.first);
            if (hit) {
                hasBlocking = true;
                const QString zname =
                        czm ? czm->zoneNameById(quint8(zid)) : QString("Zone #%1").arg(zid);
                if (!reportedZoneIds.contains(zid)) {
                    reportedZoneIds.insert(zid);
                    QJsonObject zo;
                    zo.insert("zoneId", zid);
                    zo.insert("name", zname);
                    blockingZonesArr.append(zo);
                }
                findingsZh.append(QStringLiteral(
                        "[命中 IP 黑名单] %1 解析到的 IP (%2) 被威胁情报源「%3」拦截！可点击下方「放行该网站 IP」或停用该源。")
                                          .arg(host, ipStr, zname));
                findingsEn.append(QStringLiteral(
                        "[IP Zone Block] %1 (%2) is blocked by feed '%3'. Click 'Whitelist Website IPs' or disable the feed.")
                                          .arg(host, ipStr, zname));
            }
        }
    }

    // Check if any browser, proxy, or DNS service is currently blocked in app table
    QJsonArray blockedAppsArr;
    if (cm && cm->sqliteDb()) {
        SqliteStmt stmt;
        const char *sql =
                "SELECT app_id, name, origin_path FROM app WHERE blocked != 0"
                " AND (lower(origin_path) LIKE '%chrome%' OR lower(origin_path) LIKE '%msedge%'"
                "  OR lower(origin_path) LIKE '%firefox%' OR lower(origin_path) LIKE '%brave%'"
                "  OR lower(origin_path) LIKE '%clash%' OR lower(origin_path) LIKE '%mihomo%'"
                "  OR lower(origin_path) LIKE '%v2ray%' OR lower(origin_path) LIKE '%sing-box%'"
                "  OR lower(origin_path) LIKE '%dnscache%' OR lower(name) LIKE '%dns%')"
                " LIMIT 10;";
        if (DbQuery(cm->sqliteDb()).sql(sql).prepare(stmt)) {
            while (stmt.step() == SqliteStmt::StepRow) {
                hasBlocking = true;
                const qint64 aid = stmt.columnInt64(0);
                const QString aname = stmt.columnText(1);
                const QString apath = stmt.columnText(2);
                QJsonObject ao;
                ao.insert("appId", aid);
                ao.insert("name", aname.isEmpty() ? QFileInfo(apath).fileName() : aname);
                ao.insert("path", apath);
                blockedAppsArr.append(ao);
                findingsZh.append(QStringLiteral("[程序被拦截] 检测到浏览器/代理/DNS 程序被拦截：%1 (%2)")
                                          .arg(ao.value("name").toString(), apath));
                findingsEn.append(QStringLiteral("[App Blocked] Browser/Proxy/DNS app is blocked: %1 (%2)")
                                          .arg(ao.value("name").toString(), apath));
            }
        }
    }

    if (!hasBlocking && !hasWarning) {
        findingsZh.append(QStringLiteral(
                "[正常] 未发现 ZeroWall 规则、威胁情报源或残留 NRPT 拦截 %1（解析 IP：%2）。如仍打不开，请排查代理软件分流或本机网络。")
                                  .arg(host,
                                          resolvedIpStrings.isEmpty()
                                                  ? QStringLiteral("无")
                                                  : resolvedIpStrings.join(QStringLiteral(", "))));
        findingsEn.append(QStringLiteral(
                "[OK] No ZeroWall rule, threat feed, or stale NRPT blocks %1 (IPs: %2). Check proxy/network if still unreachable.")
                                  .arg(host,
                                          resolvedIpStrings.isEmpty()
                                                  ? QStringLiteral("none")
                                                  : resolvedIpStrings.join(QStringLiteral(", "))));
    }

    r.insert("status", hasBlocking ? QStringLiteral("blocked")
                                   : (hasWarning ? QStringLiteral("warning") : QStringLiteral("ok")));
    r.insert("hasNrptRule", hasNrpt);
    r.insert("hasStaleNrpt", hasStaleNrpt);
    r.insert("allWhitelisted", allWhitelisted);
    r.insert("resolvedIps", QJsonArray::fromStringList(resolvedIpStrings));
    r.insert("blockingZones", blockingZonesArr);
    r.insert("blockedApps", blockedAppsArr);
    r.insert("findingsZh", QJsonArray::fromStringList(findingsZh));
    r.insert("findingsEn", QJsonArray::fromStringList(findingsEn));
    return r;
}

QJsonObject ZeroWallApiServer::handleDiagnosticsCleanNrpt()
{
    const bool removed = DnsManager::removeNrptRule();

    // Flush Windows DNS client resolver cache immediately
    QLibrary dnsApi(QStringLiteral("dnsapi"));
    using DnsFlushFn = int(__stdcall *)();
    if (auto fn = reinterpret_cast<DnsFlushFn>(dnsApi.resolve("DnsFlushResolverCache"))) {
        fn();
    }

    QJsonObject r;
    r.insert("cleaned", removed);
    r.insert("hasNrptRule", DnsManager::hasNrptRule());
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
        const int mode = qBound(0, params.value("autoRunMode").toInt(0), 2);
        StartupUtil::setAutoRunMode(mode);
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

namespace {

QJsonObject vtReportToJson(const VirusTotalReport &rep)
{
    QJsonObject o;
    o.insert("targetType", rep.targetType);
    o.insert("target", rep.target);
    o.insert("sha256", rep.sha256);
    o.insert("webUrl", rep.webUrl);
    o.insert("status", rep.status);
    o.insert("malicious", rep.malicious);
    o.insert("suspicious", rep.suspicious);
    o.insert("harmless", rep.harmless);
    o.insert("undetected", rep.undetected);
    o.insert("totalEngines", rep.totalEngines);
    o.insert("threatLabel", rep.threatLabel);
    o.insert("meaningfulName", rep.meaningfulName);
    o.insert("flaggedEngines", QJsonArray::fromStringList(rep.flaggedEngines));
    o.insert("lastAnalysisDate", double(rep.lastAnalysisDate));
    o.insert("error", rep.error);
    return o;
}

} // namespace

QJsonObject ZeroWallApiServer::handleSecurityStatus(const ClientState *client) const
{
    QJsonObject r;
    if (auto *sm = safeIoC<SecurityManager>()) {
        const SecurityHealthStatus st = sm->healthStatus();
        const bool clientUnlocked = !st.passwordEnabled
                || (st.unlocked
                        && (!client
                                || (!client->unlockedSessionToken.isEmpty()
                                        && sm->isSessionTokenValid(client->unlockedSessionToken))));
        r.insert("processHardened", st.processHardened);
        r.insert("dllSearchHardened", st.dllSearchHardened);
        r.insert("strictHandleCheck", st.strictHandleCheck);
        r.insert("imageLoadPolicy", st.imageLoadPolicy);
        r.insert("extensionPointDisable", st.extensionPointDisable);
        r.insert("redirectionTrust", st.redirectionTrust);
        r.insert("processDaclLocked", st.processDaclLocked);
        r.insert("ipcMutualAuthActive", st.ipcMutualAuthActive);
        r.insert("ipcHmacEnvelopeActive", true);
        r.insert("ipcCipherSuite", QStringLiteral("CNG-HMAC-SHA384-v3"));
        r.insert("cnsa2Aligned", true);
        const ZeroWallSecurity::SystemPqcStatus pqcSt = ZeroWallSecurity::probeSystemPqcStatus();
        r.insert("osCngSha384Available", pqcSt.cngSha384);
        r.insert("osCngEcdsaP384Available", pqcSt.cngEcdsaP384);
        r.insert("osCngMlKemAvailable", pqcSt.cngMlKem);
        r.insert("osCngMlDsaAvailable", pqcSt.cngMlDsa);
        r.insert("updatePqcPinned", UpdateSignature::hasPinnedPublicKeys());
        r.insert("updateSignatureScheme", QString::fromLatin1(UpdateSignature::HybridSchemeName));
        r.insert("ipcBlockedAttempts", st.ipcBlockedAttempts);
        r.insert("wfpTamperGuardActive", st.wfpTamperGuardActive);
        r.insert("wfpTamperHealCount", st.wfpTamperHealCount);
        r.insert("tamperProtectionEnabled", st.tamperProtectionEnabled);
        r.insert("passwordEnabled", st.passwordEnabled);
        r.insert("unlocked", clientUnlocked);
        r.insert("lockTimeoutMinutes", st.lockTimeoutMinutes);
        r.insert("lockoutRemainingSec", double(st.lockoutRemainingSec));
        r.insert("configSealValid", st.configSealValid);
        r.insert("configSealMessage", st.configSealMessage);
        r.insert("auditChainValid", st.auditChainValid);
        r.insert("auditEntryCount", st.auditEntryCount);
        r.insert("auditBrokenSeq", st.auditBrokenSeq);
        r.insert("auditLogPath", sm->auditLogFilePath());
    }
    if (auto *vtm = safeIoC<VirusTotalManager>()) {
        r.insert("vtConfigured", vtm->hasApiKey());
        r.insert("vtMaskedKey", vtm->maskedApiKey());
        r.insert("vtCachedCount", vtm->cachedReportCount());
    }
    return r;
}

QJsonObject ZeroWallApiServer::handleSecuritySetTamperProtection(
        const QJsonObject &params, QString &errorOut)
{
    auto *sm = safeIoC<SecurityManager>();
    if (!sm) {
        errorOut = QStringLiteral("SecurityManager unavailable");
        return {};
    }

    const bool enabled = params.value("enabled").toBool(true);
    if (!sm->setTamperProtectionEnabled(enabled, errorOut)) {
        return {};
    }

    if (auto *svcMgr = safeIoC<ServiceManager>()) {
        svcMgr->setTamperLocked(enabled);
    }

    return handleSecurityStatus();
}

QJsonObject ZeroWallApiServer::handleSecuritySetPassword(
        const QJsonObject &params, ClientState *client, QString &errorOut)
{
    auto *sm = safeIoC<SecurityManager>();
    if (!sm) {
        errorOut = QStringLiteral("SecurityManager unavailable");
        return {};
    }

    const QString currentPassword = params.value("currentPassword").toString();
    const QString newPassword = params.value("newPassword").toString();
    QString newToken;
    if (!sm->setMasterPassword(currentPassword, newPassword, errorOut, &newToken)) {
        return {};
    }

    clearAllClientUnlockTokens(nullptr);
    if (client) {
        client->unlockedSessionToken = newToken;
    }

    QJsonObject r = handleSecurityStatus(client);
    r.insert("sessionToken", newToken);
    return r;
}

QJsonObject ZeroWallApiServer::handleSecurityUnlock(
        const QJsonObject &params, ClientState *client, QString &errorOut)
{
    auto *sm = safeIoC<SecurityManager>();
    if (!sm) {
        errorOut = QStringLiteral("SecurityManager unavailable");
        return {};
    }

    QString token;
    if (!sm->unlock(params.value("password").toString(), token, errorOut)) {
        return {};
    }

    clearAllClientUnlockTokens(nullptr);
    if (client) {
        client->unlockedSessionToken = token;
    }

    QJsonObject r = handleSecurityStatus(client);
    r.insert("sessionToken", token);
    return r;
}

QJsonObject ZeroWallApiServer::handleSecurityLock()
{
    clearAllClientUnlockTokens(nullptr);
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->lockNow();
    }
    return handleSecurityStatus();
}

QJsonObject ZeroWallApiServer::handleSecuritySetLockTimeout(
        const QJsonObject &params, QString &errorOut)
{
    auto *sm = safeIoC<SecurityManager>();
    if (!sm) {
        errorOut = QStringLiteral("SecurityManager unavailable");
        return {};
    }
    sm->setLockTimeoutMinutes(params.value("minutes").toInt(15));
    return handleSecurityStatus();
}

QJsonObject ZeroWallApiServer::handleSecurityAuditList(const QJsonObject &params) const
{
    QJsonObject r;
    QJsonArray items;
    if (auto *sm = safeIoC<SecurityManager>()) {
        const int limit = qBound(1, params.value("limit").toInt(40), 200);
        int totalCount = 0;
        int brokenSeq = 0;
        const bool chainValid = sm->verifyAuditChain(&totalCount, &brokenSeq);
        r.insert("chainValid", chainValid);
        r.insert("totalCount", totalCount);
        r.insert("brokenSeq", brokenSeq);
        r.insert("auditLogPath", sm->auditLogFilePath());

        for (const SecurityAuditEntry &e : sm->recentAuditEntries(limit)) {
            QJsonObject o;
            o.insert("seq", double(e.seq));
            o.insert("timestamp", double(e.timestamp));
            o.insert("severity", e.severity);
            o.insert("category", e.category);
            o.insert("actor", e.actor);
            o.insert("detail", e.detail);
            o.insert("hash", e.entryHash.left(16));
            items.append(o);
        }
    }
    r.insert("items", items);
    return r;
}

QJsonObject ZeroWallApiServer::handleSecurityVerifySeal()
{
    QJsonObject r = handleSecurityStatus();
    if (auto *sm = safeIoC<SecurityManager>()) {
        QString msg;
        const bool ok = sm->verifyConfigSeal(QByteArray(), msg);
        r.insert("configSealValid", ok);
        r.insert("configSealMessage", msg);
    }
    return r;
}

QJsonObject ZeroWallApiServer::handleSecurityReseal()
{
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->updateConfigSeal();
        sm->recordAudit(QStringLiteral("info"), QStringLiteral("CONFIG_SEAL"),
                QStringLiteral("ZeroWallUI"),
                QStringLiteral("User refreshed baseline HMAC-SHA256 configuration seal"));
    }
    return handleSecurityStatus();
}

QJsonObject ZeroWallApiServer::handleVtStatus() const
{
    QJsonObject r;
    if (auto *vtm = safeIoC<VirusTotalManager>()) {
        r.insert("configured", vtm->hasApiKey());
        r.insert("maskedKey", vtm->maskedApiKey());
        r.insert("cachedCount", vtm->cachedReportCount());
    }
    return r;
}

QJsonObject ZeroWallApiServer::handleVtSetApiKey(const QJsonObject &params, QString &errorOut)
{
    auto *vtm = safeIoC<VirusTotalManager>();
    if (!vtm) {
        errorOut = QStringLiteral("VirusTotalManager unavailable");
        return {};
    }
    const QString apiKey = params.value("apiKey").toString().trimmed();
    if (!vtm->setApiKey(apiKey)) {
        errorOut = QStringLiteral("Invalid VirusTotal API key format");
        return {};
    }
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->recordAudit(QStringLiteral("info"), QStringLiteral("VIRUSTOTAL"),
                QStringLiteral("ZeroWallUI"),
                apiKey.isEmpty() ? QStringLiteral("VirusTotal API key cleared")
                                 : QStringLiteral("VirusTotal API key saved (CNG encrypted)"));
    }
    return handleVtStatus();
}

QJsonObject ZeroWallApiServer::handleVtLookupFile(const QJsonObject &params, QString &errorOut)
{
    auto *vtm = safeIoC<VirusTotalManager>();
    if (!vtm) {
        errorOut = QStringLiteral("VirusTotalManager unavailable");
        return {};
    }
    const QString path = params.value("path").toString().trimmed();
    const QString sha256 = params.value("sha256").toString().trimmed();
    if (!path.isEmpty()) {
        QString pathErr;
        if (!SecurityManager::isSafeFilePath(path, pathErr)) {
            errorOut = pathErr;
            return {};
        }
    }
    const VirusTotalReport rep = vtm->lookupFile(path, sha256);
    return vtReportToJson(rep);
}

QJsonObject ZeroWallApiServer::handleVtLookupIp(const QJsonObject &params, QString &errorOut)
{
    auto *vtm = safeIoC<VirusTotalManager>();
    if (!vtm) {
        errorOut = QStringLiteral("VirusTotalManager unavailable");
        return {};
    }
    const QString ip = params.value("ip").toString().trimmed();
    if (ip.isEmpty()) {
        errorOut = QStringLiteral("IP address is empty");
        return {};
    }
    const VirusTotalReport rep = vtm->lookupIp(ip);
    return vtReportToJson(rep);
}

QJsonObject ZeroWallApiServer::handleNetworkStatus() const
{
    QJsonObject r;
    auto *npm = safeIoC<NetworkProfileManager>();
    if (!npm) {
        r.insert("activeProfile", QStringLiteral("home"));
        r.insert("adapters", QJsonArray());
        r.insert("knownNetworks", QJsonArray());
        r.insert("trustedSubnets", QJsonArray());
        return r;
    }

    const NetworkAdapterInfo pa = npm->primaryAdapter();
    const NetworkProfilePolicy pol = npm->policy();

    r.insert("activeProfile", npm->activeProfile());
    r.insert("activeNetworkKey", npm->activeNetworkKey());
    r.insert("primaryName", pa.friendlyName);
    r.insert("primaryDescription", pa.description);
    r.insert("primaryKind", pa.kind);
    r.insert("primaryIpv4", pa.ipv4);
    r.insert("primaryIpv6", pa.ipv6);
    r.insert("primaryGateway", pa.gateway);
    r.insert("primarySubnet", pa.subnetCidr);

    r.insert("autoFollowNetwork", pol.autoFollowNetwork);
    r.insert("autoStealthOnPublic", pol.autoStealthOnPublic);
    r.insert("blockInboundOnPublic", pol.blockInboundOnPublic);
    r.insert("effectiveBlockInbound", npm->effectiveBlockInbound());
    r.insert("effectiveAutoStealth", npm->effectiveAutoStealth());

    QJsonArray subnets;
    for (const QString &s : pol.trustedSubnets) {
        subnets.append(s);
    }
    r.insert("trustedSubnets", subnets);

    QJsonArray adapters;
    for (const auto &a : npm->adapters()) {
        QJsonObject o;
        o.insert("id", a.id);
        o.insert("friendlyName", a.friendlyName);
        o.insert("description", a.description);
        o.insert("kind", a.kind);
        o.insert("ipv4", a.ipv4);
        o.insert("ipv6", a.ipv6);
        o.insert("gateway", a.gateway);
        o.insert("subnetCidr", a.subnetCidr);
        o.insert("hasGateway", a.hasGateway);
        o.insert("isPrimary", a.isPrimary);
        adapters.append(o);
    }
    r.insert("adapters", adapters);

    QJsonArray known;
    for (const auto &kn : npm->knownNetworks()) {
        QJsonObject o;
        o.insert("key", kn.key);
        o.insert("label", kn.label);
        o.insert("profile", kn.profile);
        o.insert("lastSeenAt", double(kn.lastSeenAt));
        known.append(o);
    }
    r.insert("knownNetworks", known);
    return r;
}

QJsonObject ZeroWallApiServer::handleNetworkRefresh()
{
    if (auto *npm = safeIoC<NetworkProfileManager>()) {
        npm->refreshAdapters();
    }
    return handleNetworkStatus();
}

QJsonObject ZeroWallApiServer::handleNetworkSetProfile(
        const QJsonObject &params, QString &errorOut)
{
    auto *npm = safeIoC<NetworkProfileManager>();
    if (!npm) {
        errorOut = QStringLiteral("NetworkProfileManager unavailable");
        return {};
    }
    const QString key = params.value("networkKey").toString().trimmed();
    const QString profile = params.value("profile").toString().trimmed().toLower();
    const QString label = params.value("label").toString().trimmed();
    if (!npm->setProfileForNetwork(key, profile, label, &errorOut)) {
        return {};
    }
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->recordAudit(QStringLiteral("info"), QStringLiteral("NETWORK_PROFILE"),
                QStringLiteral("ZeroWallUI"),
                QStringLiteral("Set network profile '%1' -> %2")
                        .arg(key.isEmpty() ? npm->activeNetworkKey() : key, profile));
    }
    return handleNetworkStatus();
}

QJsonObject ZeroWallApiServer::handleNetworkSetPolicy(
        const QJsonObject &params, QString &errorOut)
{
    auto *npm = safeIoC<NetworkProfileManager>();
    if (!npm) {
        errorOut = QStringLiteral("NetworkProfileManager unavailable");
        return {};
    }
    const NetworkProfilePolicy cur = npm->policy();
    const bool autoFollow = params.contains("autoFollowNetwork")
            ? params.value("autoFollowNetwork").toBool()
            : cur.autoFollowNetwork;
    const bool autoStealth = params.contains("autoStealthOnPublic")
            ? params.value("autoStealthOnPublic").toBool()
            : cur.autoStealthOnPublic;
    const bool blockIn = params.contains("blockInboundOnPublic")
            ? params.value("blockInboundOnPublic").toBool()
            : cur.blockInboundOnPublic;

    npm->setPolicy(autoFollow, autoStealth, blockIn);
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->recordAudit(QStringLiteral("info"), QStringLiteral("NETWORK_POLICY"),
                QStringLiteral("ZeroWallUI"),
                QStringLiteral("Updated public network policy (autoFollow=%1, stealth=%2, blockIn=%3)")
                        .arg(autoFollow)
                        .arg(autoStealth)
                        .arg(blockIn));
    }
    return handleNetworkStatus();
}

QJsonObject ZeroWallApiServer::handleNetworkAddTrustedSubnet(
        const QJsonObject &params, QString &errorOut)
{
    auto *npm = safeIoC<NetworkProfileManager>();
    if (!npm) {
        errorOut = QStringLiteral("NetworkProfileManager unavailable");
        return {};
    }
    const QString cidr = params.value("cidr").toString().trimmed();
    if (!npm->addTrustedSubnet(cidr, errorOut)) {
        return {};
    }
    return handleNetworkStatus();
}

QJsonObject ZeroWallApiServer::handleNetworkRemoveTrustedSubnet(
        const QJsonObject &params, QString &errorOut)
{
    auto *npm = safeIoC<NetworkProfileManager>();
    if (!npm) {
        errorOut = QStringLiteral("NetworkProfileManager unavailable");
        return {};
    }
    const QString cidr = params.value("cidr").toString().trimmed();
    npm->removeTrustedSubnet(cidr);
    return handleNetworkStatus();
}

QJsonObject ZeroWallApiServer::handlePortsList() const
{
    QJsonObject r;
    QJsonArray rulesArr;
    if (auto *psm = safeIoC<PortServiceManager>()) {
        for (const auto &rule : psm->rules()) {
            QJsonObject o;
            o.insert("id", rule.id);
            o.insert("name", rule.name);
            o.insert("nameZh", rule.nameZh);
            o.insert("description", rule.description);
            o.insert("descriptionZh", rule.descriptionZh);
            o.insert("riskLevel", rule.riskLevel);
            o.insert("protocol", rule.protocol);
            o.insert("ports", rule.ports);
            o.insert("direction", rule.direction);
            o.insert("action", rule.action);
            o.insert("builtin", rule.builtin);
            o.insert("enabled", rule.enabled);
            rulesArr.append(o);
        }
        r.insert("noiseIgnoreEnabled", psm->noiseIgnoreEnabled());
        r.insert("noisePortsSpec", psm->noisePortsSpec());
    }
    r.insert("rules", rulesArr);
    return r;
}

QJsonObject ZeroWallApiServer::handlePortsUpsert(const QJsonObject &params, QString &errorOut)
{
    auto *psm = safeIoC<PortServiceManager>();
    if (!psm) {
        errorOut = QStringLiteral("PortServiceManager unavailable");
        return {};
    }
    PortServiceRule rule;
    rule.id = params.value("id").toString().trimmed();
    rule.name = params.value("name").toString().trimmed();
    rule.nameZh = params.value("nameZh").toString().trimmed();
    rule.description = params.value("description").toString();
    rule.descriptionZh = params.value("descriptionZh").toString();
    rule.riskLevel = params.value("riskLevel").toString(QStringLiteral("medium"));
    rule.protocol = params.value("protocol").toString(QStringLiteral("tcp"));
    rule.ports = params.value("ports").toString().trimmed();
    rule.direction = params.value("direction").toString(QStringLiteral("in"));
    rule.action = params.value("action").toString(QStringLiteral("block"));
    rule.enabled = params.value("enabled").toBool(true);

    if (!psm->upsertRule(rule, errorOut)) {
        return {};
    }
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->recordAudit(QStringLiteral("info"), QStringLiteral("PORT_SERVICE"),
                QStringLiteral("ZeroWallUI"),
                QStringLiteral("Upserted port rule '%1' (%2 %3 -> %4)")
                        .arg(rule.name, rule.protocol, rule.ports, rule.action));
    }
    return handlePortsList();
}

QJsonObject ZeroWallApiServer::handlePortsToggle(const QJsonObject &params, QString &errorOut)
{
    auto *psm = safeIoC<PortServiceManager>();
    if (!psm) {
        errorOut = QStringLiteral("PortServiceManager unavailable");
        return {};
    }
    const QString id = params.value("id").toString().trimmed();
    const bool enabled = params.value("enabled").toBool(false);
    const QString action = params.value("action").toString().trimmed();
    if (!psm->toggleRule(id, enabled, action, errorOut)) {
        return {};
    }
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->recordAudit(QStringLiteral("info"), QStringLiteral("PORT_SERVICE"),
                QStringLiteral("ZeroWallUI"),
                QStringLiteral("Updated port rule '%1' (enabled=%2, action=%3)")
                        .arg(id)
                        .arg(enabled)
                        .arg(action));
    }
    return handlePortsList();
}

QJsonObject ZeroWallApiServer::handlePortsDelete(const QJsonObject &params, QString &errorOut)
{
    auto *psm = safeIoC<PortServiceManager>();
    if (!psm) {
        errorOut = QStringLiteral("PortServiceManager unavailable");
        return {};
    }
    const QString id = params.value("id").toString().trimmed();
    if (!psm->deleteRule(id, errorOut)) {
        return {};
    }
    return handlePortsList();
}

QJsonObject ZeroWallApiServer::handlePortsListening() const
{
    QJsonObject r;
    QJsonArray arr;
    QVector<WfpPortServiceRule> activeRules;
    if (auto *psm = safeIoC<PortServiceManager>()) {
        activeRules = psm->compiledActiveRules();
    }

    const auto list = IpHelperSnapshot::enumerateListeningPorts();
    for (const auto &item : list) {
        QString matchedAction;
        QString matchedName;
        const quint8 protoBit = (item.ipProto == 6) ? 0x1 : 0x2;
        for (const auto &rule : activeRules) {
            if (!rule.inbound || (rule.protoMask & protoBit) == 0)
                continue;
            bool portHit = false;
            for (const auto &pr : rule.ports) {
                if (item.localPort >= pr.from && item.localPort <= pr.to) {
                    portHit = true;
                    break;
                }
            }
            if (portHit) {
                matchedAction = rule.action;
                matchedName = rule.name;
                break;
            }
        }

        QJsonObject o;
        o.insert("proto", item.ipProto == 6 ? QStringLiteral("TCP") : QStringLiteral("UDP"));
        o.insert("isIPv6", item.isIPv6);
        o.insert("localAddress", item.localAddress);
        o.insert("localPort", int(item.localPort));
        o.insert("pid", qint64(item.pid));
        o.insert("processName", item.processName);
        o.insert("exePath", item.exePath);
        o.insert("matchedAction", matchedAction);
        o.insert("matchedRuleName", matchedName);
        arr.append(o);
    }
    r.insert("items", arr);
    return r;
}

QJsonObject ZeroWallApiServer::handlePortsSetNoiseFilter(
        const QJsonObject &params, QString &errorOut)
{
    auto *psm = safeIoC<PortServiceManager>();
    if (!psm) {
        errorOut = QStringLiteral("PortServiceManager unavailable");
        return {};
    }
    const bool enabled = params.contains("enabled")
            ? params.value("enabled").toBool()
            : psm->noiseIgnoreEnabled();
    const QString portsSpec = params.value("portsSpec").toString();
    if (!psm->setNoiseFilter(enabled, portsSpec, errorOut)) {
        return {};
    }
    QJsonObject r;
    r.insert("noiseIgnoreEnabled", psm->noiseIgnoreEnabled());
    r.insert("noisePortsSpec", psm->noisePortsSpec());
    return r;
}

QJsonObject ZeroWallApiServer::handleConfigExport() const
{
    QJsonObject payload;
    payload.insert("settings", handleSettingsGet());
    payload.insert("allowIps", handleNetGuardAllowList().value("items").toArray());

    QJsonArray appsArr;
    QJsonObject listParams;
    listParams.insert("limit", 5000);
    listParams.insert("withSignatures", false);
    const QJsonObject appsObj = handleAppsList(listParams);
    auto *cam = safeIoC<ConfAppManager>();
    for (const QJsonValue &v : appsObj.value("items").toArray()) {
        const QJsonObject a = v.toObject();
        const qint64 appId = qint64(a.value("appId").toDouble(0));
        QJsonObject slim;
        if (cam && appId > 0) {
            const App app = cam->appById(appId);
            if (app.isValid()) {
                QString actStr = QStringLiteral("allow");
                if (app.killProcess)
                    actStr = QStringLiteral("kill");
                else if (app.ask)
                    actStr = QStringLiteral("ask");
                else if (app.blocked)
                    actStr = QStringLiteral("block");

                slim.insert("path", app.appOriginPath);
                slim.insert("name", app.appName);
                slim.insert("action", actStr);
                slim.insert("lanOnly", app.lanOnly);
                slim.insert("blockInbound", app.blockInbound);
                slim.insert("blockOutbound", app.blockOutbound);
                slim.insert("notes", app.notes);
                slim.insert("filtersText", app.filtersText);
                const quint32 kbps = app.outLimitEnabled
                        ? resolveSpeedLimitKbps(app.speedLimits.out_limit_id)
                        : 0;
                slim.insert("outLimitKBps", qint64(kbps / 8));
                appsArr.append(slim);
                continue;
            }
        }
        slim.insert("path", a.value("path").toString());
        slim.insert("name", a.value("name").toString());
        slim.insert("action", a.value("blocked").toBool() ? QStringLiteral("block")
                                                          : QStringLiteral("allow"));
        slim.insert("lanOnly", a.value("lanOnly").toBool());
        slim.insert("blockInbound", a.value("blockInbound").toBool());
        slim.insert("blockOutbound", a.value("blockOutbound").toBool());
        slim.insert("notes", a.value("notes").toString());
        appsArr.append(slim);
    }
    payload.insert("apps", appsArr);

    QJsonArray domArr;
    if (auto *dfm = safeIoC<DomainFilterManager>()) {
        for (const auto &dr : dfm->rules()) {
            QJsonObject o;
            o.insert("domain", dr.domain);
            o.insert("blocked", dr.blocked);
            o.insert("enabled", dr.enabled);
            o.insert("auditOnly", dr.auditOnly);
            o.insert("notes", dr.notes);
            domArr.append(o);
        }
    }
    payload.insert("domainRules", domArr);

    if (auto *npm = safeIoC<NetworkProfileManager>()) {
        payload.insert("networkProfiles", npm->exportConfigJson());
    }
    if (auto *psm = safeIoC<PortServiceManager>()) {
        payload.insert("portServices", psm->exportConfigJson());
    }

    const QByteArray canonical = QJsonDocument(payload).toJson(QJsonDocument::Compact);
    const QString digest = QString::fromLatin1(
            QCryptographicHash::hash(canonical, QCryptographicHash::Sha256).toHex());

    QJsonObject backup;
    backup.insert("schemaVersion", 1);
    backup.insert("product", QStringLiteral("ZeroWall"));
    backup.insert("appVersion", QStringLiteral(APP_VERSION_STR));
    backup.insert("exportedAt", QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    backup.insert("sha256", digest);
    backup.insert("payload", payload);

    QJsonObject r;
    r.insert("backup", backup);
    r.insert("jsonText", QString::fromUtf8(QJsonDocument(backup).toJson(QJsonDocument::Indented)));
    r.insert("sha256", digest);
    return r;
}

QJsonObject ZeroWallApiServer::handleConfigImport(const QJsonObject &params, QString &errorOut)
{
    QJsonObject backup;
    if (params.contains("backup") && params.value("backup").isObject()) {
        backup = params.value("backup").toObject();
    } else if (params.contains("jsonText")) {
        const QByteArray raw = params.value("jsonText").toString().toUtf8();
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(raw, &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
            errorOut = QStringLiteral("Invalid backup JSON: ") + pe.errorString();
            return {};
        }
        backup = doc.object();
    } else {
        errorOut = QStringLiteral("Missing backup payload");
        return {};
    }

    if (backup.value("schemaVersion").toInt(0) != 1 || !backup.value("payload").isObject()) {
        errorOut = QStringLiteral("Unsupported ZeroWall backup schemaVersion");
        return {};
    }

    const QJsonObject payload = backup.value("payload").toObject();
    const QString expectedHash = backup.value("sha256").toString().trimmed().toLower();
    if (expectedHash.size() != 64) {
        errorOut = QStringLiteral("Missing or invalid backup SHA-256 integrity digest");
        return {};
    }
    {
        const QByteArray canonical = QJsonDocument(payload).toJson(QJsonDocument::Compact);
        const QString actualHash = QString::fromLatin1(
                QCryptographicHash::hash(canonical, QCryptographicHash::Sha256).toHex());
        if (!SecurityManager::constantTimeEquals(actualHash.toLatin1(), expectedHash.toLatin1())) {
            errorOut = QStringLiteral("Backup SHA-256 integrity mismatch (file modified)");
            return {};
        }
    }

    // Enforce strict item-count caps to prevent oversized backup DoS
    constexpr int MaxBackupApps = 5000;
    constexpr int MaxBackupDomains = 2000;
    constexpr int MaxBackupAllowIps = 2000;
    if (payload.value("apps").toArray().size() > MaxBackupApps
            || payload.value("domainRules").toArray().size() > MaxBackupDomains
            || payload.value("allowIps").toArray().size() > MaxBackupAllowIps) {
        errorOut = QStringLiteral("Backup exceeds maximum allowed rule count limits");
        return {};
    }

    const bool dryRun = params.value("dryRun").toBool(false);
    if (dryRun) {
        int activePorts = 0;
        const QJsonArray portRules =
                payload.value("portServices").toObject().value("rules").toArray();
        for (const QJsonValue &v : portRules) {
            if (v.toObject().value("enabled").toBool(false))
                ++activePorts;
        }
        QJsonObject preview;
        preview.insert("dryRun", true);
        preview.insert("valid", true);
        preview.insert("appVersion", backup.value("appVersion").toString());
        preview.insert("exportedAt", backup.value("exportedAt").toString());
        preview.insert("appsCount", payload.value("apps").toArray().size());
        preview.insert("domainsCount", payload.value("domainRules").toArray().size());
        preview.insert("allowIpsCount", payload.value("allowIps").toArray().size());
        preview.insert("activePortRulesCount", activePorts);
        preview.insert("trustedSubnetsCount",
                payload.value("networkProfiles").toObject().value("trustedSubnets").toArray().size());
        return preview;
    }

    int importedApps = 0;
    int importedDomains = 0;
    int importedAllowIps = 0;

    // 1. Core settings
    if (payload.value("settings").isObject()) {
        QJsonObject s = payload.value("settings").toObject();
        s.remove("autoRunMode"); // Never force host auto-run registry changes from a backup
        QString sErr;
        handleSettingsSet(s, sErr);
    }

    // 2. Allowlist IP exceptions
    if (payload.value("allowIps").isArray()) {
        QStringList ips;
        for (const QJsonValue &v : payload.value("allowIps").toArray()) {
            const QString ip = v.toString().trimmed();
            if (!ip.isEmpty())
                ips.append(ip);
        }
        if (!ips.isEmpty()) {
            QJsonObject p;
            p.insert("ip", ips.join(QLatin1Char(',')));
            QString ipErr;
            const QJsonObject res = handleNetGuardAddAllowIp(p, ipErr);
            importedAllowIps = res.value("addedCount").toInt(0);
        }
    }

    // 3. Program rules (strict path validation + full granular attribute restoration)
    if (auto *cam = safeIoC<ConfAppManager>()) {
        for (const QJsonValue &v : payload.value("apps").toArray()) {
            const QJsonObject a = v.toObject();
            const QString path = a.value("path").toString().trimmed();
            QString pathErr;
            if (!SecurityManager::isSafeFilePath(path, pathErr))
                continue;

            App::Action act = App::ActionAllow;
            if (!parseAppAction(a.value("action").toString(QStringLiteral("allow")), act))
                act = App::ActionAllow;

            if (!cam->addOrUpdateAppPath(path, act))
                continue;

            QString normPath;
            const qint64 appId = cam->appIdByPath(path, normPath);
            if (appId > 0) {
                App app = cam->appById(appId);
                if (app.isValid()) {
                    const QString name = a.value("name").toString().trimmed();
                    if (!name.isEmpty())
                        app.appName = name;
                    app.setAction(act);
                    if (a.contains("lanOnly"))
                        app.lanOnly = a.value("lanOnly").toBool();
                    if (a.contains("blockInbound"))
                        app.blockInbound = a.value("blockInbound").toBool();
                    if (a.contains("blockOutbound"))
                        app.blockOutbound = a.value("blockOutbound").toBool();
                    if (a.contains("notes"))
                        app.notes = a.value("notes").toString();
                    if (a.contains("filtersText"))
                        app.filtersText = a.value("filtersText").toString();
                    if (a.contains("outLimitKBps")) {
                        const int kbPerSec = qMax(0, a.value("outLimitKBps").toInt(0));
                        if (kbPerSec == 0) {
                            app.speedLimits.out_limit_id = 0;
                            app.outLimitEnabled = false;
                        } else {
                            app.speedLimits.out_limit_id =
                                    ensureOutboundSpeedLimitId(quint32(kbPerSec) * 8u);
                            app.outLimitEnabled = true;
                        }
                    }
                    cam->addOrUpdateApp(app, /*onlyUpdate=*/true);
                }
            }
            ++importedApps;
        }
    }

    // 4. Domain rules
    if (auto *dfm = safeIoC<DomainFilterManager>()) {
        for (const QJsonValue &v : payload.value("domainRules").toArray()) {
            const QJsonObject o = v.toObject();
            DomainRule dr;
            dr.domain = DomainFilterManager::normalizeDomain(o.value("domain").toString());
            if (dr.domain.isEmpty())
                continue;
            dr.blocked = o.value("blocked").toBool(true);
            dr.enabled = o.value("enabled").toBool(true);
            dr.auditOnly = o.value("auditOnly").toBool(false);
            dr.notes = o.value("notes").toString();
            if (dfm->upsertRule(dr, /*triggerLookup=*/false)) {
                ++importedDomains;
            }
        }
    }

    // 5. Network profiles
    if (auto *npm = safeIoC<NetworkProfileManager>()) {
        if (payload.value("networkProfiles").isObject()) {
            QString nErr;
            npm->importConfigJson(payload.value("networkProfiles").toObject(), nErr);
        }
    }

    // 6. Port & system services
    if (auto *psm = safeIoC<PortServiceManager>()) {
        if (payload.value("portServices").isObject()) {
            QString pErr;
            psm->importConfigJson(payload.value("portServices").toObject(), pErr);
        }
    }

    if (auto *dm = safeIoC<DriverManager>()) {
        dm->syncNetworkPolicies();
    }
    if (auto *sm = safeIoC<SecurityManager>()) {
        sm->updateConfigSeal();
        sm->recordAudit(QStringLiteral("info"), QStringLiteral("CONFIG_IMPORT"),
                QStringLiteral("ZeroWallUI"),
                QStringLiteral("Imported ZeroWall backup (apps=%1, domains=%2, allowIps=%3)")
                        .arg(importedApps)
                        .arg(importedDomains)
                        .arg(importedAllowIps));
    }

    QJsonObject r;
    r.insert("imported", true);
    r.insert("importedApps", importedApps);
    r.insert("importedDomains", importedDomains);
    r.insert("importedAllowIps", importedAllowIps);
    return r;
}
