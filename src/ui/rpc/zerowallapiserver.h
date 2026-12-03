#ifndef ZEROWALLAPISERVER_H
#define ZEROWALLAPISERVER_H

#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QTimer>

#include <string>

#include <util/classhelpers.h>
#include <util/ioc/iocservice.h>

class QLocalServer;
class QLocalSocket;

// Lightweight local Named-Pipe JSON-RPC server (\\.\pipe\ZeroWallApi) that decouples the
// headless ZeroWallSvc backend from native UI frontends (Slint C++ ZeroWallUI.exe, CLI tools).
class ZeroWallApiServer : public QObject, public IocService
{
    Q_OBJECT

public:
    explicit ZeroWallApiServer(QObject *parent = nullptr);
    ~ZeroWallApiServer() override;
    CLASS_DELETE_COPY_MOVE(ZeroWallApiServer)

    static QString defaultServerName();

    void setUp() override;
    void tearDown() override;

    bool listen(const QString &serverName = QString());
    void close();

    bool isListening() const;
    int clientCount() const { return m_clients.size(); }

    // Allows unit tests to disable same-directory peer binary checks when testing locally.
    void setStrictPeerAuth(bool strict) { m_strictPeerAuth = strict; }

    // Pure request dispatcher exposed for direct unit testing.
    QJsonObject dispatchRequest(const QJsonObject &request);

    void broadcastEvent(const QString &eventName, const QJsonObject &data);

private slots:
    void onNewConnection();
    void onClientReadyRead();
    void onClientDisconnected();
    void onTrafficTick();
    void onWatchdogTick();
    void onStatusChanged();
    void onAppAlerted(bool alerted);

private:
    struct ClientState
    {
        QByteArray buffer;
        double tokens = 120.0;
        qint64 lastRefillMs = 0;
        quint32 peerPid = 0;
        QString peerImage;
        std::string peerSha256;

        bool authenticated = false;
        std::string sessionId;
        std::string serverNonce;
        std::string sessionKey;
        quint64 lastClientSeq = 0;
        quint64 nextServerSeq = 1;

        QString unlockedSessionToken;
    };

    bool consumeRateToken(ClientState &state);
    static bool methodRequiresUnlock(const QString &method);

    void setupBackendSignals();
    void sendRawJson(QLocalSocket *socket, const QJsonObject &obj);
    void sendSignedJson(QLocalSocket *socket, ClientState &state, const QJsonObject &obj);
    void wipeClientState(ClientState &state);
    void clearAllClientUnlockTokens(QLocalSocket *exceptSocket = nullptr);
    void processLine(QLocalSocket *socket, const QByteArray &line);
    void processHandshake(QLocalSocket *socket, ClientState &state, const QJsonObject &obj);

    QJsonObject dispatchRequestInternal(const QJsonObject &request, ClientState *client);
    QJsonObject dispatchMethod(const QString &method, const QJsonObject &params,
            const QString &authToken, ClientState *client, QString &errorOut);

    QJsonObject handleStatusGet() const;
    QJsonObject handleFilterSetEnabled(const QJsonObject &params, QString &errorOut);
    QJsonObject handleFilterPause(const QJsonObject &params, QString &errorOut);
    QJsonObject handleFilterSetMode(const QJsonObject &params, QString &errorOut);
    QJsonObject handleFilterSetBlockTraffic(const QJsonObject &params, QString &errorOut);

    QJsonObject handleAppsList(const QJsonObject &params) const;
    QJsonObject handleAppsGet(const QJsonObject &params, QString &errorOut) const;
    QJsonObject handleAppsUpdate(const QJsonObject &params, QString &errorOut);
    QJsonObject handleAppsSetAction(const QJsonObject &params, QString &errorOut);
    QJsonObject handleAppsAddPath(const QJsonObject &params, QString &errorOut);
    QJsonObject handleAppsDelete(const QJsonObject &params, QString &errorOut);
    QJsonObject handleAppsClearAlerts();

    QJsonObject handleWhitelistPresets() const;
    QJsonObject handleWhitelistScanLocal() const;
    QJsonObject handleWhitelistImport(const QJsonObject &params, QString &errorOut);

    QJsonObject handleActivitySnapshot() const;
    QJsonObject handleConnectionsList(const QJsonObject &params) const;
    QJsonObject handleConnectionsClear();
    QJsonObject handleStatsTopApps(const QJsonObject &params) const;

    QJsonObject handleZonesList() const;
    QJsonObject handleZonesSubscribe(const QJsonObject &params, QString &errorOut);
    QJsonObject handleZonesToggle(const QJsonObject &params, QString &errorOut);
    QJsonObject handleZonesDelete(const QJsonObject &params, QString &errorOut);
    QJsonObject handleZonesUpdateAll();
    QJsonObject handleZonesDisableAll(QString &errorOut);

    QJsonObject handleNetGuardAllowList() const;
    QJsonObject handleNetGuardAddAllowIp(const QJsonObject &params, QString &errorOut);
    QJsonObject handleNetGuardRemoveAllowIp(const QJsonObject &params, QString &errorOut);

    QJsonObject handleDomainsList() const;
    QJsonObject handleDomainsUpsert(const QJsonObject &params, QString &errorOut);
    QJsonObject handleDomainsToggle(const QJsonObject &params, QString &errorOut);
    QJsonObject handleDomainsDelete(const QJsonObject &params, QString &errorOut);
    QJsonObject handleDomainsPresets() const;
    QJsonObject handleDomainsApplyPreset(const QJsonObject &params, QString &errorOut);
    QJsonObject handleDomainsRemovePreset(const QJsonObject &params, QString &errorOut);
    QJsonObject handleDomainsSetPresetInterval(const QJsonObject &params, QString &errorOut);
    QJsonObject handleDomainsUpdatePresets();

    QJsonObject handleUpdateStatus() const;
    QJsonObject handleUpdateCheck();
    QJsonObject handleUpdateDownload(QString &errorOut);
    QJsonObject handleUpdateInstall(const QJsonObject &params, QString &errorOut);
    QJsonObject handleUpdateSetInterval(const QJsonObject &params, QString &errorOut);

    QJsonObject handleDiagnosticsCheckWebsite(const QJsonObject &params, QString &errorOut) const;
    QJsonObject handleDiagnosticsCleanNrpt();

    QJsonObject handleSettingsGet() const;
    QJsonObject handleSettingsSet(const QJsonObject &params, QString &errorOut);
    QJsonObject handleBackendShutdown(QString &errorOut);

    // Security, tamper protection & audit trail
    QJsonObject handleSecurityStatus(const ClientState *client = nullptr) const;
    QJsonObject handleSecuritySetTamperProtection(const QJsonObject &params, QString &errorOut);
    QJsonObject handleSecuritySetPassword(
            const QJsonObject &params, ClientState *client, QString &errorOut);
    QJsonObject handleSecurityUnlock(
            const QJsonObject &params, ClientState *client, QString &errorOut);
    QJsonObject handleSecurityLock();
    QJsonObject handleSecuritySetLockTimeout(const QJsonObject &params, QString &errorOut);
    QJsonObject handleSecurityAuditList(const QJsonObject &params) const;
    QJsonObject handleSecurityVerifySeal();
    QJsonObject handleSecurityReseal();

    // VirusTotal file/IP threat intelligence reports
    QJsonObject handleVtStatus() const;
    QJsonObject handleVtSetApiKey(const QJsonObject &params, QString &errorOut);
    QJsonObject handleVtLookupFile(const QJsonObject &params, QString &errorOut);
    QJsonObject handleVtLookupIp(const QJsonObject &params, QString &errorOut);

    // Network Profiles (Home / Work / Public), Ports & System Services, and Config Backup/Restore
    QJsonObject handleNetworkStatus() const;
    QJsonObject handleNetworkRefresh();
    QJsonObject handleNetworkSetProfile(const QJsonObject &params, QString &errorOut);
    QJsonObject handleNetworkSetPolicy(const QJsonObject &params, QString &errorOut);
    QJsonObject handleNetworkAddTrustedSubnet(const QJsonObject &params, QString &errorOut);
    QJsonObject handleNetworkRemoveTrustedSubnet(const QJsonObject &params, QString &errorOut);

    QJsonObject handlePortsList() const;
    QJsonObject handlePortsUpsert(const QJsonObject &params, QString &errorOut);
    QJsonObject handlePortsToggle(const QJsonObject &params, QString &errorOut);
    QJsonObject handlePortsDelete(const QJsonObject &params, QString &errorOut);
    QJsonObject handlePortsListening() const;
    QJsonObject handlePortsSetNoiseFilter(const QJsonObject &params, QString &errorOut);

    QJsonObject handleConfigExport() const;
    QJsonObject handleConfigImport(const QJsonObject &params, QString &errorOut);

private:
    QLocalServer *m_server = nullptr;
    bool m_strictPeerAuth = true;
    QString m_expectedUiSha256;
    QString m_expectedSelfSha256;

    QHash<QLocalSocket *, ClientState> m_clients;
    QTimer m_trafficTimer;
    QTimer m_watchdogTimer;
    QTimer m_pauseTimer;
    qint64 m_pauseEndEpoch = 0;
};

#endif // ZEROWALLAPISERVER_H
