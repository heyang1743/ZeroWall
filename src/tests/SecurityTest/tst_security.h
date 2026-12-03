#pragma once

#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>

#include <googletest.h>

#include <common/processhardening.h>
#include <engine/domain/domainfiltermanager.h>
#include <engine/risk/processriskanalyzer.h>
#include <engine/security/pqc_mldsa65.h>
#include <engine/security/securitymanager.h>
#include <engine/security/updatesignature.h>
#include <engine/security/virustotalmanager.h>
#include <engine/update/appupdatemanager.h>
#include <rpc/zerowallapiserver.h>
#include <util/codesignutil.h>
#include <util/ioc/ioccontainer.h>
#include <util/net/netdownloader.h>

class SecurityTest : public Test
{
};

TEST_F(SecurityTest, processHardeningMitigationsAndSha256SelfCheck)
{
    const auto rep = ZeroWallSecurity::applyProcessHardening(/*isServiceOrHeadless=*/true);
    EXPECT_TRUE(rep.applied);
    EXPECT_TRUE(rep.dllSearchHardened);

    const std::wstring selfPath = ZeroWallSecurity::currentExecutablePath();
    ASSERT_FALSE(selfPath.empty());
    const std::string sha = ZeroWallSecurity::computeFileSha256Hex(selfPath);
    ASSERT_EQ(sha.size(), 64u);
}

TEST_F(SecurityTest, pathSanitizerBlocksTraversalUncAndAds)
{
    QString err;
    EXPECT_TRUE(SecurityManager::isSafeFilePath(QStringLiteral("C:\\Windows\\System32\\curl.exe"), err));
    EXPECT_TRUE(SecurityManager::isSafeFilePath(QStringLiteral("System"), err));
    EXPECT_TRUE(SecurityManager::isSafeFilePath(QStringLiteral("\\svchost\\Dnscache"), err));

    EXPECT_FALSE(SecurityManager::isSafeFilePath(QStringLiteral("C:\\Apps\\..\\Windows\\evil.exe"), err));
    EXPECT_FALSE(SecurityManager::isSafeFilePath(QStringLiteral("\\\\attacker\\share\\dropper.exe"), err));
    EXPECT_FALSE(SecurityManager::isSafeFilePath(QStringLiteral("C:\\Temp\\benign.exe:hidden::$DATA"), err));
    EXPECT_FALSE(SecurityManager::isSafeFilePath(QStringLiteral("C:\\Temp\\bad\npath.exe"), err));
    EXPECT_FALSE(SecurityManager::isSafeFilePath(QString(), err));
}

TEST_F(SecurityTest, pbkdf2MasterPasswordLockoutAndConstantTime)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    const QByteArray salt = SecurityManager::randomBytes(16);
    ASSERT_EQ(salt.size(), 16);
    const QByteArray k1 = SecurityManager::derivePbkdf2Sha256("MyStrongP@ss!", salt, 10000);
    const QByteArray k2 = SecurityManager::derivePbkdf2Sha256("MyStrongP@ss!", salt, 10000);
    const QByteArray k3 = SecurityManager::derivePbkdf2Sha256("WrongPassword", salt, 10000);
    ASSERT_EQ(k1.size(), 32);
    EXPECT_TRUE(SecurityManager::constantTimeEquals(k1, k2));
    EXPECT_FALSE(SecurityManager::constantTimeEquals(k1, k3));

    SecurityManager sm(tmpDir.path());
    sm.setUp();
    EXPECT_FALSE(sm.isPasswordEnabled());
    EXPECT_FALSE(sm.isLocked());

    QString err;
    // Reject weak (<6 char) password
    EXPECT_FALSE(sm.setMasterPassword(QString(), QStringLiteral("12345"), err));

    // Set strong password (600,000 PBKDF2-HMAC-SHA256 iterations)
    ASSERT_TRUE(sm.setMasterPassword(QString(), QStringLiteral("ZeroWall#2026!"), err))
            << err.toStdString();
    EXPECT_TRUE(sm.isPasswordEnabled());
    EXPECT_FALSE(sm.isLocked()); // Unlocked right after setting

    // Engage lock manually
    sm.lockNow();
    EXPECT_TRUE(sm.isLocked());

    // Wrong passwords fail and trigger exponential backoff on 3rd failure
    QString token;
    EXPECT_FALSE(sm.unlock(QStringLiteral("wrong1"), token, err));
    EXPECT_FALSE(sm.unlock(QStringLiteral("wrong2"), token, err));
    EXPECT_FALSE(sm.unlock(QStringLiteral("wrong3"), token, err));
    EXPECT_GT(sm.healthStatus().lockoutRemainingSec, 0);

    // Reloading fresh instance confirms persistence
    SecurityManager sm2(tmpDir.path());
    sm2.setUp();
    EXPECT_TRUE(sm2.isPasswordEnabled());
    EXPECT_TRUE(sm2.isLocked());
    ASSERT_TRUE(sm2.unlock(QStringLiteral("ZeroWall#2026!"), token, err)) << err.toStdString();
    EXPECT_FALSE(sm2.isLocked());
    EXPECT_TRUE(sm2.isSessionTokenValid(token));
    EXPECT_FALSE(sm2.isSessionTokenValid(QStringLiteral("forged_token")));
}

TEST_F(SecurityTest, configHmacSealDetectsSingleByteOfflineTamper)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    const QString iniPath = tmpDir.path() + QStringLiteral("/ZeroWall.ini");
    {
        QFile f(iniPath);
        ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("[base]\nfilterEnabled=true\n");
    }

    SecurityManager sm(tmpDir.path());
    sm.setUp();
    ASSERT_TRUE(sm.sealFileSet({ iniPath }));

    QString msg;
    EXPECT_TRUE(sm.verifyFileSet({ iniPath }, QByteArray(), msg));

    // Flip 1 byte offline (attacker disables filterEnabled in ZeroWall.ini)
    {
        QFile f(iniPath);
        ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("[base]\nfilterEnabled=fals\n");
    }

    EXPECT_FALSE(sm.verifyFileSet({ iniPath }, QByteArray(), msg));
    EXPECT_FALSE(sm.healthStatus().configSealValid);
}

TEST_F(SecurityTest, hashChainedAuditLogDetectsTampering)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    SecurityManager sm(tmpDir.path());
    sm.setUp();
    sm.recordAudit(QStringLiteral("info"), QStringLiteral("TAMPER_MODE"), QStringLiteral("test"),
            QStringLiteral("Entry 1"));
    sm.recordAudit(QStringLiteral("warn"), QStringLiteral("IPC_AUTH"), QStringLiteral("test"),
            QStringLiteral("Entry 2"));
    sm.recordAudit(QStringLiteral("critical"), QStringLiteral("WFP_TAMPER"), QStringLiteral("test"),
            QStringLiteral("Entry 3"));

    int count = 0;
    int broken = 0;
    EXPECT_TRUE(sm.verifyAuditChain(&count, &broken));
    EXPECT_GE(count, 3);
    EXPECT_EQ(broken, 0);

    // Offline attacker modifies Entry 2 detail in security_audit.jsonl
    QFile f(sm.auditLogFilePath());
    ASSERT_TRUE(f.open(QIODevice::ReadOnly));
    QByteArray content = f.readAll();
    f.close();
    ASSERT_TRUE(content.contains("Entry 2"));
    content.replace("Entry 2", "Entry X");
    ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    f.write(content);
    f.close();

    EXPECT_FALSE(sm.verifyAuditChain(&count, &broken));
    EXPECT_GT(broken, 0);
}

TEST_F(SecurityTest, updaterFailClosedHostAllowlistAntiRollbackAndToctou)
{
    // 1. Strict HTTPS + GitHub host allowlist
    EXPECT_TRUE(AppUpdateManager::isAllowedUpdateUrl(
            QUrl(QStringLiteral("https://github.com/heyang1743/ZeroWall/releases/download/v1.1.7/ZeroWall-1.1.7-windows-x64-setup.exe"))));
    EXPECT_TRUE(AppUpdateManager::isAllowedUpdateUrl(
            QUrl(QStringLiteral("https://objects.githubusercontent.com/file"))));
    EXPECT_FALSE(AppUpdateManager::isAllowedUpdateUrl(
            QUrl(QStringLiteral("http://github.com/heyang1743/ZeroWall/releases/download/v1.1.7/setup.exe"))));
    EXPECT_FALSE(AppUpdateManager::isAllowedUpdateUrl(
            QUrl(QStringLiteral("https://evil.example.com/ZeroWall-9.9.9-windows-x64-setup.exe"))));

    // 2. Untrusted download URLs are stripped from parsed metadata
    const QByteArray poisonedJson = R"({
        "tag_name": "v2.0.0",
        "html_url": "https://github.com/heyang1743/ZeroWall/releases/tag/v2.0.0",
        "assets": [
            { "name": "ZeroWall-2.0.0-windows-x64-setup.exe", "browser_download_url": "https://evil.example.com/setup.exe", "size": 1234 },
            { "name": "SHA256SUMS.txt", "browser_download_url": "http://github.com/downgraded", "size": 100 }
        ]
    })";
    AppUpdateStatus st;
    QString err;
    ASSERT_TRUE(AppUpdateManager::parseLatestReleaseJson(
            poisonedJson, false, QStringLiteral("x64"), QStringLiteral("1.1.7"), st, err));
    EXPECT_TRUE(st.downloadUrl.isEmpty());
    EXPECT_TRUE(st.sumsUrl.isEmpty());

    // 3. TOCTOU pre-install verification catches post-download byte substitution
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());
    const QString pkgPath = tmpDir.path() + QStringLiteral("/ZeroWall-1.2.0-windows-x64-setup.exe");
    const QByteArray legitBytes("LEGITIMATE_INSTALLER_PAYLOAD_V120");
    const QString expectedSha = QString::fromLatin1(
            QCryptographicHash::hash(legitBytes, QCryptographicHash::Sha256).toHex());
    {
        QFile f(pkgPath);
        ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write(legitBytes);
    }

    EXPECT_TRUE(AppUpdateManager::verifyFileBeforeInstall(pkgPath, expectedSha, err))
            << err.toStdString();

    // Attacker swaps installer on disk before ShellExecuteW("runas")
    {
        QFile f(pkgPath);
        ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("TROJANIZED_INSTALLER_PAYLOAD_V120");
    }

    EXPECT_FALSE(AppUpdateManager::verifyFileBeforeInstall(pkgPath, expectedSha, err));
    EXPECT_FALSE(QFileInfo::exists(pkgPath)); // Tampered file auto-deleted!
}

TEST_F(SecurityTest, virusTotalReportParsingDpapiKeyAndPrivacyLookup)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    // 1. Parse clean & malicious VT v3 file report JSON
    const QByteArray vtFileJson = R"({
        "data": {
            "attributes": {
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "meaningful_name": "ZeroWall.exe",
                "last_analysis_date": 1764500000,
                "last_analysis_stats": { "malicious": 2, "suspicious": 1, "harmless": 0, "undetected": 69, "timeout": 0 },
                "popular_threat_classification": { "suggested_threat_label": "trojan.generic/test" },
                "last_analysis_results": {
                    "Microsoft": { "category": "malicious", "result": "Trojan:Win32/Test" },
                    "Kaspersky": { "category": "undetected", "result": null },
                    "ESET": { "category": "suspicious", "result": "Suspicious.Sample" }
                }
            }
        }
    })";
    VirusTotalReport rep;
    ASSERT_TRUE(VirusTotalManager::parseFileReportJson(vtFileJson, rep));
    EXPECT_EQ(rep.status, QStringLiteral("malicious"));
    EXPECT_EQ(rep.malicious, 2);
    EXPECT_EQ(rep.suspicious, 1);
    EXPECT_EQ(rep.totalEngines, 72);
    EXPECT_EQ(rep.threatLabel, QStringLiteral("trojan.generic/test"));
    EXPECT_EQ(rep.flaggedEngines.size(), 2);
    EXPECT_EQ(rep.webUrl,
            QStringLiteral("https://www.virustotal.com/gui/file/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

    // 2. DPAPI API key storage (never plaintext on disk) & keyless SHA-256 lookup
    VirusTotalManager vtm(tmpDir.path());
    vtm.setUp();
    EXPECT_FALSE(vtm.hasApiKey());

    const QString dummyExe = tmpDir.path() + QStringLiteral("/sample.bin");
    {
        QFile f(dummyExe);
        ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("ZeroWallVirusTotalHashTest");
    }
    const VirusTotalReport keyless = vtm.lookupFile(dummyExe);
    EXPECT_EQ(keyless.status, QStringLiteral("no_api_key"));
    EXPECT_EQ(keyless.sha256.size(), 64);
    EXPECT_TRUE(keyless.webUrl.startsWith(QStringLiteral("https://www.virustotal.com/gui/file/")));

    ASSERT_TRUE(vtm.setApiKey(QStringLiteral("vt_secret_api_key_1234567890abcdef")));
    EXPECT_TRUE(vtm.hasApiKey());
    EXPECT_EQ(vtm.maskedApiKey(), QStringLiteral("vt_s...cdef"));

    // Ensure plaintext API key NEVER appears on disk
    QFile cfg(tmpDir.path() + QStringLiteral("/vt_config.json"));
    ASSERT_TRUE(cfg.open(QIODevice::ReadOnly));
    const QByteArray onDisk = cfg.readAll();
    EXPECT_FALSE(onDisk.contains("vt_secret_api_key_1234567890abcdef"));
    EXPECT_TRUE(onDisk.contains("apiKeyDpapi"));

    // Reload from disk and verify DPAPI decryption succeeds
    VirusTotalManager vtm2(tmpDir.path());
    vtm2.setUp();
    EXPECT_TRUE(vtm2.hasApiKey());
    EXPECT_EQ(vtm2.maskedApiKey(), QStringLiteral("vt_s...cdef"));
}

TEST_F(SecurityTest, apiServerEnforcesLockAndPathSanitization)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    IocContainer ioc;
    ioc.pinToThread();
    auto *sm = new SecurityManager(tmpDir.path());
    ioc.setService<SecurityManager>(sm);
    sm->setUp();

    QString err;
    ASSERT_TRUE(sm->setMasterPassword(QString(), QStringLiteral("AdminLock#99"), err));
    sm->lockNow();

    ZeroWallApiServer srv;
    // Locked server MUST reject mutating RPC
    QJsonObject req;
    req.insert("id", 1);
    req.insert("method", QStringLiteral("filter.setEnabled"));
    req.insert("params", QJsonObject{ { "enabled", false } });
    const QJsonObject lockedResp = srv.dispatchRequest(req);
    EXPECT_FALSE(lockedResp.value("ok").toBool(true));
    EXPECT_TRUE(lockedResp.value("error").toString().contains(QStringLiteral("unlock")));

    // Read-only ping and security.status MUST still work while locked
    QJsonObject statusReq;
    statusReq.insert("id", 2);
    statusReq.insert("method", QStringLiteral("security.status"));
    const QJsonObject statusResp = srv.dispatchRequest(statusReq);
    EXPECT_TRUE(statusResp.value("ok").toBool(false));
    EXPECT_TRUE(statusResp.value("result").toObject().value("passwordEnabled").toBool(false));
    EXPECT_FALSE(statusResp.value("result").toObject().value("unlocked").toBool(true));
}

TEST_F(SecurityTest, zeroTrustPipeRejectsUnauthorizedPeerBinary)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    IocContainer ioc;
    ioc.pinToThread();
    auto *sm = new SecurityManager(tmpDir.path());
    ioc.setService<SecurityManager>(sm);
    sm->setUp();

    ZeroWallApiServer server;
    // Strict peer auth is ON by default: SecurityTest.exe is NOT ZeroWallUI.exe / ZeroWall.exe
    const QString pipeName = QStringLiteral("ZeroWallZeroTrustRejectTestPipe");
    ASSERT_TRUE(server.listen(pipeName));

    QLocalSocket rogueClient;
    rogueClient.connectToServer(pipeName);
    if (rogueClient.waitForConnected(1000)) {
        // Pump event loop briefly until server's QWinEventNotifier verifies peer and disconnects
        QEventLoop loop;
        QTimer timeout;
        timeout.setSingleShot(true);
        QObject::connect(&rogueClient, &QLocalSocket::disconnected, &loop, &QEventLoop::quit);
        QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
        timeout.start(1500);
        if (rogueClient.state() == QLocalSocket::ConnectedState) {
            loop.exec();
        }
    }

    EXPECT_EQ(server.clientCount(), 0);
    EXPECT_GE(sm->healthStatus().ipcBlockedAttempts, 1);
    server.close();
}

namespace {

bool waitForLine(QLocalSocket &sock, QByteArray &buf, QByteArray &outLine, int timeoutMs = 2000)
{
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&sock, &QLocalSocket::readyRead, &loop, &QEventLoop::quit);
    QObject::connect(&sock, &QLocalSocket::disconnected, &loop, &QEventLoop::quit);
    timer.start(timeoutMs);

    while (timer.isActive()) {
        buf.append(sock.readAll());
        const int nl = buf.indexOf('\n');
        if (nl >= 0) {
            outLine = buf.left(nl).trimmed();
            buf.remove(0, nl + 1);
            return true;
        }
        if (sock.state() != QLocalSocket::ConnectedState) {
            return false;
        }
        loop.exec();
    }
    return false;
}

bool waitForDisconnect(QLocalSocket &sock, int timeoutMs = 1500)
{
    if (sock.state() != QLocalSocket::ConnectedState)
        return true;
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&sock, &QLocalSocket::disconnected, &loop, &QEventLoop::quit);
    timer.start(timeoutMs);
    loop.exec();
    return sock.state() != QLocalSocket::ConnectedState;
}

bool performTestHandshake(QLocalSocket &sock, QByteArray &readBuf, std::string &outSessionKey)
{
    QByteArray line;
    if (!waitForLine(sock, readBuf, line))
        return false;
    const QJsonObject ch = QJsonDocument::fromJson(line).object();
    if (ch.value("type").toString() != QLatin1String("auth.challenge"))
        return false;

    const std::string sid = ch.value("sessionId").toString().toStdString();
    const std::string serverNonce = ch.value("serverNonce").toString().toStdString();
    const std::string clientNonce = ZeroWallSecurity::randomHexBytes(32);
    const std::string selfSha =
            ZeroWallSecurity::computeFileSha256Hex(ZeroWallSecurity::currentExecutablePath());
    const uint32_t selfPid = static_cast<uint32_t>(GetCurrentProcessId());

    outSessionKey = ZeroWallSecurity::deriveIpcSessionKey(
            serverNonce, clientNonce, selfPid, selfPid, selfSha, selfSha);
    if (outSessionKey.size() != ZeroWallSecurity::IpcSessionKeyBytes)
        return false;

    const std::string proof = ZeroWallSecurity::computeIpcHandshakeProof(
            outSessionKey, "C2S_AUTH", sid, serverNonce, clientNonce);
    const std::string expectedServerProof = ZeroWallSecurity::computeIpcHandshakeProof(
            outSessionKey, "S2C_AUTH", sid, clientNonce, serverNonce);

    QJsonObject hs;
    hs.insert("type", QStringLiteral("auth.handshake"));
    hs.insert("sessionId", QString::fromStdString(sid));
    hs.insert("clientNonce", QString::fromStdString(clientNonce));
    hs.insert("proof", QString::fromStdString(proof));
    sock.write(QJsonDocument(hs).toJson(QJsonDocument::Compact) + "\n");
    sock.flush();

    if (!waitForLine(sock, readBuf, line))
        return false;
    const QJsonObject okObj = QJsonDocument::fromJson(line).object();
    return okObj.value("type").toString() == QLatin1String("auth.ok")
            && ZeroWallSecurity::constantTimeEquals(
                    okObj.value("serverProof").toString().toStdString(), expectedServerProof);
}

QByteArray buildSignedEnvelope(const std::string &sessionKey, quint64 seq, const QJsonObject &inner)
{
    const QByteArray payload = QJsonDocument(inner).toJson(QJsonDocument::Compact);
    const std::string mac = ZeroWallSecurity::computeIpcFrameMac(sessionKey, "C2S", seq,
            std::string(payload.constData(), size_t(payload.size())));
    QJsonObject env;
    env.insert("seq", double(seq));
    env.insert("payload", QString::fromUtf8(payload));
    env.insert("mac", QString::fromLatin1(mac.data(), int(mac.size())));
    return QJsonDocument(env).toJson(QJsonDocument::Compact) + "\n";
}

bool readVerifiedResponse(QLocalSocket &sock, QByteArray &readBuf, const std::string &sessionKey,
        quint64 &lastServerSeq, QJsonObject &outInner)
{
    QByteArray line;
    if (!waitForLine(sock, readBuf, line))
        return false;
    const QJsonObject env = QJsonDocument::fromJson(line).object();
    const quint64 seq = quint64(env.value("seq").toDouble(0));
    const QByteArray payload = env.value("payload").toString().toUtf8();
    const std::string mac = env.value("mac").toString().toStdString();
    if (seq <= lastServerSeq || payload.isEmpty()
            || mac.size() != ZeroWallSecurity::IpcMacHexLen)
        return false;
    const std::string expectedMac = ZeroWallSecurity::computeIpcFrameMac(sessionKey, "S2C", seq,
            std::string(payload.constData(), size_t(payload.size())));
    if (!ZeroWallSecurity::constantTimeEquals(mac, expectedMac))
        return false;
    lastServerSeq = seq;
    outInner = QJsonDocument::fromJson(payload).object();
    return true;
}

} // namespace

TEST_F(SecurityTest, ipcHmacHandshakeAntiTamperAntiReplayAndSessionBinding)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    IocContainer ioc;
    ioc.pinToThread();
    auto *sm = new SecurityManager(tmpDir.path());
    ioc.setService<SecurityManager>(sm);
    sm->setUp();

    QString err;
    ASSERT_TRUE(sm->setMasterPassword(QString(), QStringLiteral("AdminLock#99"), err));
    sm->lockNow();

    ZeroWallApiServer server;
    server.setStrictPeerAuth(false);
    const QString pipeName = QStringLiteral("ZeroWallIpcHmacRedTeamTestPipe");
    ASSERT_TRUE(server.listen(pipeName));

    // A. Unauthenticated RPC before handshake MUST be rejected & aborted immediately
    {
        QLocalSocket unauth;
        QByteArray buf;
        unauth.connectToServer(pipeName);
        ASSERT_TRUE(unauth.waitForConnected(1000));
        QByteArray challenge;
        ASSERT_TRUE(waitForLine(unauth, buf, challenge));
        unauth.write("{\"id\":1,\"method\":\"ping\"}\n");
        unauth.flush();
        EXPECT_TRUE(waitForDisconnect(unauth));
        EXPECT_GE(sm->healthStatus().ipcBlockedAttempts, 1);
    }

    // B. Two legitimate clients complete mutual cryptographic handshake
    QLocalSocket clientA;
    QByteArray bufA;
    std::string keyA;
    quint64 srvSeqA = 0;
    clientA.connectToServer(pipeName);
    ASSERT_TRUE(clientA.waitForConnected(1000));
    ASSERT_TRUE(performTestHandshake(clientA, bufA, keyA));

    QLocalSocket clientB;
    QByteArray bufB;
    std::string keyB;
    quint64 srvSeqB = 0;
    clientB.connectToServer(pipeName);
    ASSERT_TRUE(clientB.waitForConnected(1000));
    ASSERT_TRUE(performTestHandshake(clientB, bufB, keyB));

    // Verified ping on clientA
    QJsonObject pingReq{ { "id", 1 }, { "method", QStringLiteral("ping") } };
    clientA.write(buildSignedEnvelope(keyA, 1, pingReq));
    clientA.flush();
    QJsonObject resp;
    ASSERT_TRUE(readVerifiedResponse(clientA, bufA, keyA, srvSeqA, resp));
    EXPECT_TRUE(resp.value("ok").toBool(false));
    EXPECT_TRUE(resp.value("result").toObject().value("pong").toBool(false));

    // Newly protected methods MUST be blocked while locked (e.g. vt.setApiKey, update.install, diagnostics.cleanNrpt)
    for (const QString &m : { QStringLiteral("vt.setApiKey"), QStringLiteral("update.install"),
                 QStringLiteral("diagnostics.cleanNrpt"), QStringLiteral("connections.clear"),
                 QStringLiteral("apps.clearAlerts") }) {
        QJsonObject lockedReq{ { "id", 99 }, { "method", m } };
        const QJsonObject lockedResp = server.dispatchRequest(lockedReq);
        EXPECT_FALSE(lockedResp.value("ok").toBool(true)) << m.toStdString();
        EXPECT_TRUE(lockedResp.value("error").toString().contains(QStringLiteral("unlock")))
                << m.toStdString();
    }

    // C. clientA unlocks with master password; sessionToken is bound strictly to clientA
    QJsonObject unlockReq{ { "id", 2 }, { "method", QStringLiteral("security.unlock") },
        { "params", QJsonObject{ { "password", QStringLiteral("AdminLock#99") } } } };
    const QByteArray unlockWire = buildSignedEnvelope(keyA, 2, unlockReq);
    clientA.write(unlockWire);
    clientA.flush();
    ASSERT_TRUE(readVerifiedResponse(clientA, bufA, keyA, srvSeqA, resp));
    ASSERT_TRUE(resp.value("ok").toBool(false));
    const QString tokenA = resp.value("result").toObject().value("sessionToken").toString();
    ASSERT_FALSE(tokenA.isEmpty());

    // clientB MUST NOT be able to execute protected methods even if it somehow steals tokenA!
    QJsonObject crossConnReq{ { "id", 10 }, { "method", QStringLiteral("connections.clear") },
        { "authToken", tokenA } };
    clientB.write(buildSignedEnvelope(keyB, 1, crossConnReq));
    clientB.flush();
    ASSERT_TRUE(readVerifiedResponse(clientB, bufB, keyB, srvSeqB, resp));
    EXPECT_FALSE(resp.value("ok").toBool(true));
    EXPECT_TRUE(resp.value("error").toString().contains(QStringLiteral("not bound")));

    // clientA with its own bound token succeeds on connections.clear
    QJsonObject validAuthReq{ { "id", 3 }, { "method", QStringLiteral("connections.clear") },
        { "authToken", tokenA } };
    clientA.write(buildSignedEnvelope(keyA, 3, validAuthReq));
    clientA.flush();
    ASSERT_TRUE(readVerifiedResponse(clientA, bufA, keyA, srvSeqA, resp));
    EXPECT_TRUE(resp.value("ok").toBool(false));

    // D. Anti-Replay attack: replaying unlockWire (seq=2 <= lastClientSeq=3) MUST abort clientA
    const int blockedBeforeReplay = sm->healthStatus().ipcBlockedAttempts;
    clientA.write(unlockWire);
    clientA.flush();
    EXPECT_TRUE(waitForDisconnect(clientA));
    EXPECT_GT(sm->healthStatus().ipcBlockedAttempts, blockedBeforeReplay);

    // E. Anti-Tamper attack: flipping 1 byte of signed payload on clientB MUST abort clientB
    const int blockedBeforeTamper = sm->healthStatus().ipcBlockedAttempts;
    QJsonObject legitInner{ { "id", 11 }, { "method", QStringLiteral("ping") } };
    const QByteArray legitPayload = QJsonDocument(legitInner).toJson(QJsonDocument::Compact);
    const std::string legitMac = ZeroWallSecurity::computeIpcFrameMac(keyB, "C2S", 2,
            std::string(legitPayload.constData(), size_t(legitPayload.size())));
    QByteArray tamperedPayload = legitPayload;
    tamperedPayload.replace("ping", "pong");
    QJsonObject tamperedEnv;
    tamperedEnv.insert("seq", 2);
    tamperedEnv.insert("payload", QString::fromUtf8(tamperedPayload));
    tamperedEnv.insert("mac", QString::fromLatin1(legitMac.data(), int(legitMac.size())));
    clientB.write(QJsonDocument(tamperedEnv).toJson(QJsonDocument::Compact) + "\n");
    clientB.flush();
    EXPECT_TRUE(waitForDisconnect(clientB));
    EXPECT_GT(sm->healthStatus().ipcBlockedAttempts, blockedBeforeTamper);

    server.close();
}

TEST_F(SecurityTest, configImportRequiresValidSha256AndHardenedLocalSecretV2)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());

    IocContainer ioc;
    ioc.pinToThread();
    auto *sm = new SecurityManager(tmpDir.path());
    ioc.setService<SecurityManager>(sm);
    sm->setUp();

    // 1. Hardened v3 CNSA 2.0 local secret uses .entropy + PBKDF2-SHA384-100k + AES-256-GCM (flag byte 4 or 5)
    const QByteArray secret("ZeroWallSecretMaterial_v124_CNSA2");
    const QByteArray cipher = SecurityManager::dpapiProtect(secret, /*localMachineScope=*/false);
    ASSERT_GT(cipher.size(), 29);
    EXPECT_EQ(static_cast<unsigned char>(cipher.at(0)), 4u);
    EXPECT_EQ(SecurityManager::dpapiUnprotect(cipher), secret);

    // 2. config.import MUST reject backup with missing/stripped sha256
    ZeroWallApiServer srv;
    QJsonObject strippedBackup;
    strippedBackup.insert("schemaVersion", 1);
    strippedBackup.insert("payload", QJsonObject{ { "apps", QJsonArray() } });
    QJsonObject importReq{ { "id", 1 }, { "method", QStringLiteral("config.import") },
        { "params", QJsonObject{ { "backup", strippedBackup }, { "dryRun", true } } } };
    const QJsonObject resp = srv.dispatchRequest(importReq);
    EXPECT_FALSE(resp.value("ok").toBool(true));
    EXPECT_TRUE(resp.value("error").toString().contains(QStringLiteral("SHA-256")));
}

TEST_F(SecurityTest, antiSsrfStrictHttpsAndInputHygiene)
{
    // 1. NetDownloader anti-SSRF & strict HTTPS
    EXPECT_TRUE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://www.spamhaus.org/drop/drop.txt"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("http://www.spamhaus.org/drop/drop.txt"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("file:///C:/Windows/win.ini"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://user:pass@github.com/file"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://localhost/admin"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://127.0.0.1/secret"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://169.254.169.254/latest/meta-data/"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://10.0.0.1/internal"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://192.168.1.1/router"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://[::1]/loopback"))));
    EXPECT_FALSE(NetDownloader::isSafeRemoteUrl(
            QUrl(QStringLiteral("https://[fe80::1]/linklocal"))));

    // 2. VirusTotal API key charset (anti-CRLF injection) & public IP validation
    EXPECT_TRUE(VirusTotalManager::isValidApiKeyFormat(QString()));
    EXPECT_TRUE(VirusTotalManager::isValidApiKeyFormat(
            QStringLiteral("abcdef1234567890abcdef1234567890")));
    EXPECT_FALSE(VirusTotalManager::isValidApiKeyFormat(QStringLiteral("short")));
    EXPECT_FALSE(VirusTotalManager::isValidApiKeyFormat(
            QStringLiteral("validkey12345678\r\nX-Injected: evil")));
    EXPECT_FALSE(VirusTotalManager::isValidApiKeyFormat(
            QStringLiteral("valid key with spaces 123456")));

    EXPECT_TRUE(VirusTotalManager::isQueryablePublicIp(QStringLiteral("1.1.1.1")));
    EXPECT_TRUE(VirusTotalManager::isQueryablePublicIp(QStringLiteral("2606:4700:4700::1111")));
    EXPECT_FALSE(VirusTotalManager::isQueryablePublicIp(QStringLiteral("127.0.0.1")));
    EXPECT_FALSE(VirusTotalManager::isQueryablePublicIp(QStringLiteral("192.168.1.10")));
    EXPECT_FALSE(VirusTotalManager::isQueryablePublicIp(QStringLiteral("169.254.169.254")));
    EXPECT_FALSE(VirusTotalManager::isQueryablePublicIp(QStringLiteral("::1")));
    EXPECT_FALSE(VirusTotalManager::isQueryablePublicIp(QStringLiteral("../../users/me")));

    // 3. Domain presets & updater URL allowlist + userinfo rejection
    EXPECT_TRUE(DomainFilterManager::isAllowedPresetsUrl(
            QUrl(DomainFilterManager::defaultPresetsUpdateUrl())));
    EXPECT_FALSE(DomainFilterManager::isAllowedPresetsUrl(
            QUrl(QStringLiteral("http://raw.githubusercontent.com/heyang1743/ZeroWall/main/x.json"))));
    EXPECT_FALSE(DomainFilterManager::isAllowedPresetsUrl(
            QUrl(QStringLiteral("https://evil.example.com/domain_presets.json"))));
    EXPECT_FALSE(AppUpdateManager::isAllowedUpdateUrl(
            QUrl(QStringLiteral("https://evil@github.com/heyang1743/ZeroWall/releases"))));
}

TEST_F(SecurityTest, pqcMlDsa65HybridUpdateSigCnsa2AndCodeSignAudit)
{
    // 1. NIST FIPS 202 SHAKE128 & SHAKE256 Known Answer Tests (empty input)
    uint8_t out128[16] = {};
    uint8_t out256[16] = {};
    ZeroWallPqc::MlDsa65::shake128(nullptr, 0, out128, sizeof(out128));
    ZeroWallPqc::MlDsa65::shake256(nullptr, 0, out256, sizeof(out256));
    EXPECT_EQ(QByteArray(reinterpret_cast<const char *>(out128), 16).toHex(),
            QByteArray("7f9c2ba4e88f827d616045507605853e"));
    EXPECT_EQ(QByteArray(reinterpret_cast<const char *>(out256), 16).toHex(),
            QByteArray("46b9dd2b0ba88d13233b3feb743eeb24"));

    // 2. NIST FIPS 204 ML-DSA-65 deterministic KeyGen / Sign / Verify + tamper rejection
    uint8_t seed[32];
    for (int i = 0; i < 32; ++i) {
        seed[i] = static_cast<uint8_t>(i * 7 + 3);
    }
    std::vector<uint8_t> pk, sk, sig;
    ASSERT_TRUE(ZeroWallPqc::MlDsa65::keyGenFromSeed(seed, pk, sk));
    ASSERT_EQ(pk.size(), ZeroWallPqc::MlDsa65::PublicKeyBytes);
    ASSERT_EQ(sk.size(), ZeroWallPqc::MlDsa65::SecretKeyBytes);

    const std::string msg = "ZeroWall v1.2.4 FIPS 204 ML-DSA-65 Release Manifest";
    const std::string ctx = "ZeroWall-Release-SHA256SUMS-v1";
    ASSERT_TRUE(ZeroWallPqc::MlDsa65::sign(sk, reinterpret_cast<const uint8_t *>(msg.data()),
            msg.size(), ctx, sig));
    ASSERT_EQ(sig.size(), ZeroWallPqc::MlDsa65::SignatureBytes);
    EXPECT_TRUE(ZeroWallPqc::MlDsa65::verify(
            pk, reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), ctx, sig));

    // Wrong context MUST fail
    EXPECT_FALSE(ZeroWallPqc::MlDsa65::verify(pk, reinterpret_cast<const uint8_t *>(msg.data()),
            msg.size(), "WrongContext", sig));

    // 1-bit message tamper MUST fail
    std::string badMsg = msg;
    badMsg[0] ^= 0x01;
    EXPECT_FALSE(ZeroWallPqc::MlDsa65::verify(
            pk, reinterpret_cast<const uint8_t *>(badMsg.data()), badMsg.size(), ctx, sig));

    // 1-bit signature tamper MUST fail
    std::vector<uint8_t> badSig = sig;
    badSig[10] ^= 0x80;
    EXPECT_FALSE(ZeroWallPqc::MlDsa65::verify(
            pk, reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), ctx, badSig));

    // 3. Hybrid ML-DSA-65 + CNG ECDSA-P384/SHA-384 Update Signature verification
    UpdateSignature::HybridKeyPair kp;
    QString err;
    ASSERT_TRUE(UpdateSignature::generateHybridKeyPair(kp, err)) << err.toStdString();
    const QByteArray sums = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  ZeroWall-1.2.4-windows-x64-setup.exe\n";
    QByteArray sigJson;
    ASSERT_TRUE(UpdateSignature::signPayloadHybrid(kp, sums, sigJson, err)) << err.toStdString();
    EXPECT_TRUE(UpdateSignature::verifyPayloadHybrid(kp, sums, sigJson, err)) << err.toStdString();

    // Tampered SHA256SUMS.txt MUST be rejected by hybrid verifier
    QByteArray badSums = sums;
    badSums[0] = 'b';
    EXPECT_FALSE(UpdateSignature::verifyPayloadHybrid(kp, badSums, sigJson, err));

    // 4. NSA PP-26-4956 Authenticode certificate algorithm strength audit & Risk penalty
    CodeSignInfo p256Info;
    p256Info.isSigned = true;
    p256Info.isValid = true;
    p256Info.publisher = QStringLiteral("Example Corp");
    CodeSignUtil::classifySignatureStrength(QStringLiteral("1.2.840.10045.2.1"),
            QStringLiteral("1.2.840.10045.3.1.7"), 256, QStringLiteral("1.2.840.10045.4.3.2"),
            p256Info);
    EXPECT_EQ(p256Info.keyAlgorithm, QStringLiteral("ECDSA-P256"));
    EXPECT_TRUE(p256Info.isWeakOrDeprecatedAlg);
    EXPECT_FALSE(p256Info.isCnsa2Aligned);

    ProcessRiskContext rctx;
    rctx.exePath = QStringLiteral("C:\\Program Files\\Example\\app.exe");
    rctx.hasPreloadedSignInfo = true;
    rctx.signInfo = p256Info;
    const ProcessRiskReport rep = ProcessRiskAnalyzer::analyze(rctx);
    EXPECT_GE(rep.score, 20);

    CodeSignInfo p384Info;
    CodeSignUtil::classifySignatureStrength(QStringLiteral("1.2.840.10045.2.1"),
            QStringLiteral("1.3.132.0.34"), 384, QStringLiteral("1.2.840.10045.4.3.3"), p384Info);
    EXPECT_EQ(p384Info.keyAlgorithm, QStringLiteral("ECDSA-P384"));
    EXPECT_FALSE(p384Info.isWeakOrDeprecatedAlg);
    EXPECT_TRUE(p384Info.isCnsa2Aligned);

    // 5. OS CNG CNSA 2.0 probe (SHA-384 & ECDSA-P384 always present on Win10/11)
    const ZeroWallSecurity::SystemPqcStatus pqcSt = ZeroWallSecurity::probeSystemPqcStatus();
    EXPECT_TRUE(pqcSt.cngSha384);
    EXPECT_TRUE(pqcSt.cngEcdsaP384);
}
