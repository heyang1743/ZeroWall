#pragma once

#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>

#include <googletest.h>

#include <common/processhardening.h>
#include <engine/security/securitymanager.h>
#include <engine/security/virustotalmanager.h>
#include <engine/update/appupdatemanager.h>
#include <rpc/zerowallapiserver.h>
#include <util/ioc/ioccontainer.h>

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
