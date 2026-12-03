#pragma once

#include <QCoreApplication>
#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTimer>

#include <googletest.h>

#include <common/processhardening.h>
#include <rpc/zerowallapiserver.h>

class ZeroWallApiTest : public Test
{
};

TEST_F(ZeroWallApiTest, pingAndErrorDispatch)
{
    ZeroWallApiServer server;

    QJsonObject pingReq;
    pingReq.insert("id", 42);
    pingReq.insert("method", "ping");

    const QJsonObject pingResp = server.dispatchRequest(pingReq);
    ASSERT_TRUE(pingResp.value("ok").toBool());
    ASSERT_EQ(pingResp.value("id").toInt(), 42);
    ASSERT_TRUE(pingResp.value("result").toObject().value("pong").toBool());
    ASSERT_FALSE(pingResp.value("result").toObject().value("version").toString().isEmpty());

    QJsonObject badReq;
    badReq.insert("id", 7);
    badReq.insert("method", "does.not.exist");
    const QJsonObject badResp = server.dispatchRequest(badReq);
    ASSERT_FALSE(badResp.value("ok").toBool());
    ASSERT_EQ(badResp.value("id").toInt(), 7);
    ASSERT_FALSE(badResp.value("error").toString().isEmpty());
}

TEST_F(ZeroWallApiTest, whitelistPresetsDispatch)
{
    ZeroWallApiServer server;

    QJsonObject req;
    req.insert("id", 2);
    req.insert("method", "whitelist.presets");

    const QJsonObject resp = server.dispatchRequest(req);
    ASSERT_TRUE(resp.value("ok").toBool());
    const QJsonArray cats = resp.value("result").toObject().value("categories").toArray();
    ASSERT_GE(cats.size(), 6);
}

TEST_F(ZeroWallApiTest, pipeRoundTrip)
{
    ZeroWallApiServer server;
    server.setStrictPeerAuth(false); // Allow UtilTest.exe to connect during unit test
    const QString pipeName = QStringLiteral("ZeroWallApiUnitTestPipe");
    ASSERT_TRUE(server.listen(pipeName));

    QLocalSocket client;
    client.connectToServer(pipeName);
    ASSERT_TRUE(client.waitForConnected(2000));

    QByteArray readBuf;
    auto readLine = [&](QByteArray &outLine) -> bool {
        QEventLoop loop;
        QTimer timeout;
        timeout.setSingleShot(true);
        QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
        QObject::connect(&client, &QLocalSocket::readyRead, &loop, &QEventLoop::quit);
        QObject::connect(&client, &QLocalSocket::disconnected, &loop, &QEventLoop::quit);
        timeout.start(3000);
        while (timeout.isActive()) {
            readBuf.append(client.readAll());
            const int nl = readBuf.indexOf('\n');
            if (nl >= 0) {
                outLine = readBuf.left(nl).trimmed();
                readBuf.remove(0, nl + 1);
                return true;
            }
            if (client.state() != QLocalSocket::ConnectedState)
                return false;
            loop.exec();
        }
        return false;
    };

    // 1. Complete mutual CNG HMAC-SHA256 handshake
    QByteArray line;
    ASSERT_TRUE(readLine(line));
    const QJsonObject ch = QJsonDocument::fromJson(line).object();
    ASSERT_EQ(ch.value("type").toString(), QStringLiteral("auth.challenge"));
    const std::string sid = ch.value("sessionId").toString().toStdString();
    const std::string serverNonce = ch.value("serverNonce").toString().toStdString();
    const std::string clientNonce = ZeroWallSecurity::randomHexBytes(32);
    const std::string selfSha =
            ZeroWallSecurity::computeFileSha256Hex(ZeroWallSecurity::currentExecutablePath());
    const uint32_t selfPid = static_cast<uint32_t>(GetCurrentProcessId());
    const std::string sessionKey = ZeroWallSecurity::deriveIpcSessionKey(
            serverNonce, clientNonce, selfPid, selfPid, selfSha, selfSha);
    ASSERT_EQ(sessionKey.size(), ZeroWallSecurity::IpcSessionKeyBytes);

    const std::string cProof = ZeroWallSecurity::computeIpcHandshakeProof(
            sessionKey, "C2S_AUTH", sid, serverNonce, clientNonce);
    const std::string expectedSProof = ZeroWallSecurity::computeIpcHandshakeProof(
            sessionKey, "S2C_AUTH", sid, clientNonce, serverNonce);

    QJsonObject hs;
    hs.insert("type", QStringLiteral("auth.handshake"));
    hs.insert("sessionId", QString::fromStdString(sid));
    hs.insert("clientNonce", QString::fromStdString(clientNonce));
    hs.insert("proof", QString::fromStdString(cProof));
    client.write(QJsonDocument(hs).toJson(QJsonDocument::Compact) + "\n");
    client.flush();

    ASSERT_TRUE(readLine(line));
    const QJsonObject okObj = QJsonDocument::fromJson(line).object();
    ASSERT_EQ(okObj.value("type").toString(), QStringLiteral("auth.ok"));
    ASSERT_TRUE(ZeroWallSecurity::constantTimeEquals(
            okObj.value("serverProof").toString().toStdString(), expectedSProof));

    // 2. Send signed seq=1 ping request and verify signed S2C response MAC
    const QByteArray innerReq = "{\"id\":99,\"method\":\"ping\"}";
    const std::string reqMac = ZeroWallSecurity::computeIpcFrameMac(sessionKey, "C2S", 1,
            std::string(innerReq.constData(), size_t(innerReq.size())));
    QJsonObject env;
    env.insert("seq", 1);
    env.insert("payload", QString::fromUtf8(innerReq));
    env.insert("mac", QString::fromStdString(reqMac));
    client.write(QJsonDocument(env).toJson(QJsonDocument::Compact) + "\n");
    client.flush();

    ASSERT_TRUE(readLine(line));
    ASSERT_EQ(server.clientCount(), 1);
    const QJsonObject respEnv = QJsonDocument::fromJson(line).object();
    const quint64 respSeq = quint64(respEnv.value("seq").toDouble(0));
    const QByteArray respPayload = respEnv.value("payload").toString().toUtf8();
    const std::string respMac = respEnv.value("mac").toString().toStdString();
    ASSERT_EQ(respSeq, 1u);
    ASSERT_TRUE(ZeroWallSecurity::constantTimeEquals(respMac,
            ZeroWallSecurity::computeIpcFrameMac(sessionKey, "S2C", respSeq,
                    std::string(respPayload.constData(), size_t(respPayload.size())))));

    const QJsonObject resp = QJsonDocument::fromJson(respPayload).object();
    ASSERT_TRUE(resp.value("ok").toBool());
    ASSERT_EQ(resp.value("id").toInt(), 99);
    ASSERT_TRUE(resp.value("result").toObject().value("pong").toBool());

    client.disconnectFromServer();
    server.close();
}

TEST_F(ZeroWallApiTest, historyAndStatsEmptySafeDispatch)
{
    ZeroWallApiServer server;

    const char *methods[] = {
        "status.get",
        "apps.list",
        "activity.snapshot",
        "connections.list",
        "zones.list",
        "netguard.allowList",
        "domains.list",
        "domains.presets",
        "update.status",
        "settings.get",
    };
    int id = 10;
    for (const char *m : methods) {
        QJsonObject req;
        req.insert("id", id++);
        req.insert("method", QString::fromLatin1(m));
        const QJsonObject resp = server.dispatchRequest(req);
        ASSERT_TRUE(resp.value("ok").toBool()) << "Method failed: " << m;
    }

    QJsonObject diagReq;
    diagReq.insert("id", 40);
    diagReq.insert("method", "diagnostics.checkWebsite");
    QJsonObject diagParams;
    diagParams.insert("target", "127.0.0.1");
    diagReq.insert("params", diagParams);
    const QJsonObject diagResp = server.dispatchRequest(diagReq);
    ASSERT_TRUE(diagResp.value("ok").toBool());
    ASSERT_EQ(diagResp.value("result").toObject().value("host").toString(),
            QStringLiteral("127.0.0.1"));

    QJsonObject statsReq;
    statsReq.insert("id", 50);
    statsReq.insert("method", "stats.topApps");
    QJsonObject statsParams;
    statsParams.insert("period", "today");
    statsReq.insert("params", statsParams);
    const QJsonObject statsResp = server.dispatchRequest(statsReq);
    ASSERT_TRUE(statsResp.value("ok").toBool());
    ASSERT_EQ(statsResp.value("result").toObject().value("period").toString(),
            QStringLiteral("today"));
}
