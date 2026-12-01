#pragma once

#include <QCoreApplication>
#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTimer>

#include <googletest.h>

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

    client.write("{\"id\":99,\"method\":\"ping\"}\n");
    client.flush();

    QByteArray reply;
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&client, &QLocalSocket::readyRead, &loop, [&] {
        reply.append(client.readAll());
        if (reply.contains('\n')) {
            loop.quit();
        }
    });
    timeout.start(3000);
    if (!reply.contains('\n')) {
        loop.exec();
    }

    ASSERT_EQ(server.clientCount(), 1);
    ASSERT_TRUE(reply.contains('\n'));
    const QJsonObject resp = QJsonDocument::fromJson(reply.trimmed()).object();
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
