#pragma once

#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <googletest.h>

#include <conf/firewallconf.h>
#include <engine/network/networkprofilemanager.h>
#include <engine/network/portservicemanager.h>
#include <engine/wfp/wfprulecompiler.h>
#include <engine/wfp/wfpweights.h>
#include <manager/envmanager.h>
#include <rpc/zerowallapiserver.h>
#include <util/conf/confbuffer.h>
#include <util/ioc/ioccontainer.h>

class NetworkPortTest : public Test
{
};

TEST_F(NetworkPortTest, parsePortSpecsValidAndMerging)
{
    bool ok = false;
    const auto r1 = PortServiceManager::parsePortSpecs(QStringLiteral("445, 137-139, 138"), &ok);
    ASSERT_TRUE(ok);
    ASSERT_EQ(r1.size(), 2);
    EXPECT_EQ(r1[0].from, 137);
    EXPECT_EQ(r1[0].to, 139);
    EXPECT_EQ(r1[1].from, 445);
    EXPECT_EQ(r1[1].to, 445);

    const auto r2 = PortServiceManager::parsePortSpecs(QStringLiteral("80; 81, 82-85"), &ok);
    ASSERT_TRUE(ok);
    ASSERT_EQ(r2.size(), 1);
    EXPECT_EQ(r2[0].from, 80);
    EXPECT_EQ(r2[0].to, 85);

    const auto bad1 = PortServiceManager::parsePortSpecs(QStringLiteral("0, 70000"), &ok);
    EXPECT_FALSE(ok);
    EXPECT_TRUE(bad1.isEmpty());

    const auto bad2 = PortServiceManager::parsePortSpecs(QStringLiteral("500-400"), &ok);
    EXPECT_FALSE(ok);
    EXPECT_TRUE(bad2.isEmpty());
}

TEST_F(NetworkPortTest, portServiceCrudPersistenceAndNoiseFilter)
{
    QTemporaryDir dir;
    ASSERT_TRUE(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("port_services.json"));

    PortServiceManager mgr(path);
    mgr.setUp();

    // Built-in presets exist and default noise filter covers NetBIOS/SSDP/mDNS/LLMNR
    EXPECT_GE(mgr.rules().size(), 8);
    EXPECT_TRUE(mgr.noiseIgnoreEnabled());
    EXPECT_TRUE(mgr.isNoisePort(137));
    EXPECT_TRUE(mgr.isNoisePort(139));
    EXPECT_TRUE(mgr.isNoisePort(1900));
    EXPECT_TRUE(mgr.isNoisePort(5353));
    EXPECT_FALSE(mgr.isNoisePort(443));

    // Toggle built-in SMB preset
    QString err;
    ASSERT_TRUE(mgr.toggleRule(QStringLiteral("smb"), true, QStringLiteral("lan_only"), err));
    EXPECT_FALSE(mgr.deleteRule(QStringLiteral("smb"), err)); // Built-in cannot be deleted

    // Add custom rule
    PortServiceRule custom;
    custom.name = QStringLiteral("Dev API");
    custom.protocol = QStringLiteral("tcp");
    custom.ports = QStringLiteral("8080, 8000-8002");
    custom.direction = QStringLiteral("in");
    custom.action = QStringLiteral("block");
    custom.enabled = true;
    ASSERT_TRUE(mgr.upsertRule(custom, err)) << err.toStdString();

    const auto active = mgr.compiledActiveRules();
    ASSERT_EQ(active.size(), 2);

    // Reload from disk and verify persistence
    PortServiceManager reloaded(path);
    reloaded.setUp();
    EXPECT_EQ(reloaded.compiledActiveRules().size(), 2);

    // Disable noise filter
    ASSERT_TRUE(reloaded.setNoiseFilter(false, QString(), err));
    EXPECT_FALSE(reloaded.isNoisePort(5353));
}

TEST_F(NetworkPortTest, networkProfileCidrAndPublicPolicy)
{
    WfpIp4Range r4;
    ASSERT_TRUE(NetworkProfileManager::parseCidrV4(QStringLiteral("192.168.10.5/24"), r4));
    EXPECT_EQ(r4.from, 0xC0A80A00u);
    EXPECT_EQ(r4.to, 0xC0A80AFFu);
    EXPECT_FALSE(NetworkProfileManager::parseCidrV4(QStringLiteral("192.168.10.1/33"), r4));

    WfpIp6Range r6;
    ASSERT_TRUE(NetworkProfileManager::parseCidrV6(QStringLiteral("fe80::1/10"), r6));
    EXPECT_EQ(r6.from[0], 0xFE);
    EXPECT_EQ(r6.from[1], 0x80);
    EXPECT_EQ(r6.to[1], 0xBF);

    QTemporaryDir dir;
    ASSERT_TRUE(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("network_profiles.json"));

    NetworkProfileManager npm(path);
    QString err;
    ASSERT_TRUE(npm.setPolicy(/*autoFollow=*/false, /*autoStealth=*/true, /*blockIn=*/true));
    ASSERT_TRUE(npm.setProfileForNetwork(QString(), QStringLiteral("public"), QString(), &err));
    EXPECT_EQ(npm.activeProfile(), QStringLiteral("public"));
    EXPECT_TRUE(npm.effectiveBlockInbound());
    EXPECT_TRUE(npm.effectiveAutoStealth());

    ASSERT_TRUE(npm.addTrustedSubnet(QStringLiteral("10.8.0.0/24"), err));
    QVector<WfpIp4Range> lan4;
    QVector<WfpIp6Range> lan6;
    npm.effectiveTrustedLanRanges(lan4, lan6);
    bool foundCustom = false;
    for (const auto &r : lan4) {
        if (r.from == 0x0A080000u && r.to == 0x0A0800FFu)
            foundCustom = true;
    }
    EXPECT_TRUE(foundCustom);

    // Reload from disk
    NetworkProfileManager npm2(path);
    npm2.setUp();
    EXPECT_TRUE(npm2.policy().trustedSubnets.contains(QStringLiteral("10.8.0.0/24")));
}

TEST_F(NetworkPortTest, wfpCompilerCompilesPortServicesAndPublicInboundBlock)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setFilterMode(FirewallConf::ModeAutoLearn);

    EnvManager envManager;
    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, nullptr, &envManager));

    WfpPortServiceRule smbRule;
    smbRule.id = QStringLiteral("smb");
    smbRule.name = QStringLiteral("SMB");
    smbRule.protoMask = 0x1; // TCP
    smbRule.inbound = true;
    smbRule.outbound = false;
    smbRule.action = QStringLiteral("lan_only");
    smbRule.ports = { WfpPortRange { 445, 445 } };

    WfpPortServiceRule rdpBlock;
    rdpBlock.id = QStringLiteral("rdp");
    rdpBlock.name = QStringLiteral("RDP");
    rdpBlock.protoMask = 0x3; // TCP + UDP
    rdpBlock.inbound = true;
    rdpBlock.outbound = false;
    rdpBlock.action = QStringLiteral("block");
    rdpBlock.ports = { WfpPortRange { 3389, 3389 } };

    WfpCompileInput in;
    in.drvConfIo = confBuf.data();
    in.portServiceRules = { smbRule, rdpBlock };
    in.publicBlockInbound = true;

    const QVector<WfpFilterSpec> specs = WfpRuleCompiler::compile(in);

    bool foundSmbLanPermitV4 = false;
    bool foundSmbNonLanBlockV4 = false;
    bool foundRdpTcpBlock = false;
    bool foundRdpUdpBlock = false;
    bool foundPublicBlockV4 = false;
    bool foundPublicBlockV6 = false;

    for (const auto &s : specs) {
        if (s.tag.startsWith(QLatin1String("ps:smb:tcp:in:lan")) && s.layer == WfpLayer::AcceptV4) {
            foundSmbLanPermitV4 = (s.action == WfpAction::Permit && s.ipProto == 6
                    && !s.remoteIps4.isEmpty() && s.localPorts.size() == 1
                    && s.localPorts[0].from == 445
                    && s.weight > WfpWeights::TierPortServiceBlock);
        }
        if (s.tag.startsWith(QLatin1String("ps:smb:tcp:in:nonlan"))
                && s.layer == WfpLayer::AcceptV4) {
            foundSmbNonLanBlockV4 =
                    (s.action == WfpAction::Block && s.hardAction && s.nonLoopbackOnly);
        }
        if (s.tag.startsWith(QLatin1String("ps:rdp:tcp:in:block"))
                && s.layer == WfpLayer::AcceptV4) {
            foundRdpTcpBlock = (s.action == WfpAction::Block && s.ipProto == 6 && s.hardAction);
        }
        if (s.tag.startsWith(QLatin1String("ps:rdp:udp:in:block"))
                && s.layer == WfpLayer::AcceptV4) {
            foundRdpUdpBlock = (s.action == WfpAction::Block && s.ipProto == 17 && s.hardAction);
        }
        if (s.tag == QLatin1String("netprofile:public:block_in:i4")) {
            foundPublicBlockV4 = (s.action == WfpAction::Block && s.hardAction && s.nonLoopbackOnly
                    && s.weight == WfpWeights::TierPublicInboundBlock);
        }
        if (s.tag == QLatin1String("netprofile:public:block_in:i6")) {
            foundPublicBlockV6 = (s.action == WfpAction::Block && s.hardAction && s.nonLoopbackOnly
                    && s.weight == WfpWeights::TierPublicInboundBlock);
        }
    }

    EXPECT_TRUE(foundSmbLanPermitV4);
    EXPECT_TRUE(foundSmbNonLanBlockV4);
    EXPECT_TRUE(foundRdpTcpBlock);
    EXPECT_TRUE(foundRdpUdpBlock);
    EXPECT_TRUE(foundPublicBlockV4);
    EXPECT_TRUE(foundPublicBlockV6);
}

TEST_F(NetworkPortTest, configBackupExportImportAndTamperRejection)
{
    QTemporaryDir dir;
    ASSERT_TRUE(dir.isValid());

    IocContainer ioc;
    ioc.pinToThread();

    auto *npm = new NetworkProfileManager(dir.filePath(QStringLiteral("network_profiles.json")));
    auto *psm = new PortServiceManager(dir.filePath(QStringLiteral("port_services.json")));
    ioc.setService(npm);
    ioc.setService(psm);
    npm->setUp();
    psm->setUp();

    QString err;
    ASSERT_TRUE(npm->addTrustedSubnet(QStringLiteral("172.22.0.0/16"), err));
    ASSERT_TRUE(psm->toggleRule(QStringLiteral("rdp"), true, QStringLiteral("block"), err));

    ZeroWallApiServer api;
    api.setStrictPeerAuth(false);

    // 1. Export backup
    QJsonObject expReq;
    expReq.insert("id", 1);
    expReq.insert("method", "config.export");
    const QJsonObject expResp = api.dispatchRequest(expReq);
    ASSERT_TRUE(expResp.value("ok").toBool());
    QJsonObject backup = expResp.value("result").toObject().value("backup").toObject();
    ASSERT_EQ(backup.value("schemaVersion").toInt(), 1);
    ASSERT_FALSE(backup.value("sha256").toString().isEmpty());

    // 2. Tamper SHA-256 -> import must fail closed
    QJsonObject tampered = backup;
    tampered.insert("sha256", QString(64, QLatin1Char('0')));
    QJsonObject badImpReq;
    badImpReq.insert("id", 2);
    badImpReq.insert("method", "config.import");
    QJsonObject badParams;
    badParams.insert("backup", tampered);
    badImpReq.insert("params", badParams);
    const QJsonObject badResp = api.dispatchRequest(badImpReq);
    EXPECT_FALSE(badResp.value("ok").toBool());

    // 2b. Dry-run preview validates SHA-256 and reports counts without mutating state
    QJsonObject dryReq;
    dryReq.insert("id", 20);
    dryReq.insert("method", "config.import");
    QJsonObject dryParams;
    dryParams.insert("backup", backup);
    dryParams.insert("dryRun", true);
    dryReq.insert("params", dryParams);
    const QJsonObject dryResp = api.dispatchRequest(dryReq);
    ASSERT_TRUE(dryResp.value("ok").toBool());
    const QJsonObject dryRes = dryResp.value("result").toObject();
    EXPECT_TRUE(dryRes.value("dryRun").toBool());
    EXPECT_TRUE(dryRes.value("valid").toBool());
    EXPECT_EQ(dryRes.value("activePortRulesCount").toInt(), 1);
    EXPECT_EQ(dryRes.value("trustedSubnetsCount").toInt(), 1);

    // 3. Mutate state, then restore valid backup
    ASSERT_TRUE(psm->toggleRule(QStringLiteral("rdp"), false, QStringLiteral("allow"), err));
    EXPECT_TRUE(psm->compiledActiveRules().isEmpty());

    QJsonObject impReq;
    impReq.insert("id", 3);
    impReq.insert("method", "config.import");
    QJsonObject impParams;
    impParams.insert("backup", backup);
    impReq.insert("params", impParams);
    const QJsonObject impResp = api.dispatchRequest(impReq);
    ASSERT_TRUE(impResp.value("ok").toBool())
            << impResp.value("error").toString().toStdString();

    EXPECT_EQ(psm->compiledActiveRules().size(), 1);
    EXPECT_TRUE(npm->policy().trustedSubnets.contains(QStringLiteral("172.22.0.0/16")));
}
