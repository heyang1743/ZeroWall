#pragma once

#include <gtest/gtest.h>

#include <common/platform/icryptoprovider.h>
#include <driver/drivermanager.h>
#include <engine/network/networkprofilemanager.h>
#include <engine/risk/processriskanalyzer.h>
#include <platform/icodesignverifier.h>
#include <platform/ifirewallengine.h>
#include <platform/itelemetryprovider.h>
#include <platform/platformfactory.h>

namespace {

class MockFirewallEngine : public IFirewallEngine
{
public:
    QString name() const override { return QStringLiteral("MockEngine"); }
    bool isOpen() const override { return m_open; }
    quint32 errorCode() const override { return m_err; }
    bool isTamperGuardActive() const override { return true; }
    int verifyIntegrityAndHeal() override { return ++healCalls; }

    bool open() override
    {
        m_open = true;
        return true;
    }
    void close() override { m_open = false; }
    bool syncAll() override
    {
        ++syncAllCalls;
        return true;
    }

    bool updateConf(const QByteArray &buf, bool) override
    {
        m_confBuf = buf;
        ++confUpdates;
        return true;
    }
    bool updateApp(const QByteArray &, bool) override { return true; }
    bool updateZones(const QByteArray &buf, bool) override
    {
        m_zonesBuf = buf;
        return true;
    }
    bool updateHostIps(const QByteArray &) override { return true; }
    bool updateRules(const QByteArray &buf, bool) override
    {
        m_rulesBuf = buf;
        return true;
    }
    bool updateGroups(const QByteArray &buf, bool) override
    {
        m_groupsBuf = buf;
        return true;
    }
    bool updatePeriods(const QByteArray &) override { return true; }
    bool updateServices(const QByteArray &) override { return true; }

    bool addTempAllow(const WfpTempAllow &) override
    {
        ++tempAllowsAdded;
        return true;
    }
    bool removeTempAllowsForProcess(quint32) override { return true; }
    bool removeTempAllowsForFlowIds(const QVector<quint64> &) override { return true; }
    bool addDynamicApp(const WfpDynamicApp &) override { return true; }
    bool removeDynamicAppsForProcess(quint32) override { return true; }
    bool updateDomainIps(const QVector<WfpIp4Range> &, const QVector<WfpIp6Range> &,
            const QVector<WfpIp4Range> &, const QVector<WfpIp6Range> &) override
    {
        return true;
    }
    bool updateNetworkPolicies(const QVector<WfpPortServiceRule> &, const QVector<WfpIp4Range> &,
            const QVector<WfpIp6Range> &, bool) override
    {
        ++networkPolicySyncs;
        return true;
    }
    void purgeExpired() override { ++purgeCalls; }

    bool findMetaByFilterId(quint64, WfpFilterMeta &) const override { return false; }
    DriverCommon::ConnFilterResult evaluateConn(
            PFORT_CONF_META_CONN, const QString &) const override
    {
        return {};
    }
    bool findAppForPath(const QString &, FORT_CONF_APP_FIND_RESULT &) const override
    {
        return false;
    }

    const QByteArray &confBuffer() const override { return m_confBuf; }
    const QByteArray &zonesBuffer() const override { return m_zonesBuf; }
    const QByteArray &rulesBuffer() const override { return m_rulesBuf; }
    const QByteArray &groupsBuffer() const override { return m_groupsBuf; }

    bool m_open = false;
    quint32 m_err = 0;
    int healCalls = 0;
    int syncAllCalls = 0;
    int confUpdates = 0;
    int tempAllowsAdded = 0;
    int networkPolicySyncs = 0;
    int purgeCalls = 0;
    QByteArray m_confBuf;
    QByteArray m_zonesBuf;
    QByteArray m_rulesBuf;
    QByteArray m_groupsBuf;
};

class MockSecondaryFirewall : public ISecondaryFirewallSync
{
public:
    QString name() const override { return QStringLiteral("MockSecondaryFw"); }
    bool isOpen() const override { return m_open; }
    quint32 errorCode() const override { return 0; }
    bool open() override
    {
        m_open = true;
        return true;
    }
    void close() override { m_open = false; }
    bool syncAll() override { return true; }
    bool updateConf(const QByteArray &confBuf) override
    {
        lastConf = confBuf;
        return true;
    }

    bool m_open = false;
    QByteArray lastConf;
};

class MockQosEngine : public IQosPolicyEngine
{
public:
    QString backendName() const override { return QStringLiteral("MockQos"); }
    bool updateConf(const QByteArray &confBuf) override
    {
        lastConf = confBuf;
        return true;
    }
    bool updateSpeedLimits(const QByteArray &, bool) override
    {
        ++speedLimitUpdates;
        return true;
    }
    bool syncPolicies() override { return true; }
    void clearAllPolicies() override { ++clearedCalls; }
    int activePolicyCount() const override { return 0; }

    int speedLimitUpdates = 0;
    int clearedCalls = 0;
    QByteArray lastConf;
};

class MockTelemetryProvider : public ITelemetryProvider
{
public:
    QString backendName() const override { return QStringLiteral("MockTelemetry"); }
    bool start() override
    {
        m_running = true;
        return true;
    }
    void stop() override { m_running = false; }
    bool isRunning() const override { return m_running; }

    bool takePendingFlowTemplate(quint64 flowId, WfpTempAllow &outAllow) override
    {
        if (flowId == 42) {
            outAllow.flowId = 42;
            return true;
        }
        return false;
    }
    void discardPendingFlowTemplates(const QVector<quint64> &) override { ++discardCalls; }
    void refreshRunningDynamicApps() override { ++refreshDynCalls; }

    bool m_running = false;
    int discardCalls = 0;
    int refreshDynCalls = 0;
};

class MockCodeSignVerifier : public ICodeSignVerifier
{
public:
    QString backendName() const override { return QStringLiteral("MockCodeSign"); }
    CodeSignInfo verifyFile(const QString &filePath) override
    {
        ++verifyCalls;
        lastPath = filePath;
        return nextResult;
    }
    bool isTrustedPublisher(const QString &publisher, const QStringList &trusted) const override
    {
        return trusted.contains(publisher, Qt::CaseInsensitive);
    }
    void clearCache() override { ++clearCalls; }

    CodeSignInfo nextResult;
    QString lastPath;
    int verifyCalls = 0;
    int clearCalls = 0;
};

} // namespace

TEST(PalTest, platformCapabilitiesAndFactories)
{
    const PlatformCapabilities caps = PlatformFactory::capabilities();
    ASSERT_FALSE(caps.osName.isEmpty());
    ASSERT_FALSE(caps.firewallEngineName.isEmpty());
    ASSERT_FALSE(caps.telemetryBackendName.isEmpty());
    ASSERT_FALSE(caps.codeSignBackendName.isEmpty());
    ASSERT_FALSE(caps.ipcTransportName.isEmpty());
    ASSERT_FALSE(caps.serviceHostName.isEmpty());

    auto fw = PlatformFactory::createFirewallEngine();
    ASSERT_NE(fw, nullptr);
    ASSERT_FALSE(fw->name().isEmpty());

    auto sec = PlatformFactory::createSecondaryFirewallSync();
    ASSERT_NE(sec, nullptr);

    auto qos = PlatformFactory::createQosPolicyEngine();
    ASSERT_NE(qos, nullptr);

    auto tel = PlatformFactory::createTelemetryProvider(fw.get());
    ASSERT_NE(tel, nullptr);

    auto *cs = PlatformFactory::codeSignVerifier();
    ASSERT_NE(cs, nullptr);
    ASSERT_FALSE(cs->backendName().isEmpty());
}

TEST(PalTest, driverManagerDecoupledWithMockEngines)
{
    auto fw = std::make_unique<MockFirewallEngine>();
    auto sec = std::make_unique<MockSecondaryFirewall>();
    auto qos = std::make_unique<MockQosEngine>();
    auto tel = std::make_unique<MockTelemetryProvider>();

    auto *fwPtr = fw.get();
    auto *secPtr = sec.get();
    auto *qosPtr = qos.get();
    auto *telPtr = tel.get();

    DriverManager dm(std::move(fw), std::move(sec), std::move(qos), std::move(tel));
    ASSERT_FALSE(dm.isDeviceOpened());
    ASSERT_TRUE(dm.openDevice());
    ASSERT_TRUE(dm.isDeviceOpened());
    ASSERT_TRUE(fwPtr->isOpen());
    ASSERT_TRUE(telPtr->isRunning());
    ASSERT_EQ(fwPtr->networkPolicySyncs, 1);

    QByteArray conf("mock-conf-payload");
    ASSERT_TRUE(dm.writeConf(conf, /*onlyFlags=*/false));
    ASSERT_EQ(fwPtr->confUpdates, 1);
    ASSERT_EQ(qosPtr->lastConf, conf);
    ASSERT_EQ(secPtr->lastConf, conf);
    ASSERT_EQ(telPtr->refreshDynCalls, 1);

    QByteArray limits("limits");
    ASSERT_TRUE(dm.writeSpeedLimits(limits, false));
    ASSERT_EQ(qosPtr->speedLimitUpdates, 1);

    ASSERT_TRUE(dm.allowPendingFlows({ 42 }));
    ASSERT_EQ(fwPtr->tempAllowsAdded, 1);

    ASSERT_TRUE(dm.setWinFirewallEnabled(true));
    ASSERT_TRUE(secPtr->isOpen());
    ASSERT_TRUE(dm.setWinFirewallEnabled(false));
    ASSERT_FALSE(secPtr->isOpen());

    ASSERT_TRUE(dm.closeDevice());
    ASSERT_FALSE(dm.isDeviceOpened());
    ASSERT_FALSE(fwPtr->isOpen());
    ASSERT_FALSE(telPtr->isRunning());
    ASSERT_GE(qosPtr->clearedCalls, 1);
}

TEST(PalTest, codeSignVerifierDependencyInjection)
{
    MockCodeSignVerifier mock;
    mock.nextResult.isSigned = true;
    mock.nextResult.isValid = true;
    mock.nextResult.isCnsa2Aligned = true;
    mock.nextResult.keyBits = 3072;
    mock.nextResult.keyAlgorithm = QStringLiteral("RSA-3072");
    mock.nextResult.hashAlgorithm = QStringLiteral("SHA-384");
    mock.nextResult.publisher = QStringLiteral("ZeroWall Test Publisher");

    PlatformFactory::setCodeSignVerifierForTesting(&mock);
    ProcessRiskContext ctx;
    ctx.exePath = QStringLiteral("C:\\Program Files\\Example\\app.exe");
    ctx.hasPreloadedSignInfo = false;

    const ProcessRiskReport rep = ProcessRiskAnalyzer::analyze(ctx);
    PlatformFactory::setCodeSignVerifierForTesting(nullptr);

    ASSERT_EQ(mock.verifyCalls, 1);
    ASSERT_EQ(mock.lastPath, ctx.exePath);
    ASSERT_EQ(rep.level, RiskLevel::Trusted);
}

TEST(PalTest, portableCryptoProviderFacade)
{
    ASSERT_NE(ZeroWallCrypto::providerName(), nullptr);
    const auto pqc = ZeroWallCrypto::probeSystemPqc();
    ASSERT_TRUE(pqc.sha384);
    ASSERT_TRUE(pqc.ecdsaP384);

    const std::string rnd = ZeroWallCrypto::randomHexBytes(16);
    ASSERT_EQ(rnd.size(), 32u);

    const std::string key = ZeroWallCrypto::deriveIpcSessionKey(
            "srv-nonce", "cli-nonce", 1001, 2002, "aabbcc", "ddeeff");
    ASSERT_EQ(key.size(), ZeroWallCrypto::IpcSessionKeyBytes);

    const std::string mac1 = ZeroWallCrypto::computeIpcFrameMac(key, "C2S", 1, "{\"hello\":1}");
    const std::string mac2 = ZeroWallCrypto::computeIpcFrameMac(key, "C2S", 1, "{\"hello\":1}");
    const std::string mac3 = ZeroWallCrypto::computeIpcFrameMac(key, "C2S", 2, "{\"hello\":1}");
    ASSERT_EQ(mac1.size(), ZeroWallCrypto::IpcMacHexLen);
    ASSERT_TRUE(ZeroWallCrypto::constantTimeEquals(mac1, mac2));
    ASSERT_FALSE(ZeroWallCrypto::constantTimeEquals(mac1, mac3));

    std::string secret = "top-secret-key";
    ZeroWallCrypto::secureZeroString(secret);
    ASSERT_TRUE(secret.empty());
}

TEST(PalTest, networkProfileSwitchNoDeadlock)
{
    NetworkProfileManager npm;
    QStringList observedProfiles;

    // Re-enter activeProfile() / effectiveBlockInbound() synchronously on every signal
    // (mirrors ZeroWallApiServer::onStatusChanged -> handleStatusGet).
    QObject::connect(&npm, &NetworkProfileManager::networkStateChanged, &npm, [&] {
        observedProfiles.append(npm.activeProfile());
        (void) npm.effectiveBlockInbound();
        (void) npm.effectiveAutoStealth();
    });
    QObject::connect(&npm, &NetworkProfileManager::policyChanged, &npm, [&] {
        (void) npm.activeProfile();
    });

    QString err;
    ASSERT_TRUE(npm.setProfileForNetwork(QString(), QStringLiteral("work"), QString(), &err));
    ASSERT_EQ(npm.activeProfile(), QStringLiteral("work"));
    ASSERT_FALSE(npm.effectiveBlockInbound());

    ASSERT_TRUE(npm.setProfileForNetwork(QString(), QStringLiteral("public"), QString(), &err));
    ASSERT_EQ(npm.activeProfile(), QStringLiteral("public"));
    ASSERT_TRUE(npm.effectiveBlockInbound());
    ASSERT_TRUE(npm.effectiveAutoStealth());

    ASSERT_TRUE(npm.setProfileForNetwork(QString(), QStringLiteral("home"), QString(), &err));
    ASSERT_EQ(npm.activeProfile(), QStringLiteral("home"));
    ASSERT_FALSE(npm.effectiveBlockInbound());
    ASSERT_FALSE(npm.effectiveAutoStealth());

    ASSERT_EQ(observedProfiles.size(), 3);
}
