#pragma once

#include <googletest.h>

#include <conf/app.h>
#include <conf/firewallconf.h>
#include <conf/speedlimit.h>
#include <engine/qos/qospolicymanager.h>
#include <engine/winfw/winfwbackend.h>
#include <manager/envmanager.h>
#include <util/conf/confbuffer.h>
#include <util/conf/confspeedlimitswalker.h>

#include "testconfwalkers.h"

namespace {

class TestSpeedLimits : public ConfSpeedLimitsWalker
{
public:
    explicit TestSpeedLimits(const QList<SpeedLimit> &limits) : m_limits(limits) { }

    bool walkSpeedLimits(const std::function<walkSpeedLimitsCallback> &func) const override
    {
        for (const SpeedLimit &limit : m_limits) {
            if (!func(limit))
                return false;
        }
        return true;
    }

private:
    QList<SpeedLimit> m_limits;
};

} // namespace

class EngineBackendsTest : public Test
{
};

TEST_F(EngineBackendsTest, qosComputesActiveOutboundPoliciesOnly)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setSpeedLimiterEnabled(true);

    App app1;
    app1.appId = 7;
    app1.appPath = "C:\\Windows\\System32\\curl.exe";
    app1.appOriginPath = app1.appPath;
    app1.outLimitEnabled = true;
    app1.speedLimits.out_limit_id = 1;

    App app2;
    app2.appId = 8;
    app2.appPath = "C:\\Windows\\System32\\ping.exe";
    app2.appOriginPath = app2.appPath;
    app2.outLimitEnabled = true;
    app2.speedLimits.out_limit_id = 2;

    TestApps appsWalker({ app1, app2 });
    EnvManager envManager;

    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, &appsWalker, &envManager));

    SpeedLimit lim1;
    lim1.limitId = 1;
    lim1.enabled = true;
    lim1.inbound = false;
    lim1.kbps = 500;

    SpeedLimit lim2;
    lim2.limitId = 2;
    lim2.enabled = false;
    lim2.inbound = false;
    lim2.kbps = 100;

    TestSpeedLimits limitsWalker({ lim1, lim2 });
    ConfBuffer limitsBuf;
    limitsBuf.writeSpeedLimits(limitsWalker, /*activeMask=*/0b01);

    const auto policies =
            QosPolicyManager::computeDesiredPolicies(confBuf.buffer(), limitsBuf.buffer());
    ASSERT_EQ(policies.size(), 1);
    ASSERT_EQ(policies[0].appId, 7u);
    ASSERT_EQ(policies[0].limitId, 1);
    ASSERT_EQ(policies[0].name, QStringLiteral("ZeroWall_App_7"));
    ASSERT_GT(policies[0].bitsPerSecond, 0ULL);

    // Disabled speed limiter produces zero QoS policies
    conf.setSpeedLimiterEnabled(false);
    ConfBuffer confDisabledBuf;
    ASSERT_TRUE(confDisabledBuf.writeConf(conf, &appsWalker, &envManager));
    ASSERT_TRUE(QosPolicyManager::computeDesiredPolicies(
                        confDisabledBuf.buffer(), limitsBuf.buffer())
                        .isEmpty());
}

TEST_F(EngineBackendsTest, winFwBackendDefaultsOffAndMapsApps)
{
    WinFwBackend backend;
    ASSERT_FALSE(backend.isOpen());

    IniOptions ini;
    ASSERT_FALSE(ini.winFirewallEnabled());

    FirewallConf conf;
    conf.setFilterEnabled(true);

    App blockedApp;
    blockedApp.appId = 10;
    blockedApp.appPath = "C:\\Windows\\System32\\notepad.exe";
    blockedApp.appOriginPath = blockedApp.appPath;
    blockedApp.blocked = true;

    App allowedApp;
    allowedApp.appId = 11;
    allowedApp.appPath = "C:\\Windows\\System32\\calc.exe";
    allowedApp.appOriginPath = allowedApp.appPath;
    allowedApp.blocked = false;
    allowedApp.blockInbound = true;

    TestApps appsWalker({ blockedApp, allowedApp });
    EnvManager envManager;

    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, &appsWalker, &envManager));

    const auto rules = WinFwBackend::mapRulesFromConf(confBuf.buffer());
    ASSERT_EQ(rules.size(), 4);

    bool foundBlockedOut = false;
    bool foundAllowedOut = false;
    bool foundAllowedBlockIn = false;

    for (const WinFwRuleSpec &r : rules) {
        ASSERT_TRUE(r.name.startsWith(QLatin1String(WinFwBackend::RuleNamePrefix)));
        if (r.name == QStringLiteral("ZeroWall_App_10_Out")) {
            foundBlockedOut = true;
            ASSERT_TRUE(r.block);
            ASSERT_FALSE(r.inbound);
        } else if (r.name == QStringLiteral("ZeroWall_App_11_Out")) {
            foundAllowedOut = true;
            ASSERT_FALSE(r.block);
            ASSERT_FALSE(r.inbound);
        } else if (r.name == QStringLiteral("ZeroWall_App_11_In")) {
            foundAllowedBlockIn = true;
            ASSERT_TRUE(r.block);
            ASSERT_TRUE(r.inbound);
        }
    }

    ASSERT_TRUE(foundBlockedOut);
    ASSERT_TRUE(foundAllowedOut);
    ASSERT_TRUE(foundAllowedBlockIn);
}
