#pragma once

#include <QSignalSpy>

#include <googletest.h>

#include <conf/addressgroup.h>
#include <conf/app.h>
#include <conf/firewallconf.h>
#include <engine/wfp/hostiptable.h>
#include <engine/wfp/wfprulecompiler.h>
#include <engine/wfp/wfpweights.h>
#include <manager/envmanager.h>
#include <util/conf/confbuffer.h>
#include <util/net/iprange.h>
#include <util/net/netformatutil.h>
#include <util/net/portrange.h>

#include "testconfwalkers.h"

class WfpCompilerTest : public Test
{
};

TEST_F(WfpCompilerTest, weightTiersStrictlyOrdered)
{
    ASSERT_GT(WfpWeights::TierServiceHardPermit, WfpWeights::TierLoopbackAllow);
    ASSERT_GT(WfpWeights::TierLoopbackAllow, WfpWeights::TierBlockAll);
    ASSERT_GT(WfpWeights::TierBlockAll, WfpWeights::TierBlockDnsPorts);
    ASSERT_GT(WfpWeights::TierBlockDnsPorts, WfpWeights::TierBlockLanInet);
    ASSERT_GT(WfpWeights::TierBlockLanInet, WfpWeights::TierInetAllowList);
    ASSERT_GT(WfpWeights::TierInetAllowList, WfpWeights::TierInetBlockList);
    ASSERT_GT(WfpWeights::TierInetBlockList, WfpWeights::TierDomainBlock);
    ASSERT_GT(WfpWeights::TierDomainBlock, WfpWeights::TierGlobalPreBase);
    ASSERT_GT(WfpWeights::TierGlobalPreBase, WfpWeights::TierTempAllowOnce);
    ASSERT_GT(WfpWeights::TierTempAllowOnce, WfpWeights::TierTempAllowProc);
    ASSERT_GT(WfpWeights::TierTempAllowProc, WfpWeights::TierAppHardBlock);
    ASSERT_GT(WfpWeights::TierAppHardBlock, WfpWeights::TierAppZonesAccept);
    ASSERT_GT(WfpWeights::TierAppZonesAccept, WfpWeights::TierAppZonesReject);
    ASSERT_GT(WfpWeights::TierAppZonesReject, WfpWeights::TierAppDefaultAllow);
    ASSERT_GT(WfpWeights::TierAppDefaultAllow, WfpWeights::TierGlobalPostBase);
    ASSERT_GT(WfpWeights::TierGlobalPostBase, WfpWeights::TierFilterModeCatchAll);
}

TEST_F(WfpCompilerTest, inetAllowOverridesInetBlock)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setAddressListText(FirewallConf::AddressListAllowInet, QStringLiteral("1.1.1.1\n"));
    conf.setAddressListText(FirewallConf::AddressListBlockInet, QStringLiteral("1.1.1.0/24\n"));

    EnvManager envManager;
    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, nullptr, &envManager));

    WfpCompileInput input;
    input.drvConfIo = confBuf.data();
    input.nowUnixTime = 1000;

    const auto specs = WfpRuleCompiler::compile(input);
    quint64 allowWeight = 0;
    quint64 blockWeight = 0;
    for (const WfpFilterSpec &s : specs) {
        if (s.tag.startsWith("sys:inet_allow")) {
            allowWeight = s.weight;
        } else if (s.tag.startsWith("sys:inet_block")) {
            blockWeight = s.weight;
        }
    }
    ASSERT_GT(allowWeight, 0ULL);
    ASSERT_GT(blockWeight, 0ULL);
    ASSERT_GT(allowWeight, blockWeight);
}

TEST_F(WfpCompilerTest, filterDisabledProducesNoSpecs)
{
    FirewallConf conf;
    conf.setFilterEnabled(false);

    EnvManager envManager;
    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, nullptr, &envManager));

    WfpCompileInput input;
    input.drvConfIo = confBuf.data();
    input.nowUnixTime = 1000;

    const auto specs = WfpRuleCompiler::compile(input);
    ASSERT_TRUE(specs.isEmpty());
}

TEST_F(WfpCompilerTest, blockAllAndDnsForwarderSpecs)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setBlockTraffic(true);
    conf.setDnsForwarderEnabled(true);

    EnvManager envManager;
    ConfBuffer confBuf;
    ConfDriverState state;
    state.isService = true;
    ASSERT_TRUE(confBuf.writeConf(conf, nullptr, &envManager, state));

    WfpCompileInput input;
    input.drvConfIo = confBuf.data();
    input.nowUnixTime = 1000;
    input.fortServiceExePath = QStringLiteral("C:\\Program Files\\ZeroWall\\ZeroWall.exe");

    const auto specs = WfpRuleCompiler::compile(input);
    ASSERT_FALSE(specs.isEmpty());

    bool foundServicePermit = false;
    bool foundDnsLoopback = false;
    bool foundBlockAll = false;

    for (const WfpFilterSpec &s : specs) {
        if (s.tag.startsWith("sys:zerowall_service")) {
            foundServicePermit = true;
            ASSERT_EQ(s.action, WfpAction::Permit);
            ASSERT_TRUE(s.hardAction);
            ASSERT_EQ(s.weight, WfpWeights::TierServiceHardPermit);
        } else if (s.tag.startsWith("sys:dns_loopback")) {
            foundDnsLoopback = true;
            ASSERT_EQ(s.action, WfpAction::Permit);
            ASSERT_TRUE(s.hardAction);
            ASSERT_TRUE(s.loopbackOnly);
        } else if (s.tag.startsWith("sys:block_all")) {
            foundBlockAll = true;
            ASSERT_EQ(s.action, WfpAction::Block);
            ASSERT_EQ(s.weight, WfpWeights::TierBlockAll);
        }
    }

    ASSERT_TRUE(foundServicePermit);
    ASSERT_TRUE(foundDnsLoopback);
    ASSERT_TRUE(foundBlockAll);
}

TEST_F(WfpCompilerTest, dnsPortBlockingAndAskMode)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setDnsForwarderEnabled(true);
    conf.setBlockDnsPorts(true);
    conf.setFilterMode(FirewallConf::ModeAskToConnect);

    EnvManager envManager;
    ConfBuffer confBuf;
    ConfDriverState state;
    state.isService = true;
    ASSERT_TRUE(confBuf.writeConf(conf, nullptr, &envManager, state));

    WfpCompileInput input;
    input.drvConfIo = confBuf.data();
    input.nowUnixTime = 1000;

    const auto specs = WfpRuleCompiler::compile(input);

    bool foundDnsBlock53 = false;
    bool foundDotBlock853 = false;
    bool foundAskCatchAll = false;

    for (const WfpFilterSpec &s : specs) {
        if (s.tag.startsWith("sys:blk_dns_udp53")) {
            foundDnsBlock53 = true;
            ASSERT_EQ(s.action, WfpAction::Block);
            ASSERT_TRUE(s.nonLoopbackOnly);
            ASSERT_EQ(s.ipProto, 17);
            ASSERT_EQ(s.remotePorts.size(), 1);
            ASSERT_EQ(s.remotePorts[0].from, 53);
        } else if (s.tag.startsWith("sys:blk_dot_tcp853")) {
            foundDotBlock853 = true;
            ASSERT_EQ(s.action, WfpAction::Block);
            ASSERT_EQ(s.ipProto, 6);
            ASSERT_EQ(s.remotePorts[0].from, 853);
        } else if (s.tag.startsWith("sys:filter_mode")) {
            foundAskCatchAll = true;
            ASSERT_EQ(s.action, WfpAction::Block);
            ASSERT_TRUE(s.meta.ask);
            ASSERT_EQ(s.meta.reason, FORT_CONN_REASON_ASK_PENDING);
        }
    }

    ASSERT_TRUE(foundDnsBlock53);
    ASSERT_TRUE(foundDotBlock853);
    ASSERT_TRUE(foundAskCatchAll);
}

TEST_F(WfpCompilerTest, hostIpTableTtlAndZoneLookup)
{
    HostIpTable table;
    const quint32 ip1 = NetFormatUtil::textToIp4("93.184.216.34");
    const quint32 ip2 = NetFormatUtil::textToIp4("1.1.1.1");

    table.addHostIps(/*zonesMask=*/0b101, /*nameIds=*/{ 42ULL, 99ULL }, { ip1 }, {}, 60, 1000);
    table.addHostIps(/*zonesMask=*/0b010, /*nameIds=*/{}, { ip2 }, {}, 10, 1000);

    ASSERT_EQ(table.entryCount(), 2);
    ASSERT_EQ(table.hostZonesMaskForIp4(ip1, 1020), 0b101u);
    ASSERT_EQ(table.hostZonesMaskForIp4(ip2, 1020), 0u); // expired at 1010

    const auto nameIds = table.hostNameIdsForIp4(ip1, 1020);
    ASSERT_EQ(nameIds.size(), 2);

    QVector<WfpIp4Range> out4;
    QVector<WfpIp6Range> out6;
    table.ipsForZonesMask(0b001, out4, out6, 1020);
    ASSERT_EQ(out4.size(), 1);
    ASSERT_EQ(out4[0].from, ip1);

    table.purgeExpired(1020);
    ASSERT_EQ(table.entryCount(), 1);

    table.setValidZonesMask(0b000);
    ASSERT_EQ(table.hostZonesMaskForIp4(ip1, 1020), 0u);
    ASSERT_EQ(table.entryCount(), 1); // nameIds still active
}

TEST_F(WfpCompilerTest, filterSpecFingerprintDeterminism)
{
    WfpFilterSpec a;
    a.tag = "test:1";
    a.layer = WfpLayer::ConnectV4;
    a.action = WfpAction::Block;
    a.weight = WfpWeights::TierAppHardBlock;
    a.appPath = "C:\\Windows\\System32\\curl.exe";
    a.remoteIps4 = { { 0x01010101u, 0x01010101u } };

    WfpFilterSpec b = a;
    ASSERT_EQ(a.fingerprint(), b.fingerprint());

    b.action = WfpAction::Permit;
    ASSERT_NE(a.fingerprint(), b.fingerprint());
}

TEST_F(WfpCompilerTest, multiExeAppsStrideAndOverrides)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setFilterMode(FirewallConf::ModeAskToConnect);
    conf.setupDefaultAddressGroups();

    // Intentionally mix odd and even path lengths to verify unaligned FORT_APP_ENTRY stride
    App a1;
    a1.appId = 1;
    a1.appOriginPath = "C:\\Apps\\a.exe";
    a1.appPath = "c:\\apps\\a.exe";
    a1.blocked = false;

    App a2;
    a2.appId = 2;
    a2.appOriginPath = "C:\\Apps\\bb.exe";
    a2.appPath = "c:\\apps\\bb.exe";
    a2.blocked = true;

    App a3;
    a3.appId = 3;
    a3.appOriginPath = "C:\\Apps\\ccc.exe";
    a3.appPath = "c:\\apps\\ccc.exe";
    a3.blocked = false;

    App a4;
    a4.appId = 4;
    a4.appOriginPath = "\\svchost\\Dnscache";
    a4.appPath = "\\svchost\\dnscache";
    a4.blocked = false;

    TestApps walker({ a1, a2, a3, a4 });

    EnvManager envManager;
    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, &walker, &envManager));

    // Override a2 from Blocked -> Allowed via dynamicApps, and remove a3 via removedAppKeys
    WfpDynamicApp dynOverride;
    dynOverride.processId = 0;
    dynOverride.exePath = "C:\\Apps\\bb.exe";
    dynOverride.appData.app_id = 2;
    dynOverride.appData.flags.found = 1;
    dynOverride.appData.flags.blocked = 0;

    WfpCompileInput input;
    input.drvConfIo = confBuf.data();
    input.nowUnixTime = 1000;
    input.dynamicApps.append(dynOverride);
    input.removedAppKeys.insert(QStringLiteral("exe:c:\\apps\\ccc.exe"));

    const auto specs = WfpRuleCompiler::compile(input);

    bool foundA1Allow = false;
    bool foundA2Block = false;
    bool foundA2Allow = false;
    bool foundA3 = false;
    bool foundDnscacheAllow = false;
    bool foundLanAllow = false;

    for (const WfpFilterSpec &s : specs) {
        if (s.tag.startsWith("sys:allow_lan")) {
            foundLanAllow = true;
            ASSERT_EQ(s.action, WfpAction::Permit);
        }
        if (s.appPath.compare("C:\\Apps\\a.exe", Qt::CaseInsensitive) == 0) {
            foundA1Allow = (s.action == WfpAction::Permit);
        }
        if (s.appPath.compare("C:\\Apps\\bb.exe", Qt::CaseInsensitive) == 0) {
            if (s.action == WfpAction::Block) {
                foundA2Block = true;
            } else {
                foundA2Allow = true;
            }
        }
        if (s.appPath.compare("C:\\Apps\\ccc.exe", Qt::CaseInsensitive) == 0) {
            foundA3 = true;
        }
        if (s.serviceName.compare("Dnscache", Qt::CaseInsensitive) == 0) {
            foundDnscacheAllow = (s.action == WfpAction::Permit);
        }
    }

    ASSERT_TRUE(foundLanAllow);
    ASSERT_TRUE(foundA1Allow);
    ASSERT_FALSE(foundA2Block);
    ASSERT_TRUE(foundA2Allow);
    ASSERT_FALSE(foundA3);
    ASSERT_TRUE(foundDnscacheAllow);
}

TEST_F(WfpCompilerTest, allowAllModeEmitsPermitCatchAll)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setFilterMode(FirewallConf::ModeAllowAll);

    EnvManager envManager;
    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, nullptr, &envManager));

    WfpCompileInput input;
    input.drvConfIo = confBuf.data();
    input.nowUnixTime = 1000;

    const auto specs = WfpRuleCompiler::compile(input);
    bool foundCatchAllPermit = false;
    for (const WfpFilterSpec &s : specs) {
        if (s.tag.startsWith("sys:filter_mode")) {
            foundCatchAllPermit = true;
            ASSERT_EQ(s.action, WfpAction::Permit);
            ASSERT_FALSE(s.meta.ask);
        }
    }
    ASSERT_TRUE(foundCatchAllPermit);
}

TEST_F(WfpCompilerTest, extractAddrListSoALayoutMatchesExactCidrsWithoutGapBleeding)
{
    // Reproduces the Spamhaus DROP multi-CIDR SoA vs AoS regression where reading
    // FORT_CONF_ADDR_LIST pairs as interleaved [from, to] corrupted CIDR blocks into
    // giant gap-spanning ranges blocking Microsoft, Bilibili, DNS, and proxy IPs.
    IpRange range;
    ASSERT_TRUE(range.fromText(QStringLiteral(
            "1.10.16.0/20\n"
            "1.19.0.0/16\n"
            "14.128.32.0/20\n"
            "223.254.0.0/16\n"
            "1.2.3.4\n"
            "2001:db8:1::/48\n"
            "2001:db8:9::/48\n")));

    ConfBuffer zoneBuf;
    zoneBuf.writeZone(range);

    QVector<WfpIp4Range> ip4s;
    QVector<WfpIp6Range> ip6s;
    WfpRuleCompiler::extractAddrList(
            reinterpret_cast<PCFORT_CONF_ADDR_LIST>(zoneBuf.data()), ip4s, ip6s);

    ASSERT_EQ(ip4s.size(), 5); // 1 single IP + 4 CIDR ranges
    for (const WfpIp4Range &r : ip4s) {
        ASSERT_LE(r.from, r.to);
    }

    auto matchesIp4 = [&](const char *ipText) {
        const quint32 ip = NetFormatUtil::textToIp4(ipText);
        for (const WfpIp4Range &r : ip4s) {
            if (ip >= r.from && ip <= r.to)
                return true;
        }
        return false;
    };

    // Exact listed targets MUST match
    EXPECT_TRUE(matchesIp4("1.2.3.4"));
    EXPECT_TRUE(matchesIp4("1.10.16.1"));
    EXPECT_TRUE(matchesIp4("1.10.31.254"));
    EXPECT_TRUE(matchesIp4("1.19.255.255"));
    EXPECT_TRUE(matchesIp4("14.128.47.1"));
    EXPECT_TRUE(matchesIp4("223.254.12.34"));

    // Gap IPs between listed CIDRs MUST NOT match
    EXPECT_FALSE(matchesIp4("1.15.0.1"));
    EXPECT_FALSE(matchesIp4("13.107.21.200"));
    EXPECT_FALSE(matchesIp4("20.112.250.133"));
    EXPECT_FALSE(matchesIp4("114.114.114.114"));
    EXPECT_FALSE(matchesIp4("198.18.0.237"));
    EXPECT_FALSE(matchesIp4("223.5.5.5"));

    // IPv6 CIDR ranges must also preserve SoA from/to boundaries without bleeding into gaps
    ASSERT_EQ(ip6s.size(), 2);
    for (const WfpIp6Range &r : ip6s) {
        ASSERT_LE(std::memcmp(r.from.data(), r.to.data(), 16), 0);
    }

    auto matchesIp6 = [&](const char *ipText) {
        bool ok = false;
        const ip6_addr_t ip = NetFormatUtil::textToIp6(QString::fromLatin1(ipText), &ok);
        if (!ok)
            return false;
        for (const WfpIp6Range &r : ip6s) {
            if (std::memcmp(ip.data, r.from.data(), 16) >= 0
                    && std::memcmp(ip.data, r.to.data(), 16) <= 0)
                return true;
        }
        return false;
    };

    EXPECT_TRUE(matchesIp6("2001:db8:1::1"));
    EXPECT_TRUE(matchesIp6("2001:db8:9::ffff"));
    EXPECT_FALSE(matchesIp6("2001:db8:5::1"));
}

TEST_F(WfpCompilerTest, compiledLanAndMultiCidrAllowBlockRangesStayValid)
{
    FirewallConf conf;
    conf.setFilterEnabled(true);
    conf.setupDefaultAddressGroups();
    conf.setAddressListText(FirewallConf::AddressListAllowInet,
            QStringLiteral("13.107.0.0/16\n20.112.0.0/16\n198.18.0.0/15\n"));
    conf.setAddressListText(FirewallConf::AddressListBlockInet,
            QStringLiteral("1.10.16.0/20\n1.19.0.0/16\n14.128.32.0/20\n"));

    EnvManager envManager;
    ConfBuffer confBuf;
    ASSERT_TRUE(confBuf.writeConf(conf, nullptr, &envManager));

    WfpCompileInput input;
    input.drvConfIo = confBuf.data();
    input.nowUnixTime = 1000;

    const auto specs = WfpRuleCompiler::compile(input);
    bool foundLan = false;
    bool foundAllow = false;
    bool foundBlock = false;

    for (const WfpFilterSpec &s : specs) {
        for (const WfpIp4Range &r : s.remoteIps4) {
            ASSERT_LE(r.from, r.to) << "Inverted IPv4 range in filter " << s.tag.toStdString();
        }
        for (const WfpIp6Range &r : s.remoteIps6) {
            ASSERT_LE(std::memcmp(r.from.data(), r.to.data(), 16), 0)
                    << "Inverted IPv6 range in filter " << s.tag.toStdString();
        }
        if (s.tag.startsWith("sys:allow_lan:c4_")) {
            foundLan = true;
            // Verify public IP 8.8.8.8 is NEVER accidentally included in Allow LAN
            const quint32 googleDns = NetFormatUtil::textToIp4("8.8.8.8");
            for (const WfpIp4Range &r : s.remoteIps4) {
                EXPECT_FALSE(googleDns >= r.from && googleDns <= r.to);
            }
        } else if (s.tag.startsWith("sys:inet_allow:c4_")) {
            foundAllow = true;
            ASSERT_EQ(s.remoteIps4.size(), 3);
            EXPECT_EQ(s.remoteIps4[0].from, NetFormatUtil::textToIp4("13.107.0.0"));
            EXPECT_EQ(s.remoteIps4[0].to, NetFormatUtil::textToIp4("13.107.255.255"));
            EXPECT_EQ(s.remoteIps4[1].from, NetFormatUtil::textToIp4("20.112.0.0"));
            EXPECT_EQ(s.remoteIps4[1].to, NetFormatUtil::textToIp4("20.112.255.255"));
            EXPECT_EQ(s.remoteIps4[2].from, NetFormatUtil::textToIp4("198.18.0.0"));
            EXPECT_EQ(s.remoteIps4[2].to, NetFormatUtil::textToIp4("198.19.255.255"));
        } else if (s.tag.startsWith("sys:inet_block:c4_")) {
            foundBlock = true;
            ASSERT_EQ(s.remoteIps4.size(), 3);
            EXPECT_EQ(s.remoteIps4[0].from, NetFormatUtil::textToIp4("1.10.16.0"));
            EXPECT_EQ(s.remoteIps4[0].to, NetFormatUtil::textToIp4("1.10.31.255"));
            EXPECT_EQ(s.remoteIps4[1].from, NetFormatUtil::textToIp4("1.19.0.0"));
            EXPECT_EQ(s.remoteIps4[1].to, NetFormatUtil::textToIp4("1.19.255.255"));
            EXPECT_EQ(s.remoteIps4[2].from, NetFormatUtil::textToIp4("14.128.32.0"));
            EXPECT_EQ(s.remoteIps4[2].to, NetFormatUtil::textToIp4("14.128.47.255"));
        }
    }

    ASSERT_TRUE(foundLan);
    ASSERT_TRUE(foundAllow);
    ASSERT_TRUE(foundBlock);
}
