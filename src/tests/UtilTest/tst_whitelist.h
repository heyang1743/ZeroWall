#pragma once

#include <QFileInfo>

#include <googletest.h>

#include <engine/risk/processriskanalyzer.h>
#include <engine/whitelist/whitelistmanager.h>
#include <model/zonesourcewrapper.h>
#include <task/taskzonedownloader.h>
#include <util/codesignutil.h>
#include <util/net/iprange.h>

class WhitelistTest : public Test
{
};

TEST_F(WhitelistTest, loadPresetCategoriesAndPublishers)
{
    const auto categories = WhitelistManager::loadPresetCategories();
    ASSERT_GE(categories.size(), 6);

    bool foundCore = false;
    bool foundBrowsers = false;
    bool foundDev = false;
    for (const WhitelistCategory &cat : categories) {
        ASSERT_FALSE(cat.id.isEmpty());
        ASSERT_FALSE(cat.name.isEmpty());
        ASSERT_FALSE(cat.entries.isEmpty());
        if (cat.id == QLatin1String("windows-core")) {
            foundCore = true;
            ASSERT_TRUE(cat.defaultSelected);
        } else if (cat.id == QLatin1String("browsers")) {
            foundBrowsers = true;
        } else if (cat.id == QLatin1String("dev-tools")) {
            foundDev = true;
        }
    }

    ASSERT_TRUE(foundCore);
    ASSERT_TRUE(foundBrowsers);
    ASSERT_TRUE(foundDev);

    const QStringList publishers = WhitelistManager::loadTrustedPublishers();
    ASSERT_GE(publishers.size(), 20);
    ASSERT_TRUE(CodeSignUtil::isTrustedPublisher("Microsoft Corporation", publishers));
    ASSERT_TRUE(CodeSignUtil::isTrustedPublisher(
            "Tencent Technology(Shenzhen) Company Limited", publishers));
    ASSERT_TRUE(CodeSignUtil::isTrustedPublisher("Google LLC", publishers));
    ASSERT_FALSE(CodeSignUtil::isTrustedPublisher("Unknown Malware Author", publishers));
}

TEST_F(WhitelistTest, verifyWindowsSystemBinarySignature)
{
    const QString cmdPath = QStringLiteral("C:\\Windows\\System32\\cmd.exe");
    ASSERT_TRUE(QFileInfo::exists(cmdPath));

    CodeSignUtil::clearCache();
    const CodeSignInfo info = CodeSignUtil::verifyFile(cmdPath);
    ASSERT_TRUE(info.isSigned);
    ASSERT_TRUE(info.isValid);
    ASSERT_TRUE(info.isMicrosoft);
    ASSERT_FALSE(info.publisher.isEmpty());

    ASSERT_TRUE(WhitelistManager::isAutoTrustedBySignature(cmdPath, /*trustMicrosoft=*/true,
            /*trustKnownPublishers=*/false));
    ASSERT_FALSE(WhitelistManager::isAutoTrustedBySignature(cmdPath, /*trustMicrosoft=*/false,
            /*trustKnownPublishers=*/false));

    const CodeSignInfo missing = CodeSignUtil::verifyFile("C:\\NonExistent\\fake_12345.exe");
    ASSERT_FALSE(missing.isSigned);
    ASSERT_FALSE(missing.isValid);
}

TEST_F(WhitelistTest, localScannersSafeExecution)
{
    const auto active = WhitelistManager::scanActiveNetworkApps();
    for (const WhitelistEntry &e : active) {
        ASSERT_FALSE(e.path.isEmpty());
    }

    const auto winfw = WhitelistManager::scanWindowsFirewallAllowedApps();
    for (const WhitelistEntry &e : winfw) {
        ASSERT_FALSE(e.path.isEmpty());
    }
}

TEST_F(WhitelistTest, threatIntelZoneFeedsParseCleanly)
{
    TaskZoneDownloader dl;
    dl.setPattern(QStringLiteral("^\\s*(\\[?[A-Fa-f\\d:.]+\\]?\\s*[\\/-]?\\s*\\S*)"));
    dl.setEmptyNetMask(32);

    const QString sample = QStringLiteral("; Spamhaus DROP List\n"
                                          "# Abuse.ch Feodo Tracker\n"
                                          "1.10.16.0/20 ; SBL256894\n"
                                          "162.243.103.246\n"
                                          "178.62.3.223\r\n");

    QString checksum;
    const auto list = dl.parseAddresses(sample, checksum);
    ASSERT_EQ(list.size(), 3);
    ASSERT_FALSE(checksum.isEmpty());

    IpRange ipRange;
    ipRange.setEmptyNetMask(32);
    ASSERT_TRUE(ipRange.fromList(list, /*sort=*/true));
    ASSERT_EQ(ipRange.ip4Size(), 2);
    ASSERT_EQ(ipRange.pair4Size(), 1);

    // Regression: ensure all curated threat intelligence feed codes map to distinct non-text IDs
    ASSERT_EQ(ZoneSourceWrapper::idByCode("feodo_tracker"), ZoneSourceWrapper::SourceFeodoTracker);
    ASSERT_EQ(ZoneSourceWrapper::idByCode("spamhaus_drop"), ZoneSourceWrapper::SourceSpamhausDrop);
    ASSERT_EQ(ZoneSourceWrapper::idByCode("tor_exit_nodes"), ZoneSourceWrapper::SourceTorExitNodes);
    ASSERT_EQ(ZoneSourceWrapper::idByCode("hagezi_tif"), ZoneSourceWrapper::SourceHageziTif);
    ASSERT_EQ(ZoneSourceWrapper::idByCode("hagezi_pro"), ZoneSourceWrapper::SourceHageziPro);
    ASSERT_NE(ZoneSourceWrapper::idByCode("feodo_tracker"), ZoneSourceWrapper::SourceText);
}

TEST_F(WhitelistTest, processRiskAnalyzerAllDimensions)
{
    // 1. Valid CA-signed commercial app -> Trusted (0)
    {
        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("D:\\Program Files\\Tencent\\WeChat\\WeChat.exe");
        ctx.remotePort = 443;
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = true;
        ctx.signInfo.isValid = true;
        ctx.signInfo.publisher = QStringLiteral("Tencent Technology");

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_EQ(rep.level, RiskLevel::Trusted);
        ASSERT_EQ(rep.score, 0);
        ASSERT_TRUE(rep.summaryNote().contains("Tencent"));
    }

    // 2. Tampered/invalid signature -> Suspicious (>= 80)
    {
        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("C:\\Program Files\\App\\app.exe");
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = true;
        ctx.signInfo.isValid = false;

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_EQ(rep.level, RiskLevel::Suspicious);
        ASSERT_GE(rep.score, 80);
    }

    // 3. System process spoofing outside Windows dir -> Suspicious (>= 90)
    {
        ASSERT_TRUE(ProcessRiskAnalyzer::isSystemProcessSpoofing(
                QStringLiteral("C:\\Users\\Alice\\AppData\\Roaming\\svchost.exe")));
        ASSERT_FALSE(ProcessRiskAnalyzer::isSystemProcessSpoofing(
                QStringLiteral("C:\\Windows\\System32\\svchost.exe")));

        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("C:\\Users\\Alice\\svchost.exe");
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = false;

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_EQ(rep.level, RiskLevel::Suspicious);
        ASSERT_GE(rep.score, 90);
    }

    // 4. Unsigned binary in Temp / Downloads -> Suspicious (>= 70)
    {
        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("C:\\Users\\Alice\\Downloads\\invoice.exe");
        ctx.remotePort = 443;
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = false;

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_EQ(rep.level, RiskLevel::Suspicious);
        ASSERT_GE(rep.score, 70);
    }

    // 5. Normal unsigned developer tool on standard outbound 443 -> quiet (not Suspicious)
    {
        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("C:\\Tools\\mytool.exe");
        ctx.remotePort = 443;
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = false;

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_NE(rep.level, RiskLevel::Suspicious);
        ASSERT_LT(rep.score, ProcessRiskAnalyzer::SuspiciousThreshold);
    }

    // 6. Unsigned binary on C2 port 4444 or external inbound -> Suspicious
    {
        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("D:\\Tools\\rat.exe");
        ctx.remotePort = 4444;
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = false;

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_EQ(rep.level, RiskLevel::Suspicious);
        ASSERT_GE(rep.score, 65);
    }

    // 7. Strict LOLBin (mshta.exe) making external Internet connection -> Suspicious even if signed
    {
        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("C:\\Windows\\System32\\mshta.exe");
        ctx.remotePort = 80;
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = true;
        ctx.signInfo.isValid = true;
        ctx.signInfo.isMicrosoft = true;
        ctx.signInfo.publisher = QStringLiteral("Microsoft Windows");

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_EQ(rep.level, RiskLevel::Suspicious);
        ASSERT_GE(rep.score, 65);
    }

    // 8. Threat intelligence blocklist hit -> Suspicious (>= 95)
    {
        ProcessRiskContext ctx;
        ctx.exePath = QStringLiteral("C:\\Program Files\\Browser\\browser.exe");
        ctx.hitThreatZone = true;
        ctx.hasPreloadedSignInfo = true;
        ctx.signInfo.isSigned = true;
        ctx.signInfo.isValid = true;

        const auto rep = ProcessRiskAnalyzer::analyze(ctx);
        ASSERT_EQ(rep.level, RiskLevel::Suspicious);
        ASSERT_GE(rep.score, 95);
    }
}
