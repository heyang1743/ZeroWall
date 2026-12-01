#pragma once

#include <QTemporaryDir>

#include <googletest.h>

#include <engine/domain/domainfiltermanager.h>
#include <engine/update/appupdatemanager.h>
#include <util/net/netformatutil.h>

class DomainFilterTest : public Test
{
};

TEST_F(DomainFilterTest, normalizeAndSubdomainMatch)
{
    ASSERT_EQ(DomainFilterManager::normalizeDomain("HTTPS://WWW.Bilibili.com/video/BV1xx"),
            QStringLiteral("www.bilibili.com"));
    ASSERT_EQ(DomainFilterManager::normalizeDomain("*.Example.COM:443"),
            QStringLiteral("example.com"));
    ASSERT_TRUE(DomainFilterManager::normalizeDomain("localhost").isEmpty());

    ASSERT_TRUE(DomainFilterManager::domainMatchesRule("bilibili.com", "bilibili.com"));
    ASSERT_TRUE(DomainFilterManager::domainMatchesRule("api.bilibili.com", "bilibili.com"));
    ASSERT_TRUE(DomainFilterManager::domainMatchesRule("a.b.bilibili.com", "bilibili.com"));
    ASSERT_FALSE(DomainFilterManager::domainMatchesRule("notbilibili.com", "bilibili.com"));
    ASSERT_FALSE(DomainFilterManager::domainMatchesRule("bilibili.com.cn", "bilibili.com"));
}

TEST_F(DomainFilterTest, allowOverridesBlockAndSharedCdnSafety)
{
    DomainFilterManager mgr;

    DomainRule blk;
    blk.domain = QStringLiteral("ads.cdn-shared.net");
    blk.blocked = true;
    blk.enabled = true;
    ASSERT_TRUE(mgr.upsertRule(blk, /*triggerLookup=*/false));

    DomainRule alw;
    alw.domain = QStringLiteral("bilibili.com");
    alw.blocked = false;
    alw.enabled = true;
    ASSERT_TRUE(mgr.upsertRule(alw, /*triggerLookup=*/false));

    const quint32 sharedCdnIp = NetFormatUtil::textToIp4("1.2.3.4");
    const quint32 adOnlyIp = NetFormatUtil::textToIp4("5.6.7.8");
    const qint64 now = 10000;

    ASSERT_EQ(mgr.handleDnsAnswer(100, "api.bilibili.com", { sharedCdnIp }, {}, now),
            QStringLiteral("allow"));
    ASSERT_EQ(mgr.handleDnsAnswer(101, "ads.cdn-shared.net", { sharedCdnIp, adOnlyIp }, {}, now),
            QStringLiteral("block"));

    QVector<WfpIp4Range> allow4, block4;
    QVector<WfpIp6Range> allow6, block6;
    mgr.computeEffectiveWfpIps(allow4, allow6, block4, block6, now);

    // sharedCdnIp must ONLY be in allow4, NOT in block4 (zero collateral damage!)
    ASSERT_EQ(allow4.size(), 1);
    ASSERT_EQ(allow4.at(0).from, sharedCdnIp);
    ASSERT_EQ(block4.size(), 1);
    ASSERT_EQ(block4.at(0).from, adOnlyIp);
}

TEST_F(DomainFilterTest, auditOnlyRecordsHitsWithoutBlocking)
{
    DomainFilterManager mgr;

    DomainRule obs;
    obs.domain = QStringLiteral("tracker.example.org");
    obs.blocked = true;
    obs.enabled = true;
    obs.auditOnly = true;
    ASSERT_TRUE(mgr.upsertRule(obs, /*triggerLookup=*/false));

    const quint32 trackerIp = NetFormatUtil::textToIp4("9.9.9.9");
    const qint64 now = 20000;
    ASSERT_EQ(mgr.handleDnsAnswer(200, "sub.tracker.example.org", { trackerIp }, {}, now),
            QStringLiteral("audit"));

    const auto rules = mgr.rules();
    ASSERT_EQ(rules.size(), 1);
    ASSERT_EQ(rules.at(0).hitCount, 1);

    QVector<WfpIp4Range> allow4, block4;
    QVector<WfpIp6Range> allow6, block6;
    mgr.computeEffectiveWfpIps(allow4, allow6, block4, block6, now);
    ASSERT_TRUE(block4.isEmpty());
    ASSERT_TRUE(allow4.isEmpty());
}

TEST_F(DomainFilterTest, jsonPersistenceRoundTrip)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());
    const QString path = tmpDir.filePath(QStringLiteral("domain_rules.json"));

    {
        DomainFilterManager saver(path);
        DomainRule r1;
        r1.domain = QStringLiteral("microsoft.com");
        r1.blocked = false;
        r1.enabled = true;
        r1.notes = QStringLiteral("Protect Microsoft");
        ASSERT_TRUE(saver.upsertRule(r1, /*triggerLookup=*/false));

        DomainRule r2;
        r2.domain = QStringLiteral("bad.example.com");
        r2.blocked = true;
        r2.auditOnly = true;
        ASSERT_TRUE(saver.upsertRule(r2, /*triggerLookup=*/false));
    }

    DomainFilterManager loader(path);
    ASSERT_TRUE(loader.load());
    const auto rules = loader.rules();
    ASSERT_EQ(rules.size(), 2);
}

TEST_F(DomainFilterTest, offlinePresetsAndIncrementalMergePreservesUserRules)
{
    QTemporaryDir tmpDir;
    ASSERT_TRUE(tmpDir.isValid());
    const QString path = tmpDir.filePath(QStringLiteral("domain_rules.json"));

    DomainFilterManager mgr(path);
    ASSERT_GE(mgr.presetCategories().size(), 10);

    // User adds a custom rule & applies microsoft_windows preset as Protect (allow)
    DomainRule custom;
    custom.domain = QStringLiteral("my-custom-site.org");
    custom.blocked = true;
    custom.notes = QStringLiteral("User custom");
    ASSERT_TRUE(mgr.upsertRule(custom, /*triggerLookup=*/false));

    const int appliedCount = mgr.applyPresetCategory(
            QStringLiteral("microsoft_windows"), /*blocked=*/false, /*auditOnly=*/false,
            /*triggerLookup=*/false);
    ASSERT_GT(appliedCount, 10);

    // User manually disables one domain from the preset (must NOT be reset by incremental update!)
    ASSERT_TRUE(mgr.setRuleEnabled(QStringLiteral("bing.com"), false));

    // Simulate an online v2 incremental preset update that adds a brand-new domain "msauth.net"
    const QByteArray v2Json = R"({
        "version": 2,
        "updatedAt": "2026-12-01",
        "categories": [
            {
                "id": "microsoft_windows",
                "name": "Microsoft & Windows Core",
                "nameZh": "微软与 Windows 系统核心",
                "domains": ["microsoft.com", "bing.com", "msauth.net"]
            }
        ]
    })";
    int addedRules = 0;
    QString err;
    ASSERT_TRUE(mgr.mergePresetsJson(v2Json, /*saveCache=*/true, addedRules, err))
            << err.toStdString();
    ASSERT_EQ(addedRules, 1);

    // Verify:
    // 1. User custom rule is STILL present
    // 2. bing.com is STILL disabled (not overwritten!)
    // 3. New domain msauth.net was incrementally added as allow (not blocked)
    bool foundCustom = false;
    bool foundBingDisabled = false;
    bool foundNewMsauth = false;
    for (const DomainRule &r : mgr.rules()) {
        if (r.domain == QLatin1String("my-custom-site.org") && r.blocked)
            foundCustom = true;
        if (r.domain == QLatin1String("bing.com") && !r.enabled)
            foundBingDisabled = true;
        if (r.domain == QLatin1String("msauth.net") && !r.blocked && r.enabled)
            foundNewMsauth = true;
    }
    ASSERT_TRUE(foundCustom);
    ASSERT_TRUE(foundBingDisabled);
    ASSERT_TRUE(foundNewMsauth);

    // Unapplying a preset removes ONLY preset-tagged rules and preserves custom user rules
    const int removed = mgr.removePresetCategory(QStringLiteral("microsoft_windows"));
    ASSERT_GT(removed, 10);
    ASSERT_FALSE(mgr.appliedPresets().contains(QStringLiteral("microsoft_windows")));
    bool customStillPresent = false;
    bool presetStillPresent = false;
    for (const DomainRule &r : mgr.rules()) {
        if (r.domain == QLatin1String("my-custom-site.org"))
            customStillPresent = true;
        if (r.presetId == QLatin1String("microsoft_windows"))
            presetStillPresent = true;
    }
    ASSERT_TRUE(customStillPresent);
    ASSERT_FALSE(presetStillPresent);
}

TEST_F(DomainFilterTest, appUpdateReleaseParserAndSha256Sums)
{
    const QByteArray ghJson = R"({
        "tag_name": "v1.2.0",
        "html_url": "https://github.com/heyang1743/ZeroWall/releases/tag/v1.2.0",
        "body": "New release notes",
        "assets": [
            {
                "name": "ZeroWall-1.2.0-windows-x64-setup.exe",
                "size": 24000000,
                "browser_download_url": "https://github.com/heyang1743/ZeroWall/releases/download/v1.2.0/ZeroWall-1.2.0-windows-x64-setup.exe"
            },
            {
                "name": "ZeroWall-1.2.0-windows-x64-portable.zip",
                "size": 30000000,
                "browser_download_url": "https://github.com/heyang1743/ZeroWall/releases/download/v1.2.0/ZeroWall-1.2.0-windows-x64-portable.zip"
            },
            {
                "name": "SHA256SUMS.txt",
                "size": 200,
                "browser_download_url": "https://github.com/heyang1743/ZeroWall/releases/download/v1.2.0/SHA256SUMS.txt"
            }
        ]
    })";

    AppUpdateStatus st;
    QString err;
    ASSERT_TRUE(AppUpdateManager::parseLatestReleaseJson(
            ghJson, /*isPortable=*/false, QStringLiteral("x64"), QStringLiteral("1.1.3"), st, err));
    ASSERT_TRUE(st.hasUpdate);
    ASSERT_EQ(st.latestVersion, QStringLiteral("1.2.0"));
    ASSERT_EQ(st.fileName, QStringLiteral("ZeroWall-1.2.0-windows-x64-setup.exe"));
    ASSERT_FALSE(st.sumsUrl.isEmpty());

    AppUpdateStatus stPort;
    ASSERT_TRUE(AppUpdateManager::parseLatestReleaseJson(
            ghJson, /*isPortable=*/true, QStringLiteral("x64"), QStringLiteral("1.2.0"), stPort, err));
    ASSERT_FALSE(stPort.hasUpdate);
    ASSERT_EQ(stPort.fileName, QStringLiteral("ZeroWall-1.2.0-windows-x64-portable.zip"));

    const QString sums =
            "6ddd2eb7708433ab7f162a0baa451d78d0f9ca060cd09e339766083eb8b407f8  ZeroWall-1.2.0-windows-x64-setup.exe\n"
            "09f54b3740a3be16ff9149b582e189774c695b3f4c06688ef76c637327430e4b  ZeroWall-1.2.0-windows-x64-portable.zip\n";
    ASSERT_EQ(AppUpdateManager::parseSha256FromSums(
                      sums, QStringLiteral("ZeroWall-1.2.0-windows-x64-setup.exe")),
            QStringLiteral("6ddd2eb7708433ab7f162a0baa451d78d0f9ca060cd09e339766083eb8b407f8"));
}
