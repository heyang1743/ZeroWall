#pragma once

#include <QTemporaryDir>

#include <googletest.h>

#include <engine/domain/domainfiltermanager.h>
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
