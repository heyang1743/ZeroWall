#include "wfprulecompiler.h"

#include <cstring>

#include <common/fortconf.h>
#include <util/fileutil.h>

#include "wfpweights.h"

namespace {

constexpr quint8 IpProtoTcp = 6;
constexpr quint8 IpProtoUdp = 17;

struct CompileCtx
{
    const WfpCompileInput &in;
    PCFORT_CONF_IO confIo = nullptr;
    PCFORT_CONF conf = nullptr;
    PCFORT_CONF_ZONES zones = nullptr;
    PCFORT_CONF_RULES rules = nullptr;
    PCFORT_CONF_GROUPS groups = nullptr;
    quint64 activePeriodsMask = 0;

    QVector<WfpIp4Range> lanIps4;
    QVector<WfpIp6Range> lanIps6;
    QVector<WfpFilterSpec> specs;
};

struct AppTarget
{
    QString tagPrefix;
    QString appPath;
    QString serviceName;
    FORT_APP_DATA data = {};
    PCFORT_CONF_RULE rule = nullptr;
};

struct RuleFilterBuild
{
    bool hasIn = true;
    bool hasOut = true;
    bool hasV4 = true;
    bool hasV6 = true;
    bool negateRemoteIps = false;
    bool negateLocalIps = false;
    bool negateRemotePorts = false;
    bool negateLocalPorts = false;
    bool negateProto = false;
    bool hasAction = false;
    bool actionBlocked = false;
    bool actionAsk = false;
    bool loopbackOnly = false;

    quint8 ipProto = 0;
    QVector<WfpIp4Range> remoteIps4;
    QVector<WfpIp6Range> remoteIps6;
    QVector<WfpIp4Range> localIps4;
    QVector<WfpIp6Range> localIps6;
    QVector<WfpPortRange> remotePorts;
    QVector<WfpPortRange> localPorts;
};

WfpIp6Range toIp6Range(const ip6_addr_t &from, const ip6_addr_t &to)
{
    WfpIp6Range r;
    std::memcpy(r.from.data(), from.data, 16);
    std::memcpy(r.to.data(), to.data, 16);
    return r;
}

void appendLayers(QVector<WfpFilterSpec> &out, const WfpFilterSpec &tmpl, bool hasOut, bool hasIn,
        bool hasV4, bool hasV6)
{
    const auto addLayer = [&](WfpLayer layer, const char *suffix) {
        WfpFilterSpec s = tmpl;
        s.layer = layer;
        s.tag = tmpl.tag + QLatin1String(suffix);
        if (s.isIPv6()) {
            s.localIps4.clear();
            s.remoteIps4.clear();
        } else {
            s.localIps6.clear();
            s.remoteIps6.clear();
        }
        out.append(std::move(s));
    };

    if (hasOut && hasV4) {
        addLayer(WfpLayer::ConnectV4, ":o4");
    }
    if (hasOut && hasV6) {
        addLayer(WfpLayer::ConnectV6, ":o6");
    }
    if (hasIn && hasV4) {
        addLayer(WfpLayer::AcceptV4, ":i4");
    }
    if (hasIn && hasV6) {
        addLayer(WfpLayer::AcceptV6, ":i6");
    }
}

void emitChunkedIp4(QVector<WfpFilterSpec> &out, const WfpFilterSpec &tmpl,
        const QVector<WfpIp4Range> &ips, bool hasOut, bool hasIn)
{
    if (ips.isEmpty())
        return;

    const int chunkMax = WfpRuleCompiler::MaxIpsPerFilter;
    for (int offset = 0, idx = 0; offset < ips.size(); offset += chunkMax, ++idx) {
        WfpFilterSpec chunk = tmpl;
        chunk.tag = QString("%1:c4_%2").arg(tmpl.tag).arg(idx);
        chunk.remoteIps4 = ips.mid(offset, chunkMax);
        appendLayers(out, chunk, hasOut, hasIn, /*hasV4=*/true, /*hasV6=*/false);
    }
}

void emitChunkedIp6(QVector<WfpFilterSpec> &out, const WfpFilterSpec &tmpl,
        const QVector<WfpIp6Range> &ips, bool hasOut, bool hasIn)
{
    if (ips.isEmpty())
        return;

    const int chunkMax = WfpRuleCompiler::MaxIpsPerFilter;
    for (int offset = 0, idx = 0; offset < ips.size(); offset += chunkMax, ++idx) {
        WfpFilterSpec chunk = tmpl;
        chunk.tag = QString("%1:c6_%2").arg(tmpl.tag).arg(idx);
        chunk.remoteIps6 = ips.mid(offset, chunkMax);
        appendLayers(out, chunk, hasOut, hasIn, /*hasV4=*/false, /*hasV6=*/true);
    }
}

void emitChunkedIps(QVector<WfpFilterSpec> &out, const WfpFilterSpec &tmpl,
        const QVector<WfpIp4Range> &ip4s, const QVector<WfpIp6Range> &ip6s, bool hasOut,
        bool hasIn)
{
    emitChunkedIp4(out, tmpl, ip4s, hasOut, hasIn);
    emitChunkedIp6(out, tmpl, ip6s, hasOut, hasIn);
}

void compileServiceAndLoopback(CompileCtx &ctx)
{
    const FORT_CONF_FLAGS &flags = ctx.conf->flags;

    if (flags.dns_forwarder_enabled) {
        // Hard-permit ZeroWall Service outbound/inbound
        if (!ctx.in.fortServiceExePath.isEmpty()) {
            WfpFilterSpec svc;
            svc.tag = QStringLiteral("sys:zerowall_service");
            svc.name = QStringLiteral("ZeroWall Service DNS Forwarder");
            svc.action = WfpAction::Permit;
            svc.hardAction = true;
            svc.weight = WfpWeights::TierServiceHardPermit;
            svc.appPath = ctx.in.fortServiceExePath;
            svc.meta.reason = FORT_CONN_REASON_DNS_FORWARDER;
            appendLayers(ctx.specs, svc, true, true, true, true);
        }

        // Hard-permit loopback port 53 so Dnscache can always reach Fort's DNS listener
        WfpFilterSpec dnsLoop;
        dnsLoop.tag = QStringLiteral("sys:dns_loopback");
        dnsLoop.name = QStringLiteral("ZeroWall DNS Forwarder Loopback");
        dnsLoop.action = WfpAction::Permit;
        dnsLoop.hardAction = true;
        dnsLoop.loopbackOnly = true;
        dnsLoop.weight = WfpWeights::TierServiceHardPermit - 1;
        dnsLoop.remotePorts = { { 53, 53 } };
        dnsLoop.meta.reason = FORT_CONN_REASON_DNS_FORWARDER;
        appendLayers(ctx.specs, dnsLoop, true, false, true, true);
    }

    if (!flags.filter_locals) {
        WfpFilterSpec loop;
        loop.tag = QStringLiteral("sys:loopback_allow");
        loop.name = QStringLiteral("ZeroWall Allow Loopback");
        loop.action = WfpAction::Permit;
        loop.loopbackOnly = true;
        loop.weight = WfpWeights::TierLoopbackAllow;
        appendLayers(ctx.specs, loop, true, true, true, true);
    }
}

void compileBlockAllAndDns(CompileCtx &ctx)
{
    const FORT_CONF_FLAGS &flags = ctx.conf->flags;

    if (flags.block_traffic) {
        WfpFilterSpec blk;
        blk.tag = QStringLiteral("sys:block_all");
        blk.name = QStringLiteral("ZeroWall Block All Traffic");
        blk.action = WfpAction::Block;
        blk.hardAction = true;
        blk.weight = WfpWeights::TierBlockAll;
        blk.meta.reason = FORT_CONN_REASON_IP_BLOCK_INET;
        appendLayers(ctx.specs, blk, true, true, true, true);
        return;
    }

    if (flags.dns_forwarder_enabled && flags.block_dns_ports) {
        const auto addDnsBlock = [&](quint16 port, quint8 proto, quint8 reason, const char *tag) {
            WfpFilterSpec s;
            s.tag = QLatin1String(tag);
            s.name = QStringLiteral("ZeroWall Block External DNS");
            s.action = WfpAction::Block;
            s.nonLoopbackOnly = true;
            s.ipProto = proto;
            s.remotePorts = { { port, port } };
            s.weight = WfpWeights::TierBlockDnsPorts;
            s.meta.reason = reason;
            appendLayers(ctx.specs, s, true, false, true, true);
        };

        addDnsBlock(53, IpProtoUdp, FORT_CONN_REASON_BLOCK_DNS, "sys:blk_dns_udp53");
        addDnsBlock(53, IpProtoTcp, FORT_CONN_REASON_BLOCK_DNS, "sys:blk_dns_tcp53");
        addDnsBlock(853, IpProtoTcp, FORT_CONN_REASON_BLOCK_DOT, "sys:blk_dot_tcp853");
        addDnsBlock(853, IpProtoUdp, FORT_CONN_REASON_BLOCK_DOT, "sys:blk_doq_udp853");
    }
}

void compileAddressGroups(CompileCtx &ctx)
{
    const FORT_CONF_FLAGS &flags = ctx.conf->flags;

    // Extract LAN address ranges (exclude list of address group 0)
    PCFORT_CONF_ADDR_GROUP lanGroup = fort_conf_addr_group_ref(ctx.conf, FORT_CONF_ADDR_GROUP_LAN);
    if (!lanGroup->exclude_is_empty) {
        WfpRuleCompiler::extractAddrList(
                fort_conf_addr_group_exclude_list_ref(lanGroup), ctx.lanIps4, ctx.lanIps6);
    }
    WfpRuleCompiler::extractZonesIps(ctx.zones, ctx.in.hostIpTable, lanGroup->exclude_zones,
            ctx.in.nowUnixTime, ctx.lanIps4, ctx.lanIps6);

    if (flags.block_lan_traffic) {
        WfpFilterSpec blkLan;
        blkLan.tag = QStringLiteral("sys:block_lan");
        blkLan.name = QStringLiteral("ZeroWall Block LAN");
        blkLan.action = WfpAction::Block;
        blkLan.weight = WfpWeights::TierBlockLanInet;
        blkLan.meta.reason = FORT_CONN_REASON_IP_BLOCK_INET;
        emitChunkedIps(ctx.specs, blkLan, ctx.lanIps4, ctx.lanIps6, true, true);
    } else if (!flags.filter_local_net && (!ctx.lanIps4.isEmpty() || !ctx.lanIps6.isEmpty())) {
        WfpFilterSpec allowLan;
        allowLan.tag = QStringLiteral("sys:allow_lan");
        allowLan.name = QStringLiteral("ZeroWall Allow LAN");
        allowLan.action = WfpAction::Permit;
        allowLan.weight = WfpWeights::TierBlockLanInet;
        emitChunkedIps(ctx.specs, allowLan, ctx.lanIps4, ctx.lanIps6, true, true);
    }

    if (flags.block_inet_traffic) {
        WfpFilterSpec blkInet;
        blkInet.tag = QStringLiteral("sys:block_inet");
        blkInet.name = QStringLiteral("ZeroWall Block Internet");
        blkInet.action = WfpAction::Block;
        blkInet.weight = WfpWeights::TierBlockLanInet - 10;
        blkInet.meta.reason = FORT_CONN_REASON_IP_BLOCK_INET;
        appendLayers(ctx.specs, blkInet, true, true, true, true);
    }

    // Internet Address Group: Block Addresses (exclude) & Allow Addresses (include)
    PCFORT_CONF_ADDR_GROUP inetGroup =
            fort_conf_addr_group_ref(ctx.conf, FORT_CONF_ADDR_GROUP_INET);

    QVector<WfpIp4Range> blockIp4;
    QVector<WfpIp6Range> blockIp6;
    if (!inetGroup->exclude_is_empty) {
        WfpRuleCompiler::extractAddrList(
                fort_conf_addr_group_exclude_list_ref(inetGroup), blockIp4, blockIp6);
    }
    WfpRuleCompiler::extractZonesIps(ctx.zones, ctx.in.hostIpTable, inetGroup->exclude_zones,
            ctx.in.nowUnixTime, blockIp4, blockIp6);

    if (!blockIp4.isEmpty() || !blockIp6.isEmpty()) {
        WfpFilterSpec blk;
        blk.tag = QStringLiteral("sys:inet_block");
        blk.name = QStringLiteral("ZeroWall Block Addresses");
        blk.action = WfpAction::Block;
        blk.hardAction = true;
        blk.weight = WfpWeights::TierInetBlockList;
        blk.meta.reason = FORT_CONN_REASON_IP_BLOCK_INET;
        emitChunkedIps(ctx.specs, blk, blockIp4, blockIp6, true, true);
    }

    QVector<WfpIp4Range> allowIp4;
    QVector<WfpIp6Range> allowIp6;
    if (!inetGroup->include_is_empty) {
        WfpRuleCompiler::extractAddrList(
                fort_conf_addr_group_include_list_ref(inetGroup), allowIp4, allowIp6);
    }
    WfpRuleCompiler::extractZonesIps(ctx.zones, ctx.in.hostIpTable, inetGroup->include_zones,
            ctx.in.nowUnixTime, allowIp4, allowIp6);

    if (!allowIp4.isEmpty() || !allowIp6.isEmpty()) {
        WfpFilterSpec alw;
        alw.tag = QStringLiteral("sys:inet_allow");
        alw.name = QStringLiteral("ZeroWall Allow Addresses");
        alw.action = WfpAction::Permit;
        alw.weight = WfpWeights::TierInetAllowList;
        alw.meta.reason = FORT_CONN_REASON_IP_ALLOW_INET;
        emitChunkedIps(ctx.specs, alw, allowIp4, allowIp6, true, true);
    }

    // Passive ETW Domain Filter rules (zero NRPT): Allow overrides Block & Zones
    if (!ctx.in.domainAllowIp4.isEmpty() || !ctx.in.domainAllowIp6.isEmpty()) {
        WfpFilterSpec dalw;
        dalw.tag = QStringLiteral("sys:domain_allow");
        dalw.name = QStringLiteral("ZeroWall Protected Domain Allow");
        dalw.action = WfpAction::Permit;
        dalw.weight = WfpWeights::TierInetAllowList;
        dalw.meta.reason = FORT_CONN_REASON_IP_ALLOW_INET;
        emitChunkedIps(ctx.specs, dalw, ctx.in.domainAllowIp4, ctx.in.domainAllowIp6, true, true);
    }

    if (!ctx.in.domainBlockIp4.isEmpty() || !ctx.in.domainBlockIp6.isEmpty()) {
        WfpFilterSpec dblk;
        dblk.tag = QStringLiteral("sys:domain_block");
        dblk.name = QStringLiteral("ZeroWall Passive Domain Block");
        dblk.action = WfpAction::Block;
        dblk.hardAction = true;
        dblk.weight = WfpWeights::TierDomainBlock;
        dblk.meta.reason = FORT_CONN_REASON_IP_BLOCK_INET;
        emitChunkedIps(ctx.specs, dblk, ctx.in.domainBlockIp4, ctx.in.domainBlockIp6, true, true);
    }
}

void extractPortList(PCFORT_CONF_PORT_LIST portList, QVector<WfpPortRange> &outPorts)
{
    if (!portList)
        return;

    const quint16 *ports = portList->port;
    for (int i = 0; i < portList->port_n; ++i) {
        outPorts.append({ ports[i], ports[i] });
    }

    // FORT_CONF_PORT_LIST stores ranges in SoA layout: all 'from' values followed by all 'to' values.
    const quint16 *pairFrom = ports + portList->port_n;
    const quint16 *pairTo = pairFrom + portList->pair_n;
    for (int i = 0; i < portList->pair_n; ++i) {
        outPorts.append({ pairFrom[i], pairTo[i] });
    }
}

void applyLeafFilter(const CompileCtx &ctx, PCFORT_CONF_RULE_FILTER filter, RuleFilterBuild &b)
{
    const char *data = reinterpret_cast<const char *>(filter) + sizeof(FORT_CONF_RULE_FILTER);

    switch (filter->type) {
    case FORT_RULE_FILTER_TYPE_ADDRESS: {
        WfpRuleCompiler::extractAddrList(
                reinterpret_cast<PCFORT_CONF_ADDR_LIST>(data), b.remoteIps4, b.remoteIps6);
        b.negateRemoteIps = (filter->is_not != 0);
    } break;
    case FORT_RULE_FILTER_TYPE_LOCAL_ADDRESS: {
        WfpRuleCompiler::extractAddrList(
                reinterpret_cast<PCFORT_CONF_ADDR_LIST>(data), b.localIps4, b.localIps6);
        b.negateLocalIps = (filter->is_not != 0);
    } break;
    case FORT_RULE_FILTER_TYPE_PORT:
    case FORT_RULE_FILTER_TYPE_PORT_TCP:
    case FORT_RULE_FILTER_TYPE_PORT_UDP: {
        extractPortList(reinterpret_cast<PCFORT_CONF_PORT_LIST>(data), b.remotePorts);
        b.negateRemotePorts = (filter->is_not != 0);
        if (filter->type == FORT_RULE_FILTER_TYPE_PORT_TCP) {
            b.ipProto = IpProtoTcp;
        } else if (filter->type == FORT_RULE_FILTER_TYPE_PORT_UDP) {
            b.ipProto = IpProtoUdp;
        }
    } break;
    case FORT_RULE_FILTER_TYPE_LOCAL_PORT: {
        extractPortList(reinterpret_cast<PCFORT_CONF_PORT_LIST>(data), b.localPorts);
        b.negateLocalPorts = (filter->is_not != 0);
    } break;
    case FORT_RULE_FILTER_TYPE_PROTOCOL: {
        const auto *pl = reinterpret_cast<PCFORT_CONF_PROTO_LIST>(data);
        if (pl->proto_n > 0) {
            b.ipProto = pl->proto[0];
            b.negateProto = (filter->is_not != 0);
        }
    } break;
    case FORT_RULE_FILTER_TYPE_IP_VERSION: {
        const quint16 v = reinterpret_cast<PCFORT_CONF_RULE_FILTER_FLAGS>(data)->flags;
        b.hasV4 = ((v & FORT_RULE_FILTER_IP_VERSION_4) != 0) != (filter->is_not != 0);
        b.hasV6 = ((v & FORT_RULE_FILTER_IP_VERSION_6) != 0) != (filter->is_not != 0);
    } break;
    case FORT_RULE_FILTER_TYPE_DIRECTION: {
        const quint16 v = reinterpret_cast<PCFORT_CONF_RULE_FILTER_FLAGS>(data)->flags;
        b.hasIn = ((v & FORT_RULE_FILTER_DIRECTION_IN) != 0) != (filter->is_not != 0);
        b.hasOut = ((v & FORT_RULE_FILTER_DIRECTION_OUT) != 0) != (filter->is_not != 0);
    } break;
    case FORT_RULE_FILTER_TYPE_AREA: {
        const quint16 v = reinterpret_cast<PCFORT_CONF_RULE_FILTER_FLAGS>(data)->flags;
        if ((v & FORT_RULE_FILTER_AREA_LOCALHOST) != 0 && v == FORT_RULE_FILTER_AREA_LOCALHOST) {
            b.loopbackOnly = (filter->is_not == 0);
        }
    } break;
    case FORT_RULE_FILTER_TYPE_HOST: {
        if (ctx.in.hostIpTable) {
            const auto *host = reinterpret_cast<PCFORT_CONF_RULE_FILTER_HOST>(data);
            QVector<quint64> nameIds;
            nameIds.reserve(int(host->name_n));
            for (quint32 i = 0; i < host->name_n; ++i) {
                quint64 id = 0;
                std::memcpy(&id, host->name_ids + i * sizeof(quint64), sizeof(id));
                nameIds.append(id);
            }
            ctx.in.hostIpTable->ipsForNameIds(
                    nameIds, b.remoteIps4, b.remoteIps6, ctx.in.nowUnixTime);
            b.negateRemoteIps = (filter->is_not != 0);
        }
    } break;
    case FORT_RULE_FILTER_TYPE_ACTION: {
        const quint16 v = reinterpret_cast<PCFORT_CONF_RULE_FILTER_FLAGS>(data)->flags;
        b.hasAction = true;
        b.actionAsk = (v & FORT_RULE_FILTER_ACTION_ASK) != 0;
        b.actionBlocked = b.actionAsk || (v & FORT_RULE_FILTER_ACTION_BLOCK) != 0
                || (v & FORT_RULE_FILTER_ACTION_DROP) != 0;
    } break;
    default:
        break;
    }
}

void emitRuleFilterBuild(CompileCtx &ctx, const RuleFilterBuild &b, const WfpFilterSpec &baseSpec,
        const QString &tag, quint64 weight)
{
    WfpFilterSpec spec = baseSpec;
    spec.tag = tag;
    spec.weight = weight;
    spec.ipProto = b.ipProto;
    spec.negateProto = b.negateProto;
    spec.localIps4 = b.localIps4;
    spec.localIps6 = b.localIps6;
    spec.negateLocalIps = b.negateLocalIps;
    spec.localPorts = b.localPorts;
    spec.negateLocalPorts = b.negateLocalPorts;
    spec.remotePorts = b.remotePorts;
    spec.negateRemotePorts = b.negateRemotePorts;
    spec.negateRemoteIps = b.negateRemoteIps;
    spec.loopbackOnly = b.loopbackOnly;

    if (b.hasAction) {
        spec.action = b.actionBlocked ? WfpAction::Block : WfpAction::Permit;
        spec.meta.ask = b.actionAsk;
    }

    if (!b.remoteIps4.isEmpty() || !b.remoteIps6.isEmpty()) {
        if (b.hasV4) {
            emitChunkedIp4(ctx.specs, spec, b.remoteIps4, b.hasOut, b.hasIn);
        }
        if (b.hasV6) {
            emitChunkedIp6(ctx.specs, spec, b.remoteIps6, b.hasOut, b.hasIn);
        }
    } else {
        appendLayers(ctx.specs, spec, b.hasOut, b.hasIn, b.hasV4, b.hasV6);
    }
}

void compileFilterNode(CompileCtx &ctx, PCFORT_CONF_RULE_FILTER node, const WfpFilterSpec &baseSpec,
        const QString &tagPrefix, quint64 &nextWeight, int &lineIdx, int depth)
{
    if (!node || depth > FORT_CONF_RULE_FILTER_DEPTH_MAX)
        return;

    const char *childPtr = reinterpret_cast<const char *>(node) + sizeof(FORT_CONF_RULE_FILTER);
    const char *endPtr = childPtr + node->size;

    if (node->type == FORT_RULE_FILTER_TYPE_LIST_OR) {
        while (childPtr + sizeof(FORT_CONF_RULE_FILTER) <= endPtr) {
            const auto *child = reinterpret_cast<PCFORT_CONF_RULE_FILTER>(childPtr);
            compileFilterNode(ctx, child, baseSpec, tagPrefix, nextWeight, lineIdx, depth + 1);
            childPtr += sizeof(FORT_CONF_RULE_FILTER) + child->size;
        }
        return;
    }

    RuleFilterBuild build;
    if (node->type == FORT_RULE_FILTER_TYPE_LIST_AND) {
        while (childPtr + sizeof(FORT_CONF_RULE_FILTER) <= endPtr) {
            const auto *child = reinterpret_cast<PCFORT_CONF_RULE_FILTER>(childPtr);
            applyLeafFilter(ctx, child, build);
            childPtr += sizeof(FORT_CONF_RULE_FILTER) + child->size;
        }
    } else {
        applyLeafFilter(ctx, node, build);
    }

    const QString tag = QString("%1:f%2").arg(tagPrefix).arg(lineIdx++);
    emitRuleFilterBuild(ctx, build, baseSpec, tag, nextWeight);
    nextWeight -= 16;
}

bool isRulePeriodActive(const CompileCtx &ctx, PCFORT_CONF_RULE rule)
{
    if (rule->period_id == 0)
        return true;

    const quint64 bit = quint64(1) << (rule->period_id - 1);
    return (ctx.activePeriodsMask & bit) != 0;
}

void compileRuleObject(CompileCtx &ctx, PCFORT_CONF_RULE rule, quint16 ruleId, quint8 reason,
        const WfpFilterSpec &appTemplate, const QString &tagPrefix, quint64 &nextWeight, int depth)
{
    if (!rule || !rule->enabled || depth > FORT_CONF_RULE_SET_DEPTH_MAX)
        return;
    if (!isRulePeriodActive(ctx, rule))
        return;

    WfpFilterSpec base = appTemplate;
    base.action = rule->blocked ? WfpAction::Block : WfpAction::Permit;
    base.meta.reason = reason;
    base.meta.ruleId = ruleId;
    base.meta.ask = (rule->ask != 0);

    // Rule Zones
    if (rule->has_zones) {
        const auto *rz = reinterpret_cast<PCFORT_CONF_RULE_ZONES>(
                reinterpret_cast<const char *>(rule) + sizeof(FORT_CONF_RULE));

        QVector<WfpIp4Range> reject4;
        QVector<WfpIp6Range> reject6;
        WfpRuleCompiler::extractZonesIps(
                ctx.zones, ctx.in.hostIpTable, rz->reject_mask, ctx.in.nowUnixTime, reject4, reject6);
        if (!reject4.isEmpty() || !reject6.isEmpty()) {
            WfpFilterSpec zr = base;
            zr.tag = tagPrefix + QStringLiteral(":zr");
            zr.action = WfpAction::Block;
            zr.weight = nextWeight;
            nextWeight -= 16;
            emitChunkedIps(ctx.specs, zr, reject4, reject6, true, true);
        }

        QVector<WfpIp4Range> accept4;
        QVector<WfpIp6Range> accept6;
        WfpRuleCompiler::extractZonesIps(
                ctx.zones, ctx.in.hostIpTable, rz->accept_mask, ctx.in.nowUnixTime, accept4, accept6);
        if (!accept4.isEmpty() || !accept6.isEmpty()) {
            WfpFilterSpec za = base;
            za.tag = tagPrefix + QStringLiteral(":za");
            za.action = WfpAction::Permit;
            za.weight = nextWeight;
            nextWeight -= 16;
            emitChunkedIps(ctx.specs, za, accept4, accept6, true, true);
        }
    }

    // Rule Filters
    if (rule->has_filters) {
        const auto *rootFilter = reinterpret_cast<PCFORT_CONF_RULE_FILTER>(
                reinterpret_cast<const char *>(rule) + FORT_CONF_RULE_SIZE(rule));
        int lineIdx = 0;
        compileFilterNode(ctx, rootFilter, base, tagPrefix, nextWeight, lineIdx, 0);
    }

    // Rule Set (sub-rules)
    if (rule->set_count > 0 && ctx.rules) {
        const FORT_CONF_RULES_RT rt =
                fort_conf_rules_rt_make(ctx.rules, ctx.zones, ctx.activePeriodsMask);
        const auto *setIds = reinterpret_cast<const UINT16 *>(
                reinterpret_cast<const char *>(rule) + FORT_CONF_RULE_SET_INDEXES_OFFSET(rule));

        for (int i = 0; i < rule->set_count; ++i) {
            const quint16 subId = setIds[i];
            if (!fort_conf_rules_rt_rule_exists(&rt, subId))
                continue;

            PCFORT_CONF_RULE subRule = fort_conf_rules_rt_rule(&rt, subId);
            compileRuleObject(ctx, subRule, subId, FORT_CONN_REASON_RULE, appTemplate,
                    QString("%1:s%2").arg(tagPrefix).arg(subId), nextWeight, depth + 1);
        }
    }

    // Terminating Rule
    if (rule->terminate) {
        WfpFilterSpec term = appTemplate;
        term.tag = tagPrefix + QStringLiteral(":term");
        term.name = QStringLiteral("ZeroWall Rule Terminating");
        term.action = rule->term_blocked ? WfpAction::Block : WfpAction::Permit;
        term.weight = nextWeight;
        term.meta.reason = reason;
        term.meta.ruleId = ruleId;
        term.meta.terminated = true;
        term.meta.ask = (rule->term_ask != 0);
        term.meta.alerted = (rule->term_alert != 0);
        nextWeight -= 16;
        appendLayers(ctx.specs, term, true, true, true, true);
    }
}

void compileGlobalRules(CompileCtx &ctx, bool isPost)
{
    if (!ctx.rules)
        return;

    const FORT_CONF_RULES_RT rt =
            fort_conf_rules_rt_make(ctx.rules, ctx.zones, ctx.activePeriodsMask);
    const quint16 globId = fort_conf_rules_glob_rule_id(rt.glob, isPost);
    if (!fort_conf_rules_rt_rule_exists(&rt, globId))
        return;

    PCFORT_CONF_RULE globRule = fort_conf_rules_rt_rule(&rt, globId);
    WfpFilterSpec emptyTmpl;
    emptyTmpl.name = isPost ? QStringLiteral("ZeroWall Global After Apps")
                            : QStringLiteral("ZeroWall Global Before Apps");

    quint64 weight = isPost ? WfpWeights::TierGlobalPostBase : WfpWeights::TierGlobalPreBase;
    const quint8 reason =
            isPost ? FORT_CONN_REASON_RULE_GLOB_POST : FORT_CONN_REASON_RULE_GLOB_PRE;

    compileRuleObject(ctx, globRule, globId, reason, emptyTmpl,
            isPost ? QStringLiteral("glob:post") : QStringLiteral("glob:pre"), weight, 0);
}

void compileTempAllows(CompileCtx &ctx)
{
    int idx = 0;
    for (const WfpTempAllow &ta : ctx.in.tempAllows) {
        if (ta.expireAt != 0 && ta.expireAt <= ctx.in.nowUnixTime)
            continue;
        if (ta.appPath.isEmpty())
            continue;

        WfpFilterSpec s;
        s.tag = QString("tmp:%1:%2").arg(ta.isProcessOnly ? "p" : "f").arg(idx++);
        s.name = QStringLiteral("ZeroWall Temporary Allow");
        s.action = WfpAction::Permit;
        s.appPath = ta.appPath;
        s.weight = ta.isProcessOnly ? WfpWeights::TierTempAllowProc : WfpWeights::TierTempAllowOnce;
        s.meta.reason = ta.isProcessOnly ? FORT_CONN_REASON_ASK_PROC_ALLOWED
                                         : FORT_CONN_REASON_ASK_ALLOWED;

        if (ta.isProcessOnly) {
            appendLayers(ctx.specs, s, true, true, true, true);
        } else {
            s.ipProto = ta.ipProto;
            if (ta.remotePort != 0) {
                s.remotePorts = { { ta.remotePort, ta.remotePort } };
            }
            if (ta.isIPv6) {
                s.remoteIps6 = { toIp6Range(ta.remoteIp.v6, ta.remoteIp.v6) };
            } else if (ta.remoteIp.v4 != 0) {
                s.remoteIps4 = { { ta.remoteIp.v4, ta.remoteIp.v4 } };
            }
            appendLayers(ctx.specs, s, !ta.inbound, ta.inbound, !ta.isIPv6, ta.isIPv6);
        }
    }
}

bool isAppGroupBlocked(const CompileCtx &ctx, const FORT_APP_DATA &appData)
{
    if (!ctx.groups || !ctx.conf->flags.group_blocked || appData.groups == 0)
        return false;

    return fort_conf_groups_mask_blocked(ctx.groups, appData.groups) != FALSE;
}

void compileAppTarget(CompileCtx &ctx, const AppTarget &t)
{
    WfpFilterSpec appTmpl;
    appTmpl.appPath = t.appPath;
    appTmpl.serviceName = t.serviceName;
    appTmpl.meta.appId = t.data.app_id;
    appTmpl.meta.alerted = (t.data.flags.alerted != 0);

    const FORT_APP_FLAGS &af = t.data.flags;

    // 1. Blocked / Kill Process / Disabled Group
    if (af.blocked || af.kill_process || isAppGroupBlocked(ctx, t.data)) {
        WfpFilterSpec blk = appTmpl;
        blk.tag = t.tagPrefix + QStringLiteral(":blk");
        blk.name = QStringLiteral("ZeroWall App Block");
        blk.action = WfpAction::Block;
        blk.hardAction = true;
        blk.weight = WfpWeights::TierAppHardBlock;
        blk.meta.reason =
                isAppGroupBlocked(ctx, t.data) ? FORT_CONN_REASON_GROUP : FORT_CONN_REASON_PROGRAM;
        blk.meta.killProcess = (af.kill_process != 0);
        appendLayers(ctx.specs, blk, true, true, true, true);
        return;
    }

    // 2. Block Inbound / Block Outbound
    if (af.block_inbound) {
        WfpFilterSpec bi = appTmpl;
        bi.tag = t.tagPrefix + QStringLiteral(":blkin");
        bi.name = QStringLiteral("ZeroWall App Block Inbound");
        bi.action = WfpAction::Block;
        bi.weight = WfpWeights::TierAppDirLanBlock;
        bi.meta.reason = FORT_CONN_REASON_BLOCK_INBOUND;
        appendLayers(ctx.specs, bi, false, true, true, true);
    }
    if (af.block_outbound) {
        WfpFilterSpec bo = appTmpl;
        bo.tag = t.tagPrefix + QStringLiteral(":blkout");
        bo.name = QStringLiteral("ZeroWall App Block Outbound");
        bo.action = WfpAction::Block;
        bo.weight = WfpWeights::TierAppDirLanBlock;
        bo.meta.reason = FORT_CONN_REASON_BLOCK_OUTBOUND;
        appendLayers(ctx.specs, bo, true, false, true, true);
    }

    // 3. LAN Only (block non-LAN -> permit LAN then block rest at lower sub-tier)
    if (af.lan_only) {
        WfpFilterSpec lanAllow = appTmpl;
        lanAllow.tag = t.tagPrefix + QStringLiteral(":lan_ok");
        lanAllow.name = QStringLiteral("ZeroWall App LAN Only Allow");
        lanAllow.action = WfpAction::Permit;
        lanAllow.weight = WfpWeights::TierAppDirLanBlock - 10;
        lanAllow.meta.reason = FORT_CONN_REASON_PROGRAM;
        emitChunkedIps(ctx.specs, lanAllow, ctx.lanIps4, ctx.lanIps6, true, true);

        WfpFilterSpec lanBlk = appTmpl;
        lanBlk.tag = t.tagPrefix + QStringLiteral(":lan_blk");
        lanBlk.name = QStringLiteral("ZeroWall App LAN Only Block");
        lanBlk.action = WfpAction::Block;
        lanBlk.weight = WfpWeights::TierAppDirLanBlock - 20;
        lanBlk.meta.reason = FORT_CONN_REASON_LAN_ONLY;
        appendLayers(ctx.specs, lanBlk, true, true, true, true);
    }

    // 4. App Zones (reject / accept)
    if (t.data.zones.reject_mask != 0) {
        QVector<WfpIp4Range> r4;
        QVector<WfpIp6Range> r6;
        WfpRuleCompiler::extractZonesIps(
                ctx.zones, ctx.in.hostIpTable, t.data.zones.reject_mask, ctx.in.nowUnixTime, r4, r6);
        WfpFilterSpec zr = appTmpl;
        zr.tag = t.tagPrefix + QStringLiteral(":zr");
        zr.name = QStringLiteral("ZeroWall App Zone Reject");
        zr.action = WfpAction::Block;
        zr.weight = WfpWeights::TierAppZonesReject;
        zr.meta.reason = FORT_CONN_REASON_ZONE;
        emitChunkedIps(ctx.specs, zr, r4, r6, true, true);
    }
    if (t.data.zones.accept_mask != 0) {
        QVector<WfpIp4Range> a4;
        QVector<WfpIp6Range> a6;
        WfpRuleCompiler::extractZonesIps(
                ctx.zones, ctx.in.hostIpTable, t.data.zones.accept_mask, ctx.in.nowUnixTime, a4, a6);
        WfpFilterSpec za = appTmpl;
        za.tag = t.tagPrefix + QStringLiteral(":za");
        za.name = QStringLiteral("ZeroWall App Zone Accept");
        za.action = WfpAction::Permit;
        za.weight = WfpWeights::TierAppZonesAccept;
        za.meta.reason = FORT_CONN_REASON_ZONE;
        emitChunkedIps(ctx.specs, za, a4, a6, true, true);
    }

    // 5. Program Network Filters + App/Preset Rules + Terminating Rule
    if (t.rule) {
        quint64 weight = WfpWeights::TierAppFiltersBase;
        compileRuleObject(ctx, t.rule, 0, FORT_CONN_REASON_PROGRAM_FILTER, appTmpl,
                t.tagPrefix + QStringLiteral(":ar"), weight, 0);
    }

    // 6. Group Rules
    if (ctx.groups && ctx.rules && t.data.groups != 0) {
        const FORT_CONF_RULES_RT rt =
                fort_conf_rules_rt_make(ctx.rules, ctx.zones, ctx.activePeriodsMask);
        quint64 weight = WfpWeights::TierAppGroupRules;
        for (int g = 0; g < FORT_CONF_GROUP_MAX; ++g) {
            const quint32 bit = (1u << g);
            if ((t.data.groups & bit) == 0 || (ctx.groups->enabled_mask & bit) == 0)
                continue;

            const quint16 ruleId = ctx.groups->rule_ids[g];
            if (!fort_conf_rules_rt_rule_exists(&rt, ruleId))
                continue;

            PCFORT_CONF_RULE gRule = fort_conf_rules_rt_rule(&rt, ruleId);
            compileRuleObject(ctx, gRule, ruleId, FORT_CONN_REASON_RULE, appTmpl,
                    QString("%1:g%2").arg(t.tagPrefix).arg(g), weight, 0);
        }
    }

    // 7. Default App Action (Ask -> Block with ask meta, else Allow)
    const bool askApp = (af.ask != 0) || (af.alerted != 0 && ctx.conf->flags.ask_to_connect != 0);

    WfpFilterSpec defSpec = appTmpl;
    defSpec.tag = t.tagPrefix + QStringLiteral(":def");
    defSpec.name = askApp ? QStringLiteral("ZeroWall App Ask") : QStringLiteral("ZeroWall App Allow");
    defSpec.action = askApp ? WfpAction::Block : WfpAction::Permit;
    defSpec.weight = WfpWeights::TierAppDefaultAllow;
    defSpec.meta.reason = askApp ? FORT_CONN_REASON_ASK_PENDING : FORT_CONN_REASON_PROGRAM;
    defSpec.meta.ask = askApp;
    defSpec.meta.appAsked = askApp;
    appendLayers(ctx.specs, defSpec, true, true, true, true);
}

bool resolveAppEntryPath(const QString &rawPath, QString &outExePath, QString &outServiceName)
{
    QString svcName;
    if (FileUtil::isSvcHostService(rawPath, svcName)) {
        outServiceName = svcName;
        return true;
    }

    if (FileUtil::isSystemApp(rawPath)) {
        outExePath = QStringLiteral("System");
        return true;
    }

    const QString winPath = FileUtil::kernelPathToPath(rawPath);
    if (winPath.isEmpty())
        return false;

    outExePath = FileUtil::toNativeSeparators(winPath);
    return true;
}

QString appOverrideKey(const QString &exePath, const QString &serviceName)
{
    if (!serviceName.isEmpty())
        return QStringLiteral("svc:") + serviceName.toLower();

    if (!exePath.isEmpty())
        return QStringLiteral("exe:") + FileUtil::toNativeSeparators(exePath).toLower();

    return {};
}

void compileExeApps(CompileCtx &ctx)
{
    QSet<QString> overriddenKeys = ctx.in.removedAppKeys;
    for (const WfpDynamicApp &dyn : ctx.in.dynamicApps) {
        if (dyn.processId == 0) {
            const QString key = appOverrideKey(dyn.exePath, dyn.serviceName);
            if (!key.isEmpty()) {
                overriddenKeys.insert(key);
            }
        }
    }

    if (ctx.conf->exe_apps_n > 0) {
        const char *appPtr = ctx.conf->data + ctx.conf->exe_apps_off;

        for (quint16 i = 0; i < ctx.conf->exe_apps_n; ++i) {
            const auto *entry = reinterpret_cast<PCFORT_APP_ENTRY>(appPtr);
            const QString rawPath =
                    QString::fromWCharArray(entry->path, int(entry->path_len / sizeof(WCHAR)));

            AppTarget target;
            target.tagPrefix = QString("app:%1").arg(entry->app_data.app_id);
            target.data = entry->app_data;
            target.rule = fort_conf_app_entry_rule(entry);

            if (resolveAppEntryPath(rawPath, target.appPath, target.serviceName)) {
                const QString key = appOverrideKey(target.appPath, target.serviceName);
                if (!overriddenKeys.contains(key)) {
                    compileAppTarget(ctx, target);
                }
            }

            appPtr += fort_conf_app_entry_size(entry);
        }
    }

    int dynIdx = 0;
    for (const WfpDynamicApp &dyn : ctx.in.dynamicApps) {
        if (dyn.exePath.isEmpty() && dyn.serviceName.isEmpty())
            continue;

        AppTarget target;
        target.tagPrefix = QString("dyn:%1:%2").arg(dyn.processId).arg(dynIdx++);
        target.appPath = dyn.exePath.isEmpty() ? QString() : FileUtil::toNativeSeparators(dyn.exePath);
        target.serviceName = dyn.serviceName;
        target.data = dyn.appData;
        target.rule = dyn.ruleData.isEmpty()
                ? nullptr
                : reinterpret_cast<PCFORT_CONF_RULE>(dyn.ruleData.constData());
        compileAppTarget(ctx, target);
    }
}

void compileFilterModeCatchAll(CompileCtx &ctx)
{
    const FORT_CONF_FLAGS &flags = ctx.conf->flags;

    // Filter Mode: AutoLearn=0, AskToConnect=1, BlockAll=2, AllowAll=3, Ignore=4
    if (flags.filter_mode == 4) // ModeIgnore
        return;

    const bool isAsk = (flags.ask_to_connect != 0);
    const bool isBlock = isAsk || (flags.app_block_all != 0 && !flags.allow_all_new);

    WfpFilterSpec catchAll;
    catchAll.tag = QStringLiteral("sys:filter_mode");
    catchAll.name =
            isBlock ? QStringLiteral("ZeroWall Default Block") : QStringLiteral("ZeroWall Default Allow");
    catchAll.action = isBlock ? WfpAction::Block : WfpAction::Permit;
    catchAll.weight = WfpWeights::TierFilterModeCatchAll;
    catchAll.meta.reason =
            isAsk ? FORT_CONN_REASON_ASK_PENDING : FORT_CONN_REASON_FILTER_MODE;
    catchAll.meta.ask = isAsk;
    catchAll.meta.appAsked = isAsk;

    appendLayers(ctx.specs, catchAll, true, true, true, true);
}

void compilePortServicesAndPublicPolicy(CompileCtx &ctx)
{
    QVector<WfpIp4Range> lan4 = ctx.in.trustedLanIp4;
    QVector<WfpIp6Range> lan6 = ctx.in.trustedLanIp6;
    if (lan4.isEmpty()) {
        // Fallback to standard RFC1918 + link-local + loopback ranges
        lan4.append({ 0x7F000000u, 0x7FFFFFFFu }); // 127.0.0.0/8
        lan4.append({ 0x0A000000u, 0x0AFFFFFFu }); // 10.0.0.0/8
        lan4.append({ 0xAC100000u, 0xAC1FFFFFu }); // 172.16.0.0/12
        lan4.append({ 0xC0A80000u, 0xC0A8FFFFu }); // 192.168.0.0/16
        lan4.append({ 0xA9FE0000u, 0xA9FEFFFFu }); // 169.254.0.0/16
    }

    quint32 ruleOrder = 0;
    for (const auto &ps : ctx.in.portServiceRules) {
        if (ps.ports.isEmpty() || ps.protoMask == 0 || (!ps.inbound && !ps.outbound))
            continue;

        QVector<quint8> protos;
        if (ps.protoMask & 0x1)
            protos.append(IpProtoTcp);
        if (ps.protoMask & 0x2)
            protos.append(IpProtoUdp);

        const quint64 allowWeight = WfpWeights::orderedWeight(
                WfpWeights::TierPortServiceAllow, ruleOrder);
        const quint64 blockWeight = WfpWeights::orderedWeight(
                WfpWeights::TierPortServiceBlock, ruleOrder);

        for (const quint8 proto : protos) {
            const QString protoTag = (proto == IpProtoTcp) ? QStringLiteral("tcp")
                                                           : QStringLiteral("udp");
            const auto emitDir = [&](bool isInbound) {
                const QString dirTag = isInbound ? QStringLiteral("in") : QStringLiteral("out");
                const QString baseTag = QStringLiteral("ps:%1:%2:%3")
                                                .arg(ps.id, protoTag, dirTag);

                auto makeSpec = [&](const QString &suffix, WfpAction act, quint64 wt,
                                        bool hard) -> WfpFilterSpec {
                    WfpFilterSpec spec;
                    spec.tag = baseTag + suffix;
                    spec.name = QStringLiteral("ZeroWall Port Service: %1").arg(ps.name);
                    spec.action = act;
                    spec.hardAction = hard;
                    spec.ipProto = proto;
                    spec.weight = wt;
                    spec.meta.reason = FORT_CONN_REASON_RULE_GLOB_PRE;
                    if (isInbound) {
                        spec.localPorts = ps.ports;
                    } else {
                        spec.remotePorts = ps.ports;
                    }
                    return spec;
                };

                if (ps.action == QLatin1String("allow")) {
                    const WfpFilterSpec spec = makeSpec(
                            QStringLiteral(":allow"), WfpAction::Permit, allowWeight, false);
                    appendLayers(ctx.specs, spec, !isInbound, isInbound, true, true);
                } else if (ps.action == QLatin1String("block")) {
                    WfpFilterSpec spec = makeSpec(
                            QStringLiteral(":block"), WfpAction::Block, blockWeight, true);
                    spec.nonLoopbackOnly = true;
                    appendLayers(ctx.specs, spec, !isInbound, isInbound, true, true);
                } else if (ps.action == QLatin1String("lan_only")) {
                    WfpFilterSpec lanSpec = makeSpec(
                            QStringLiteral(":lan"), WfpAction::Permit, allowWeight, false);
                    emitChunkedIp4(ctx.specs, lanSpec, lan4, !isInbound, isInbound);
                    emitChunkedIp6(ctx.specs, lanSpec, lan6, !isInbound, isInbound);

                    WfpFilterSpec blockSpec = makeSpec(
                            QStringLiteral(":nonlan"), WfpAction::Block, blockWeight, true);
                    blockSpec.nonLoopbackOnly = true;
                    appendLayers(ctx.specs, blockSpec, !isInbound, isInbound, true, true);
                }
            };

            if (ps.inbound) {
                emitDir(true);
            }
            if (ps.outbound) {
                emitDir(false);
            }
        }
        ++ruleOrder;
    }

    if (ctx.in.publicBlockInbound) {
        WfpFilterSpec pubBlock;
        pubBlock.tag = QStringLiteral("netprofile:public:block_in");
        pubBlock.name = QStringLiteral("ZeroWall Public Network Block Inbound");
        pubBlock.action = WfpAction::Block;
        pubBlock.hardAction = true;
        pubBlock.nonLoopbackOnly = true;
        pubBlock.weight = WfpWeights::TierPublicInboundBlock;
        pubBlock.meta.reason = FORT_CONN_REASON_FILTER_MODE;
        appendLayers(ctx.specs, pubBlock, /*hasOut=*/false, /*hasIn=*/true, true, true);
    }
}

} // namespace

void WfpRuleCompiler::extractAddrList(
        PCFORT_CONF_ADDR_LIST addrList, QVector<WfpIp4Range> &ip4s, QVector<WfpIp6Range> &ip6s)
{
    if (!addrList)
        return;

    const quint32 *v4 = addrList->ip;
    for (quint32 i = 0; i < addrList->ip_n; ++i) {
        ip4s.append({ v4[i], v4[i] });
    }

    // FORT_CONF_ADDR_LIST stores ranges in SoA layout: all 'from' values followed by all 'to' values.
    const quint32 *v4From = v4 + addrList->ip_n;
    const quint32 *v4To = v4From + addrList->pair_n;
    for (quint32 i = 0; i < addrList->pair_n; ++i) {
        ip4s.append({ v4From[i], v4To[i] });
    }

    const char *v6Ptr = reinterpret_cast<const char *>(addrList)
            + FORT_CONF_ADDR4_LIST_SIZE(addrList->ip_n, addrList->pair_n);
    const auto *addrList6 = reinterpret_cast<PCFORT_CONF_ADDR_LIST>(v6Ptr);

    const auto *v6 = reinterpret_cast<const ip6_addr_t *>(addrList6->ip);
    for (quint32 i = 0; i < addrList6->ip_n; ++i) {
        ip6s.append(toIp6Range(v6[i], v6[i]));
    }

    const auto *v6From = v6 + addrList6->ip_n;
    const auto *v6To = v6From + addrList6->pair_n;
    for (quint32 i = 0; i < addrList6->pair_n; ++i) {
        ip6s.append(toIp6Range(v6From[i], v6To[i]));
    }
}

void WfpRuleCompiler::extractZonesIps(PCFORT_CONF_ZONES zones, const HostIpTable *hostIpTable,
        quint32 zonesMask, qint64 nowUnixTime, QVector<WfpIp4Range> &ip4s,
        QVector<WfpIp6Range> &ip6s)
{
    if (zonesMask == 0)
        return;

    if (zones) {
        const quint32 activeMask = zonesMask & zones->mask & zones->enabled_mask;
        for (int i = 0; i < FORT_CONF_ZONE_MAX; ++i) {
            if ((activeMask & (1u << i)) == 0)
                continue;

            const auto *addrList =
                    reinterpret_cast<PCFORT_CONF_ADDR_LIST>(zones->data + zones->addr_off[i]);
            extractAddrList(addrList, ip4s, ip6s);
        }
    }

    if (hostIpTable) {
        const quint32 enabledHostMask = zones ? (zonesMask & zones->enabled_mask) : zonesMask;
        hostIpTable->ipsForZonesMask(enabledHostMask, ip4s, ip6s, nowUnixTime);
    }
}

QVector<WfpFilterSpec> WfpRuleCompiler::compile(const WfpCompileInput &input)
{
    if (!input.drvConfIo)
        return {};

    CompileCtx ctx { .in = input };
    ctx.confIo = static_cast<PCFORT_CONF_IO>(input.drvConfIo);
    ctx.conf = &ctx.confIo->conf;
    ctx.zones = static_cast<PCFORT_CONF_ZONES>(input.drvZones);
    ctx.rules = static_cast<PCFORT_CONF_RULES>(input.drvRules);
    ctx.groups = static_cast<PCFORT_CONF_GROUPS>(input.drvGroups);
    ctx.activePeriodsMask = ctx.confIo->periods.active_mask;

    if (!ctx.conf->flags.filter_enabled)
        return {};

    compileServiceAndLoopback(ctx);
    compileBlockAllAndDns(ctx);

    if (ctx.conf->flags.block_traffic)
        return ctx.specs;

    compileAddressGroups(ctx);
    compilePortServicesAndPublicPolicy(ctx);
    compileGlobalRules(ctx, /*isPost=*/false);
    compileTempAllows(ctx);
    compileExeApps(ctx);
    compileGlobalRules(ctx, /*isPost=*/true);
    compileFilterModeCatchAll(ctx);

    return ctx.specs;
}
