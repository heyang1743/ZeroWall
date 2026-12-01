#include "wfpsession.h"

#include <QLoggingCategory>
#include <QSet>

#include <cstring>
#include <memory>
#include <vector>

#include <common/common.h>
#include <common/fortguid.h>
#include <common/processhardening.h>
#include <util/fileutil.h>

#include <aclapi.h>

#include "wfpbootfilter.h"

namespace {

const QLoggingCategory LC("engine.wfp.session");

const GUID &layerKeyFor(WfpLayer layer)
{
    switch (layer) {
    case WfpLayer::ConnectV4:
        return FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    case WfpLayer::ConnectV6:
        return FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    case WfpLayer::AcceptV4:
        return FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    case WfpLayer::AcceptV6:
        return FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    }
    return FWPM_LAYER_ALE_AUTH_CONNECT_V4;
}

struct ConditionArena
{
    std::vector<FWPM_FILTER_CONDITION0> conditions;
    std::vector<FWP_RANGE0> ranges;
    std::vector<FWP_BYTE_ARRAY16> v6Addrs;
    std::vector<FWP_BYTE_BLOB> blobs;
    std::vector<std::wstring> strings;
    std::vector<std::vector<BYTE>> buffers;
    FWP_BYTE_BLOB *wfpAppId = nullptr;

    ~ConditionArena()
    {
        if (wfpAppId) {
            FwpmFreeMemory0(reinterpret_cast<void **>(&wfpAppId));
        }
    }

    void reserveForSpec(const WfpFilterSpec &spec)
    {
        const size_t totalRanges = spec.localIps4.size() + spec.remoteIps4.size()
                + spec.localIps6.size() + spec.remoteIps6.size() + spec.localPorts.size()
                + spec.remotePorts.size();
        ranges.reserve(totalRanges + 4);
        v6Addrs.reserve((spec.localIps6.size() + spec.remoteIps6.size()) * 2 + 2);
        conditions.reserve(totalRanges + 8);
        blobs.reserve(4);
        strings.reserve(4);
        buffers.reserve(4);
    }

    bool addAppCondition(const QString &appPath)
    {
        if (appPath.isEmpty())
            return true;

        FWPM_FILTER_CONDITION0 cond = {};
        cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;

        if (appPath.compare(QLatin1String("System"), Qt::CaseInsensitive) == 0) {
            strings.emplace_back(L"System");
            FWP_BYTE_BLOB blob = {};
            blob.size = UINT32((strings.back().size() + 1) * sizeof(wchar_t));
            blob.data = reinterpret_cast<UINT8 *>(strings.back().data());
            blobs.push_back(blob);
            cond.conditionValue.byteBlob = &blobs.back();
            conditions.push_back(cond);
            return true;
        }

        const std::wstring wpath = appPath.toStdWString();
        const DWORD status = FwpmGetAppIdFromFileName0(wpath.c_str(), &wfpAppId);
        if (status == ERROR_SUCCESS && wfpAppId) {
            cond.conditionValue.byteBlob = wfpAppId;
            conditions.push_back(cond);
            return true;
        }

        // Fallback for protected paths (e.g. WindowsApps) where FwpmGetAppIdFromFileName0 cannot
        // open the file: WFP ALE_APP_ID is a lowercase NT device path UTF-16LE blob.
        const QString kernelPath = FileUtil::pathToKernelPath(appPath, /*lower=*/true);
        if (!kernelPath.startsWith(QLatin1String("\\device\\"), Qt::CaseInsensitive)) {
            qCWarning(LC) << "FwpmGetAppIdFromFileName0 failed for" << appPath << "status:"
                          << Qt::hex << status;
            return false;
        }

        strings.emplace_back(kernelPath.toStdWString());
        FWP_BYTE_BLOB blob = {};
        blob.size = UINT32((strings.back().size() + 1) * sizeof(wchar_t));
        blob.data = reinterpret_cast<UINT8 *>(strings.back().data());
        blobs.push_back(blob);
        cond.conditionValue.byteBlob = &blobs.back();
        conditions.push_back(cond);
        return true;
    }

    bool addServiceSidCondition(const QString &serviceName)
    {
        if (serviceName.isEmpty())
            return true;

        const std::wstring account = L"NT SERVICE\\" + serviceName.toStdWString();
        DWORD sidSize = 0;
        DWORD domainSize = 0;
        SID_NAME_USE use = SidTypeUnknown;
        LookupAccountNameW(nullptr, account.c_str(), nullptr, &sidSize, nullptr, &domainSize, &use);
        if (sidSize == 0)
            return false;

        std::vector<BYTE> sidBuf(sidSize);
        std::vector<wchar_t> domainBuf(domainSize + 1);
        if (!LookupAccountNameW(nullptr, account.c_str(), sidBuf.data(), &sidSize, domainBuf.data(),
                    &domainSize, &use))
            return false;

        EXPLICIT_ACCESS_W ea = {};
        ea.grfAccessPermissions = FWP_ACTRL_MATCH_FILTER;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sidBuf.data());

        PACL dacl = nullptr;
        if (SetEntriesInAclW(1, &ea, nullptr, &dacl) != ERROR_SUCCESS)
            return false;

        SECURITY_DESCRIPTOR absSd = {};
        InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&absSd, TRUE, dacl, FALSE);

        DWORD selfRelSize = 0;
        MakeSelfRelativeSD(&absSd, nullptr, &selfRelSize);
        if (selfRelSize == 0) {
            LocalFree(dacl);
            return false;
        }

        buffers.emplace_back(selfRelSize);
        const BOOL ok = MakeSelfRelativeSD(&absSd, buffers.back().data(), &selfRelSize);
        LocalFree(dacl);
        if (!ok)
            return false;

        FWP_BYTE_BLOB sdBlob = {};
        sdBlob.size = selfRelSize;
        sdBlob.data = buffers.back().data();
        blobs.push_back(sdBlob);

        FWPM_FILTER_CONDITION0 cond = {};
        cond.fieldKey = FWPM_CONDITION_ALE_USER_ID;
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
        cond.conditionValue.sd = &blobs.back();
        conditions.push_back(cond);
        return true;
    }

    void addIp4Ranges(const GUID &fieldKey, const QVector<WfpIp4Range> &ips, bool negate)
    {
        for (const WfpIp4Range &r : ips) {
            if (r.from > r.to) {
                qCWarning(LC) << "Skipping inverted IPv4 range:" << Qt::hex << r.from << ">" << r.to;
                continue;
            }
            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = fieldKey;
            if (r.from == r.to) {
                cond.matchType = negate ? FWP_MATCH_NOT_EQUAL : FWP_MATCH_EQUAL;
                cond.conditionValue.type = FWP_UINT32;
                cond.conditionValue.uint32 = r.from;
            } else {
                FWP_RANGE0 range = {};
                range.valueLow.type = FWP_UINT32;
                range.valueLow.uint32 = r.from;
                range.valueHigh.type = FWP_UINT32;
                range.valueHigh.uint32 = r.to;
                ranges.push_back(range);

                cond.matchType = FWP_MATCH_RANGE;
                cond.conditionValue.type = FWP_RANGE_TYPE;
                cond.conditionValue.rangeValue = &ranges.back();
            }
            conditions.push_back(cond);
        }
    }

    void addIp6Ranges(const GUID &fieldKey, const QVector<WfpIp6Range> &ips, bool negate)
    {
        for (const WfpIp6Range &r : ips) {
            if (std::memcmp(r.from.data(), r.to.data(), 16) > 0) {
                qCWarning(LC) << "Skipping inverted IPv6 range";
                continue;
            }
            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = fieldKey;
            if (r.from == r.to) {
                FWP_BYTE_ARRAY16 a = {};
                std::memcpy(a.byteArray16, r.from.data(), 16);
                v6Addrs.push_back(a);

                cond.matchType = negate ? FWP_MATCH_NOT_EQUAL : FWP_MATCH_EQUAL;
                cond.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
                cond.conditionValue.byteArray16 = &v6Addrs.back();
            } else {
                FWP_BYTE_ARRAY16 lo = {};
                FWP_BYTE_ARRAY16 hi = {};
                std::memcpy(lo.byteArray16, r.from.data(), 16);
                std::memcpy(hi.byteArray16, r.to.data(), 16);
                v6Addrs.push_back(lo);
                FWP_BYTE_ARRAY16 *loPtr = &v6Addrs.back();
                v6Addrs.push_back(hi);
                FWP_BYTE_ARRAY16 *hiPtr = &v6Addrs.back();

                FWP_RANGE0 range = {};
                range.valueLow.type = FWP_BYTE_ARRAY16_TYPE;
                range.valueLow.byteArray16 = loPtr;
                range.valueHigh.type = FWP_BYTE_ARRAY16_TYPE;
                range.valueHigh.byteArray16 = hiPtr;
                ranges.push_back(range);

                cond.matchType = FWP_MATCH_RANGE;
                cond.conditionValue.type = FWP_RANGE_TYPE;
                cond.conditionValue.rangeValue = &ranges.back();
            }
            conditions.push_back(cond);
        }
    }

    void addPortRanges(const GUID &fieldKey, const QVector<WfpPortRange> &ports, bool negate)
    {
        for (const WfpPortRange &r : ports) {
            if (r.from > r.to) {
                qCWarning(LC) << "Skipping inverted port range:" << r.from << ">" << r.to;
                continue;
            }
            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = fieldKey;
            if (r.from == r.to) {
                cond.matchType = negate ? FWP_MATCH_NOT_EQUAL : FWP_MATCH_EQUAL;
                cond.conditionValue.type = FWP_UINT16;
                cond.conditionValue.uint16 = r.from;
            } else {
                FWP_RANGE0 range = {};
                range.valueLow.type = FWP_UINT16;
                range.valueLow.uint16 = r.from;
                range.valueHigh.type = FWP_UINT16;
                range.valueHigh.uint16 = r.to;
                ranges.push_back(range);

                cond.matchType = FWP_MATCH_RANGE;
                cond.conditionValue.type = FWP_RANGE_TYPE;
                cond.conditionValue.rangeValue = &ranges.back();
            }
            conditions.push_back(cond);
        }
    }

    void addFlagsAndProto(const WfpFilterSpec &spec)
    {
        if (spec.loopbackOnly || spec.nonLoopbackOnly) {
            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = FWPM_CONDITION_FLAGS;
            cond.matchType = spec.loopbackOnly ? FWP_MATCH_FLAGS_ALL_SET : FWP_MATCH_FLAGS_NONE_SET;
            cond.conditionValue.type = FWP_UINT32;
            cond.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            conditions.push_back(cond);
        }

        if (spec.ipProto != 0) {
            FWPM_FILTER_CONDITION0 cond = {};
            cond.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            cond.matchType = spec.negateProto ? FWP_MATCH_NOT_EQUAL : FWP_MATCH_EQUAL;
            cond.conditionValue.type = FWP_UINT8;
            cond.conditionValue.uint8 = spec.ipProto;
            conditions.push_back(cond);
        }
    }
};

} // namespace

WfpSession::~WfpSession()
{
    close();
}

void WfpSession::setTamperCallback(TamperCallback cb)
{
    QMutexLocker locker(&m_mutex);
    m_tamperCb = std::move(cb);
}

bool WfpSession::open(bool bootFilter)
{
    if (m_engine)
        return true;

    m_bootFilter = bootFilter;

    // Build explicit SECURITY_DESCRIPTOR for WFP Provider/Sublayer/Filters:
    // - When running as SYSTEM service: SYSTEM has full control, Administrators read-only.
    // - When running as elevated Admin (portable mode): SYSTEM + Administrators full control.
    if (!m_objectSd) {
        const wchar_t *sddl = ZeroWallSecurity::isCurrentProcessSystem()
                ? L"D:(A;;GA;;;SY)(A;;GR;;;BA)"
                : L"D:(A;;GA;;;SY)(A;;GA;;;BA)";
        m_objectSd = ZeroWallSecurity::buildSecurityDescriptorFromSddl(sddl);
    }

    FWPM_SESSION0 session = {};
    session.displayData.name = const_cast<wchar_t *>(L"ZeroWallSession");
    session.displayData.description =
            const_cast<wchar_t *>(L"ZeroWall User-Mode Dynamic WFP Session");
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    HANDLE engine = nullptr;
    const DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
    if (status != ERROR_SUCCESS) {
        m_lastError = status;
        qCWarning(LC) << "FwpmEngineOpen0 failed:" << Qt::hex << status;
        return false;
    }

    m_engine = engine;

    if (!registerProviderAndSublayer(bootFilter)) {
        close();
        return false;
    }

    purgeStaleProviderFilters();
    startTamperWatchdog();
    m_lastError = 0;
    return true;
}

void WfpSession::close()
{
    stopTamperWatchdog();

    {
        QMutexLocker locker(&m_mutex);
        m_activeByTag.clear();
        m_metaById.clear();
    }

    if (m_engine) {
        FwpmEngineClose0(static_cast<HANDLE>(m_engine));
        m_engine = nullptr;
    }

    if (m_objectSd) {
        LocalFree(m_objectSd);
        m_objectSd = nullptr;
    }
}

bool WfpSession::setBootFilter(bool bootFilter)
{
    if (m_bootFilter == bootFilter)
        return true;

    m_bootFilter = bootFilter;

    if (bootFilter) {
        return WfpBootFilter::registerBootFilters(true);
    }

    // Remove boot/persist block filters while keeping live session active
    HANDLE engine = static_cast<HANDLE>(m_engine);
    if (!engine) {
        return WfpBootFilter::unregisterBootFilters();
    }

    if (FwpmTransactionBegin0(engine, 0) != ERROR_SUCCESS)
        return false;

    FwpmFilterDeleteByKey0(engine, &FORT_GUID_BOOT_FILTER_CONNECT_V4);
    FwpmFilterDeleteByKey0(engine, &FORT_GUID_BOOT_FILTER_CONNECT_V6);
    FwpmFilterDeleteByKey0(engine, &FORT_GUID_BOOT_FILTER_ACCEPT_V4);
    FwpmFilterDeleteByKey0(engine, &FORT_GUID_BOOT_FILTER_ACCEPT_V6);
    FwpmFilterDeleteByKey0(engine, &FORT_GUID_PERSIST_FILTER_CONNECT_V4);
    FwpmFilterDeleteByKey0(engine, &FORT_GUID_PERSIST_FILTER_CONNECT_V6);
    FwpmFilterDeleteByKey0(engine, &FORT_GUID_PERSIST_FILTER_ACCEPT_V4);
    FwpmFilterDeleteByKey0(engine, &FORT_GUID_PERSIST_FILTER_ACCEPT_V6);

    return FwpmTransactionCommit0(engine) == ERROR_SUCCESS;
}

bool WfpSession::registerProviderAndSublayer(bool persistent)
{
    HANDLE engine = static_cast<HANDLE>(m_engine);

    DWORD status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        m_lastError = status;
        return false;
    }

    FWPM_PROVIDER0 provider = {};
    provider.providerKey = FORT_GUID_PROVIDER;
    provider.displayData.name = const_cast<wchar_t *>(L"ZeroWall");
    provider.displayData.description =
            const_cast<wchar_t *>(L"ZeroWall User-Mode WFP Provider");
    provider.flags = persistent ? FWPM_PROVIDER_FLAG_PERSISTENT : 0;

    status = FwpmProviderAdd0(
            engine, &provider, static_cast<PSECURITY_DESCRIPTOR>(m_objectSd));
    if (status != ERROR_SUCCESS && status != FWP_E_ALREADY_EXISTS) {
        FwpmTransactionAbort0(engine);
        m_lastError = status;
        return false;
    }

    FWPM_SUBLAYER0 sublayer = {};
    sublayer.subLayerKey = FORT_GUID_SUBLAYER;
    sublayer.displayData.name = const_cast<wchar_t *>(L"ZeroWallSublayer");
    sublayer.displayData.description =
            const_cast<wchar_t *>(L"ZeroWall User-Mode Sublayer");
    sublayer.providerKey = const_cast<GUID *>(&FORT_GUID_PROVIDER);
    sublayer.flags = persistent ? FWPM_SUBLAYER_FLAG_PERSISTENT : 0;
    sublayer.weight = 0xFFFF;

    status = FwpmSubLayerAdd0(
            engine, &sublayer, static_cast<PSECURITY_DESCRIPTOR>(m_objectSd));
    if (status != ERROR_SUCCESS && status != FWP_E_ALREADY_EXISTS) {
        FwpmTransactionAbort0(engine);
        m_lastError = status;
        return false;
    }

    status = FwpmTransactionCommit0(engine);
    if (status != ERROR_SUCCESS) {
        m_lastError = status;
        return false;
    }

    return true;
}

void WfpSession::purgeStaleProviderFilters()
{
    HANDLE engine = static_cast<HANDLE>(m_engine);
    if (!engine)
        return;

    FWPM_FILTER_ENUM_TEMPLATE0 tmpl = {};
    tmpl.providerKey = const_cast<GUID *>(&FORT_GUID_PROVIDER);
    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    tmpl.actionMask = 0xFFFFFFFF;

    HANDLE enumHandle = nullptr;
    if (FwpmFilterCreateEnumHandle0(engine, &tmpl, &enumHandle) != ERROR_SUCCESS)
        return;

    QVector<UINT64> staleIds;
    FWPM_FILTER0 **entries = nullptr;
    UINT32 numReturned = 0;

    while (FwpmFilterEnum0(engine, enumHandle, 256, &entries, &numReturned) == ERROR_SUCCESS
            && numReturned > 0) {
        for (UINT32 i = 0; i < numReturned; ++i) {
            const FWPM_FILTER0 *f = entries[i];
            const bool isBoot = (f->flags & (FWPM_FILTER_FLAG_BOOTTIME | FWPM_FILTER_FLAG_PERSISTENT))
                    != 0;
            if (!isBoot && f->subLayerKey == FORT_GUID_SUBLAYER) {
                staleIds.append(f->filterId);
            }
        }
        FwpmFreeMemory0(reinterpret_cast<void **>(&entries));
    }

    FwpmFilterDestroyEnumHandle0(engine, enumHandle);

    if (staleIds.isEmpty())
        return;

    if (FwpmTransactionBegin0(engine, 0) == ERROR_SUCCESS) {
        for (const UINT64 id : staleIds) {
            FwpmFilterDeleteById0(engine, id);
        }
        FwpmTransactionCommit0(engine);
    }
}

bool WfpSession::addFilter(const WfpFilterSpec &spec, quint64 &outFilterId)
{
    ConditionArena arena;
    arena.reserveForSpec(spec);

    if (!arena.addAppCondition(spec.appPath)) {
        // Non-existent file paths cannot be resolved by FwpmGetAppIdFromFileName0; skip cleanly
        return false;
    }
    if (!arena.addServiceSidCondition(spec.serviceName)) {
        return false;
    }

    arena.addFlagsAndProto(spec);

    if (spec.isIPv6()) {
        arena.addIp6Ranges(FWPM_CONDITION_IP_LOCAL_ADDRESS, spec.localIps6, spec.negateLocalIps);
        arena.addIp6Ranges(FWPM_CONDITION_IP_REMOTE_ADDRESS, spec.remoteIps6, spec.negateRemoteIps);
    } else {
        arena.addIp4Ranges(FWPM_CONDITION_IP_LOCAL_ADDRESS, spec.localIps4, spec.negateLocalIps);
        arena.addIp4Ranges(FWPM_CONDITION_IP_REMOTE_ADDRESS, spec.remoteIps4, spec.negateRemoteIps);
    }

    arena.addPortRanges(FWPM_CONDITION_IP_LOCAL_PORT, spec.localPorts, spec.negateLocalPorts);
    arena.addPortRanges(FWPM_CONDITION_IP_REMOTE_PORT, spec.remotePorts, spec.negateRemotePorts);

    std::wstring wname = spec.name.isEmpty() ? L"ZeroWall" : spec.name.toStdWString();
    UINT64 weightVal = spec.weight;

    FWPM_FILTER0 filter = {};
    filter.displayData.name = wname.data();
    filter.providerKey = const_cast<GUID *>(&FORT_GUID_PROVIDER);
    filter.layerKey = layerKeyFor(spec.layer);
    filter.subLayerKey = FORT_GUID_SUBLAYER;
    filter.weight.type = FWP_UINT64;
    filter.weight.uint64 = &weightVal;
    filter.action.type = (spec.action == WfpAction::Permit) ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    if (spec.hardAction) {
        filter.flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
    }
    filter.numFilterConditions = UINT32(arena.conditions.size());
    filter.filterCondition = arena.conditions.empty() ? nullptr : arena.conditions.data();

    UINT64 filterId = 0;
    const DWORD status = FwpmFilterAdd0(static_cast<HANDLE>(m_engine), &filter,
            static_cast<PSECURITY_DESCRIPTOR>(m_objectSd), &filterId);
    if (status != ERROR_SUCCESS) {
        m_lastError = status;
        qCWarning(LC) << "FwpmFilterAdd0 failed for" << spec.tag << "status:" << Qt::hex << status;
        return false;
    }

    outFilterId = filterId;
    return true;
}

bool WfpSession::applySpecs(const QVector<WfpFilterSpec> &specs)
{
    HANDLE engine = static_cast<HANDLE>(m_engine);
    if (!engine)
        return false;

    QHash<QString, QByteArray> desiredFp;
    desiredFp.reserve(specs.size());
    for (const WfpFilterSpec &s : specs) {
        desiredFp.insert(s.tag, s.fingerprint());
    }

    QVector<QString> tagsToRemove;
    QVector<quint64> idsToRemove;

    {
        QMutexLocker locker(&m_mutex);
        for (auto it = m_activeByTag.constBegin(); it != m_activeByTag.constEnd(); ++it) {
            const auto dit = desiredFp.constFind(it.key());
            if (dit == desiredFp.constEnd() || dit.value() != it->fingerprint) {
                tagsToRemove.append(it.key());
                idsToRemove.append(it->filterId);
            }
        }
    }

    m_applyingSpecs.store(true);
    DWORD status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        m_applyingSpecs.store(false);
        m_lastError = status;
        return false;
    }

    for (const quint64 id : idsToRemove) {
        FwpmFilterDeleteById0(engine, id);
    }

    QVector<QPair<QString, ActiveFilter>> added;
    for (const WfpFilterSpec &s : specs) {
        bool alreadyActive = false;
        {
            QMutexLocker locker(&m_mutex);
            const auto it = m_activeByTag.constFind(s.tag);
            alreadyActive = (it != m_activeByTag.constEnd()
                    && it->fingerprint == desiredFp.value(s.tag));
        }
        if (alreadyActive)
            continue;

        quint64 newId = 0;
        if (addFilter(s, newId)) {
            added.append({ s.tag, { newId, desiredFp.value(s.tag), s.meta } });
        }
    }

    status = FwpmTransactionCommit0(engine);
    if (status != ERROR_SUCCESS) {
        FwpmTransactionAbort0(engine);
        m_applyingSpecs.store(false);
        m_lastError = status;
        qCWarning(LC) << "FwpmTransactionCommit0 failed:" << Qt::hex << status;
        return false;
    }

    {
        QMutexLocker locker(&m_mutex);
        for (int i = 0; i < tagsToRemove.size(); ++i) {
            m_metaById.remove(idsToRemove[i]);
            m_activeByTag.remove(tagsToRemove[i]);
        }
        for (const auto &item : added) {
            m_activeByTag.insert(item.first, item.second);
            m_metaById.insert(item.second.filterId, item.second.meta);
        }
    }

    m_applyingSpecs.store(false);
    m_lastError = 0;
    return true;
}

void WfpSession::startTamperWatchdog()
{
    HANDLE engine = static_cast<HANDLE>(m_engine);
    if (!engine || m_changeSubHandle)
        return;

    FWPM_FILTER_ENUM_TEMPLATE0 tmpl = {};
    tmpl.providerKey = const_cast<GUID *>(&FORT_GUID_PROVIDER);
    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    tmpl.actionMask = 0xFFFFFFFF;

    FWPM_FILTER_SUBSCRIPTION0 sub = {};
    sub.enumTemplate = &tmpl;
    sub.flags = FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE | FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD;

    auto callback = [](void *context, const FWPM_FILTER_CHANGE0 *change) {
        if (!context || !change)
            return;
        auto *self = static_cast<WfpSession *>(context);
        self->handleExternalFilterChange(static_cast<quint32>(change->changeType), change->filterId);
    };

    HANDLE subHandle = nullptr;
    const DWORD st = FwpmFilterSubscribeChanges0(engine, &sub, callback, this, &subHandle);
    if (st == ERROR_SUCCESS && subHandle) {
        m_changeSubHandle = subHandle;
    } else {
        qCWarning(LC) << "FwpmFilterSubscribeChanges0 failed:" << Qt::hex << st;
    }
}

void WfpSession::stopTamperWatchdog()
{
    if (m_engine && m_changeSubHandle) {
        FwpmFilterUnsubscribeChanges0(
                static_cast<HANDLE>(m_engine), static_cast<HANDLE>(m_changeSubHandle));
        m_changeSubHandle = nullptr;
    }
}

void WfpSession::handleExternalFilterChange(quint32 changeType, quint64 filterId)
{
    if (m_applyingSpecs.load())
        return;

    TamperCallback cb;
    bool trackedId = false;
    {
        QMutexLocker locker(&m_mutex);
        trackedId = m_metaById.contains(filterId);
        cb = m_tamperCb;
    }

    if (changeType == FWPM_CHANGE_DELETE && trackedId) {
        // Evict deleted ID from active map so immediate syncAll() re-adds it
        {
            QMutexLocker locker(&m_mutex);
            m_metaById.remove(filterId);
            for (auto it = m_activeByTag.begin(); it != m_activeByTag.end();) {
                if (it->filterId == filterId) {
                    it = m_activeByTag.erase(it);
                } else {
                    ++it;
                }
            }
        }
        if (cb) {
            cb(QStringLiteral("External WFP filter deletion detected (filterId=%1); auto-healing")
                            .arg(filterId));
        }
    } else if (changeType == FWPM_CHANGE_ADD && !trackedId) {
        if (cb) {
            cb(QStringLiteral("Unexpected external WFP filter injection in ZeroWall provider (filterId=%1)")
                            .arg(filterId));
        }
    }
}

int WfpSession::verifyActiveFiltersIntegrity()
{
    HANDLE engine = static_cast<HANDLE>(m_engine);
    if (!engine)
        return 0;

    QVector<QPair<QString, quint64>> snapshot;
    {
        QMutexLocker locker(&m_mutex);
        snapshot.reserve(m_activeByTag.size());
        for (auto it = m_activeByTag.constBegin(); it != m_activeByTag.constEnd(); ++it) {
            snapshot.append({ it.key(), it->filterId });
        }
    }

    QVector<QString> missingTags;
    QVector<quint64> missingIds;
    for (const auto &[tag, fid] : snapshot) {
        FWPM_FILTER0 *f = nullptr;
        if (FwpmFilterGetById0(engine, fid, &f) == ERROR_SUCCESS && f) {
            FwpmFreeMemory0(reinterpret_cast<void **>(&f));
        } else {
            missingTags.append(tag);
            missingIds.append(fid);
        }
    }

    if (!missingTags.isEmpty()) {
        QMutexLocker locker(&m_mutex);
        for (int i = 0; i < missingTags.size(); ++i) {
            m_activeByTag.remove(missingTags[i]);
            m_metaById.remove(missingIds[i]);
        }
    }
    return missingTags.size();
}

bool WfpSession::findMetaByFilterId(quint64 filterId, WfpFilterMeta &outMeta) const
{
    QMutexLocker locker(&m_mutex);
    const auto it = m_metaById.constFind(filterId);
    if (it == m_metaById.constEnd())
        return false;

    outMeta = it.value();
    return true;
}

int WfpSession::activeFilterCount() const
{
    QMutexLocker locker(&m_mutex);
    return m_activeByTag.size();
}
