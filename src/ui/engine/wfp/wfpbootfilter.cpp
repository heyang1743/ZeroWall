#include "wfpbootfilter.h"

#include <common/common.h>
#include <common/fortguid.h>

#include <QLoggingCategory>

namespace {

const QLoggingCategory LC("engine.wfp.boot");

struct BootFilterDef
{
    const GUID *key;
    const GUID *layerKey;
    const wchar_t *name;
};

inline constexpr BootFilterDef bootFilters[] = {
    { &FORT_GUID_BOOT_FILTER_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            L"ZeroWallBootFilterConnect4" },
    { &FORT_GUID_BOOT_FILTER_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            L"ZeroWallBootFilterConnect6" },
    { &FORT_GUID_BOOT_FILTER_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            L"ZeroWallBootFilterAccept4" },
    { &FORT_GUID_BOOT_FILTER_ACCEPT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            L"ZeroWallBootFilterAccept6" },
};

inline constexpr BootFilterDef persistFilters[] = {
    { &FORT_GUID_PERSIST_FILTER_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            L"ZeroWallPersistFilterConnect4" },
    { &FORT_GUID_PERSIST_FILTER_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            L"ZeroWallPersistFilterConnect6" },
    { &FORT_GUID_PERSIST_FILTER_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            L"ZeroWallPersistFilterAccept4" },
    { &FORT_GUID_PERSIST_FILTER_ACCEPT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            L"ZeroWallPersistFilterAccept6" },
};

DWORD addBootBlockFilter(HANDLE engine, const BootFilterDef &def, UINT32 flags)
{
    FWPM_FILTER0 filter = {};
    filter.filterKey = *def.key;
    filter.displayData.name = const_cast<wchar_t *>(def.name);
    filter.flags = flags;
    filter.providerKey = const_cast<GUID *>(&FORT_GUID_PROVIDER);
    filter.layerKey = *def.layerKey;
    filter.subLayerKey = FORT_GUID_SUBLAYER;
    filter.weight.type = FWP_EMPTY;
    filter.action.type = FWP_ACTION_BLOCK;

    const DWORD status = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
    return (status == FWP_E_ALREADY_EXISTS) ? ERROR_SUCCESS : status;
}

void deleteBootFilterList(HANDLE engine, const BootFilterDef *defs, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        FwpmFilterDeleteByKey0(engine, defs[i].key);
    }
}

DWORD registerProviderAndSublayer(HANDLE engine, bool persistent)
{
    const UINT32 flags = persistent ? FWPM_PROVIDER_FLAG_PERSISTENT : 0;

    FWPM_PROVIDER0 provider = {};
    provider.providerKey = FORT_GUID_PROVIDER;
    provider.displayData.name = const_cast<wchar_t *>(L"ZeroWall");
    provider.displayData.description =
            const_cast<wchar_t *>(L"ZeroWall User-Mode WFP Provider");
    provider.flags = flags;

    DWORD status = FwpmProviderAdd0(engine, &provider, nullptr);
    if (status != ERROR_SUCCESS && status != FWP_E_ALREADY_EXISTS)
        return status;

    FWPM_SUBLAYER0 sublayer = {};
    sublayer.subLayerKey = FORT_GUID_SUBLAYER;
    sublayer.displayData.name = const_cast<wchar_t *>(L"ZeroWallSublayer");
    sublayer.displayData.description =
            const_cast<wchar_t *>(L"ZeroWall User-Mode Sublayer");
    sublayer.providerKey = const_cast<GUID *>(&FORT_GUID_PROVIDER);
    sublayer.flags = persistent ? FWPM_SUBLAYER_FLAG_PERSISTENT : 0;
    sublayer.weight = 0xFFFF;

    status = FwpmSubLayerAdd0(engine, &sublayer, nullptr);
    return (status == FWP_E_ALREADY_EXISTS) ? ERROR_SUCCESS : status;
}

} // namespace

namespace WfpBootFilter {

bool registerBootFilters(bool bootFilter)
{
    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS) {
        qCWarning(LC) << "FwpmEngineOpen0 failed:" << Qt::hex << status;
        return false;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        return false;
    }

    status = registerProviderAndSublayer(engine, bootFilter);
    if (status == ERROR_SUCCESS && bootFilter) {
        for (const auto &def : bootFilters) {
            status = addBootBlockFilter(
                    engine, def, FWPM_FILTER_FLAG_BOOTTIME | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
            if (status != ERROR_SUCCESS)
                break;
        }
    }

    if (status == ERROR_SUCCESS && bootFilter) {
        for (const auto &def : persistFilters) {
            status = addBootBlockFilter(
                    engine, def, FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
            if (status != ERROR_SUCCESS)
                break;
        }
    }

    if (status == ERROR_SUCCESS) {
        status = FwpmTransactionCommit0(engine);
    } else {
        FwpmTransactionAbort0(engine);
        qCWarning(LC) << "Boot filter registration failed:" << Qt::hex << status;
    }

    FwpmEngineClose0(engine);
    return status == ERROR_SUCCESS;
}

bool unregisterBootFilters()
{
    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (status != ERROR_SUCCESS)
        return false;

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        return false;
    }

    deleteBootFilterList(engine, bootFilters, std::size(bootFilters));
    deleteBootFilterList(engine, persistFilters, std::size(persistFilters));

    FwpmSubLayerDeleteByKey0(engine, &FORT_GUID_SUBLAYER);
    FwpmProviderDeleteByKey0(engine, &FORT_GUID_PROVIDER);

    status = FwpmTransactionCommit0(engine);
    FwpmEngineClose0(engine);
    return status == ERROR_SUCCESS;
}

} // namespace WfpBootFilter
