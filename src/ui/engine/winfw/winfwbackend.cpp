#include "winfwbackend.h"

#include <QLoggingCategory>
#include <QSet>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <netfw.h>
#include <oleauto.h>

#include <common/fortconf.h>
#include <util/fileutil.h>

namespace {

const QLoggingCategory LC("engine.winfw");

inline constexpr wchar_t RuleGroupW[] = L"ZeroWall";

struct ComScope
{
    bool initialized = false;

    ComScope()
    {
        const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        initialized = (hr == S_OK || hr == S_FALSE);
    }

    ~ComScope()
    {
        if (initialized) {
            CoUninitialize();
        }
    }
};

struct BstrWrap
{
    BSTR value = nullptr;

    explicit BstrWrap(const wchar_t *s) : value(SysAllocString(s)) { }
    explicit BstrWrap(const QString &s) :
        value(SysAllocStringLen(reinterpret_cast<const OLECHAR *>(s.utf16()), UINT(s.size())))
    {
    }
    ~BstrWrap()
    {
        if (value) {
            SysFreeString(value);
        }
    }
};

INetFwPolicy2 *createFwPolicy2()
{
    INetFwPolicy2 *policy = nullptr;
    const HRESULT hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
            __uuidof(INetFwPolicy2), reinterpret_cast<void **>(&policy));
    if (FAILED(hr))
        return nullptr;

    return policy;
}

void removeFortRulesFromCollection(INetFwRules *rules, const QSet<QString> &keepNames)
{
    IUnknown *unk = nullptr;
    if (FAILED(rules->get__NewEnum(&unk)) || !unk)
        return;

    IEnumVARIANT *enumVar = nullptr;
    if (FAILED(unk->QueryInterface(__uuidof(IEnumVARIANT), reinterpret_cast<void **>(&enumVar)))
            || !enumVar) {
        unk->Release();
        return;
    }
    unk->Release();

    QVector<QString> toDelete;
    VARIANT var;
    VariantInit(&var);
    ULONG fetched = 0;

    while (enumVar->Next(1, &var, &fetched) == S_OK && fetched == 1) {
        if (var.vt == VT_DISPATCH && var.pdispVal) {
            INetFwRule *rule = nullptr;
            if (SUCCEEDED(var.pdispVal->QueryInterface(
                        __uuidof(INetFwRule), reinterpret_cast<void **>(&rule)))
                    && rule) {
                BSTR grp = nullptr;
                if (SUCCEEDED(rule->get_Grouping(&grp)) && grp) {
                    if (wcscmp(grp, RuleGroupW) == 0) {
                        BSTR rname = nullptr;
                        if (SUCCEEDED(rule->get_Name(&rname)) && rname) {
                            const QString name = QString::fromWCharArray(rname);
                            if (!keepNames.contains(name)) {
                                toDelete.append(name);
                            }
                            SysFreeString(rname);
                        }
                    }
                    SysFreeString(grp);
                }
                rule->Release();
            }
        }
        VariantClear(&var);
    }
    enumVar->Release();

    for (const QString &name : toDelete) {
        BstrWrap bName(name);
        rules->Remove(bName.value);
    }
}

bool upsertFwRule(INetFwRules *rules, const WinFwRuleSpec &spec)
{
    INetFwRule *rule = nullptr;
    const HRESULT hrCreate = CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
            __uuidof(INetFwRule), reinterpret_cast<void **>(&rule));
    if (FAILED(hrCreate) || !rule)
        return false;

    BstrWrap bName(spec.name);
    BstrWrap bGroup(RuleGroupW);
    BstrWrap bApp(spec.appPath);

    rule->put_Name(bName.value);
    rule->put_Grouping(bGroup.value);
    if (!spec.appPath.isEmpty()) {
        rule->put_ApplicationName(bApp.value);
    }
    rule->put_Direction(spec.inbound ? NET_FW_RULE_DIR_IN : NET_FW_RULE_DIR_OUT);
    rule->put_Action(spec.block ? NET_FW_ACTION_BLOCK : NET_FW_ACTION_ALLOW);
    rule->put_Profiles(NET_FW_PROFILE2_ALL);
    rule->put_Enabled(VARIANT_TRUE);

    // Replace any previous rule of the same name
    rules->Remove(bName.value);
    const HRESULT hrAdd = rules->Add(rule);
    rule->Release();

    if (FAILED(hrAdd)) {
        qCWarning(LC) << "INetFwRules::Add failed for" << spec.name << "hr:" << Qt::hex
                      << quint32(hrAdd);
        return false;
    }

    return true;
}

} // namespace

WinFwBackend::~WinFwBackend()
{
    close();
}

bool WinFwBackend::open()
{
    QMutexLocker locker(&m_mutex);
    if (m_enabled)
        return true;

    m_enabled = true;
    m_lastError = 0;
    return syncRulesLocked();
}

void WinFwBackend::close()
{
    QMutexLocker locker(&m_mutex);
    if (!m_enabled && m_syncedRules.isEmpty())
        return;

    m_enabled = false;
    m_syncedRules.clear();
    clearAllFortRules();
}

bool WinFwBackend::syncAll()
{
    QMutexLocker locker(&m_mutex);
    if (!m_enabled)
        return true;

    return syncRulesLocked();
}

bool WinFwBackend::updateConf(const QByteArray &confBuf)
{
    QMutexLocker locker(&m_mutex);
    m_confBuf = confBuf;
    if (!m_enabled)
        return true;

    return syncRulesLocked();
}

bool WinFwBackend::clearAllFortRules()
{
    ComScope com;
    INetFwPolicy2 *policy = createFwPolicy2();
    if (!policy)
        return false;

    INetFwRules *rules = nullptr;
    const HRESULT hr = policy->get_Rules(&rules);
    if (SUCCEEDED(hr) && rules) {
        removeFortRulesFromCollection(rules, {});
        rules->Release();
    }

    policy->Release();
    return SUCCEEDED(hr);
}

QVector<WinFwRuleSpec> WinFwBackend::mapRulesFromConf(const QByteArray &confBuf)
{
    QVector<WinFwRuleSpec> out;
    if (confBuf.size() < int(sizeof(FORT_CONF_IO)))
        return out;

    const auto *confIo = reinterpret_cast<PCFORT_CONF_IO>(confBuf.constData());
    const auto *conf = &confIo->conf;
    if (!conf->flags.filter_enabled)
        return out;

    if (conf->flags.block_traffic) {
        out.append({ .inbound = false,
                .block = true,
                .name = QStringLiteral("ZeroWall_BlockAll_Out") });
        out.append({ .inbound = true,
                .block = true,
                .name = QStringLiteral("ZeroWall_BlockAll_In") });
        return out;
    }

    if (conf->exe_apps_n == 0)
        return out;

    const char *appPtr = conf->data + conf->exe_apps_off;
    for (quint16 i = 0; i < conf->exe_apps_n; ++i) {
        const auto *entry = reinterpret_cast<PCFORT_APP_ENTRY>(appPtr);
        const QString rawPath =
                QString::fromWCharArray(entry->path, int(entry->path_len / sizeof(WCHAR)));
        const QString winPath = FileUtil::toNativeSeparators(FileUtil::kernelPathToPath(rawPath));

        if (!winPath.isEmpty() && !FileUtil::isSystemApp(rawPath)) {
            const FORT_APP_FLAGS &af = entry->app_data.flags;
            const QString base = QString("%1App_%2")
                                         .arg(QLatin1String(RuleNamePrefix))
                                         .arg(entry->app_data.app_id);

            if (af.blocked || af.kill_process) {
                out.append({ .inbound = false, .block = true, .name = base + "_Out", .appPath = winPath });
                out.append({ .inbound = true, .block = true, .name = base + "_In", .appPath = winPath });
            } else {
                out.append({ .inbound = false,
                        .block = (af.block_outbound != 0),
                        .name = base + "_Out",
                        .appPath = winPath });
                out.append({ .inbound = true,
                        .block = (af.block_inbound != 0),
                        .name = base + "_In",
                        .appPath = winPath });
            }
        }

        appPtr += fort_conf_app_entry_size(entry);
    }

    return out;
}

bool WinFwBackend::syncRulesLocked()
{
    const QVector<WinFwRuleSpec> desired = mapRulesFromConf(m_confBuf);

    ComScope com;
    INetFwPolicy2 *policy = createFwPolicy2();
    if (!policy) {
        m_lastError = ERROR_ACCESS_DENIED;
        qCWarning(LC) << "Cannot create INetFwPolicy2 COM object";
        return false;
    }

    INetFwRules *rules = nullptr;
    const HRESULT hr = policy->get_Rules(&rules);
    if (FAILED(hr) || !rules) {
        m_lastError = quint32(hr);
        policy->Release();
        return false;
    }

    QSet<QString> keepNames;
    keepNames.reserve(desired.size());
    for (const WinFwRuleSpec &s : desired) {
        keepNames.insert(s.name);
    }

    removeFortRulesFromCollection(rules, keepNames);

    bool allOk = true;
    for (const WinFwRuleSpec &s : desired) {
        const auto it = m_syncedRules.constFind(s.name);
        if (it != m_syncedRules.constEnd() && it.value() == s)
            continue;

        if (!upsertFwRule(rules, s)) {
            allOk = false;
        }
    }

    rules->Release();
    policy->Release();

    m_syncedRules.clear();
    for (const WinFwRuleSpec &s : desired) {
        m_syncedRules.insert(s.name, s);
    }

    m_lastError = allOk ? 0 : ERROR_GEN_FAILURE;
    return allOk;
}
