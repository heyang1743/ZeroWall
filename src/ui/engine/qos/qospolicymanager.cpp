#include "qospolicymanager.h"

#include <QLoggingCategory>
#include <QSet>

#include <cstring>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <oleauto.h>
#include <wbemidl.h>

#include <common/fortconf.h>
#include <util/fileutil.h>

namespace {

const QLoggingCategory LC("engine.qos");

inline constexpr wchar_t WmiNamespace[] = L"ROOT\\StandardCimv2";
inline constexpr wchar_t QosClassName[] = L"MSFT_NetQosPolicySettingData";
inline constexpr wchar_t PolicyStoreActive[] = L"ActiveStore";
inline constexpr wchar_t QosPrefixW[] = L"ZeroWall_";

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

struct BstrGuard
{
    BSTR value = nullptr;

    explicit BstrGuard(const wchar_t *s) : value(SysAllocString(s)) { }
    explicit BstrGuard(const QString &s) :
        value(SysAllocStringLen(reinterpret_cast<const OLECHAR *>(s.utf16()), UINT(s.size())))
    {
    }
    ~BstrGuard()
    {
        if (value) {
            SysFreeString(value);
        }
    }
};

IWbemServices *connectQosWmi()
{
    IWbemLocator *locator = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
            IID_IWbemLocator, reinterpret_cast<void **>(&locator));
    if (FAILED(hr) || !locator)
        return nullptr;

    IWbemServices *svc = nullptr;
    BstrGuard ns(WmiNamespace);
    hr = locator->ConnectServer(ns.value, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
    locator->Release();

    if (FAILED(hr) || !svc)
        return nullptr;

    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    return svc;
}

void putStringProp(IWbemClassObject *obj, const wchar_t *prop, const QString &val)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocStringLen(reinterpret_cast<const OLECHAR *>(val.utf16()), UINT(val.size()));
    obj->Put(prop, 0, &v, 0);
    VariantClear(&v);
}

void putInt32Prop(IWbemClassObject *obj, const wchar_t *prop, qint32 val)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = val;
    obj->Put(prop, 0, &v, 0);
    VariantClear(&v);
}

void deleteObsoleteQosPolicies(IWbemServices *svc, const QSet<QString> &keepNames)
{
    BstrGuard wql(L"WQL");
    BstrGuard query(
            L"SELECT Name FROM MSFT_NetQosPolicySettingData WHERE PolicyStore = 'ActiveStore'");

    IEnumWbemClassObject *enumerator = nullptr;
    HRESULT hr = svc->ExecQuery(
            wql.value, query.value, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr,
            &enumerator);
    if (FAILED(hr) || !enumerator)
        return;

    IWbemClassObject *obj = nullptr;
    ULONG returned = 0;
    while (enumerator->Next(WBEM_INFINITE, 1, &obj, &returned) == S_OK && returned == 1) {
        VARIANT nameVar;
        VariantInit(&nameVar);
        if (SUCCEEDED(obj->Get(L"Name", 0, &nameVar, nullptr, nullptr)) && nameVar.vt == VT_BSTR
                && nameVar.bstrVal) {
            const QString name = QString::fromWCharArray(nameVar.bstrVal);
            if (name.startsWith(QLatin1String(QosPolicyManager::PolicyNamePrefix))
                    && !keepNames.contains(name)) {
                VARIANT pathVar;
                VariantInit(&pathVar);
                if (SUCCEEDED(obj->Get(L"__RELPATH", 0, &pathVar, nullptr, nullptr))
                        && pathVar.vt == VT_BSTR && pathVar.bstrVal) {
                    svc->DeleteInstance(pathVar.bstrVal, 0, nullptr, nullptr);
                }
                VariantClear(&pathVar);
            }
        }
        VariantClear(&nameVar);
        obj->Release();
    }

    enumerator->Release();
}

bool putQosPolicyInstance(IWbemServices *svc, IWbemClassObject *cls, const QosPolicySpec &spec)
{
    IWbemClassObject *inst = nullptr;
    if (FAILED(cls->SpawnInstance(0, &inst)) || !inst)
        return false;

    putStringProp(inst, L"Name", spec.name);
    putStringProp(inst, L"PolicyStore", QString::fromWCharArray(PolicyStoreActive));
    putStringProp(inst, L"AppPathNameMatchCondition", spec.appPath);
    putStringProp(inst, L"ThrottleRateActionBitsPerSecond", QString::number(spec.bitsPerSecond));
    putInt32Prop(inst, L"NetworkProfile", 0); // All profiles
    putInt32Prop(inst, L"IPProtocolMatchCondition", 3); // TCP and UDP

    const HRESULT hr = svc->PutInstance(inst, WBEM_FLAG_CREATE_OR_UPDATE, nullptr, nullptr);
    inst->Release();

    if (FAILED(hr)) {
        qCWarning(LC) << "PutInstance failed for QoS policy" << spec.name << "hr:" << Qt::hex
                      << quint32(hr);
        return false;
    }

    return true;
}

} // namespace

QosPolicyManager::~QosPolicyManager()
{
    clearAllPolicies();
}

QVector<QosPolicySpec> QosPolicyManager::computeDesiredPolicies(
        const QByteArray &confBuf, const QByteArray &speedLimitsBuf)
{
    QVector<QosPolicySpec> result;

    if (confBuf.size() < int(sizeof(FORT_CONF_IO))
            || speedLimitsBuf.size() < int(sizeof(FORT_CONF_SPEED_LIMITS)))
        return result;

    const auto *confIo = reinterpret_cast<PCFORT_CONF_IO>(confBuf.constData());
    const auto *conf = &confIo->conf;
    if (!conf->flags.filter_enabled || !conf->flags.speed_limiter_enabled || conf->exe_apps_n == 0)
        return result;

    const auto *limits = reinterpret_cast<PCFORT_CONF_SPEED_LIMITS>(speedLimitsBuf.constData());
    const quint32 activeMask = limits->mask & limits->enabled_mask;
    if (activeMask == 0)
        return result;

    const char *appPtr = conf->data + conf->exe_apps_off;
    for (quint16 i = 0; i < conf->exe_apps_n; ++i) {
        const auto *entry = reinterpret_cast<PCFORT_APP_ENTRY>(appPtr);
        const quint8 outLimitId = entry->app_data.speed_limits.out_limit_id;

        if (outLimitId >= 1 && outLimitId <= FORT_CONF_SPEED_LIMIT_MAX) {
            const int idx = outLimitId - 1;
            if ((activeMask & (1u << idx)) != 0 && limits->limits[idx].bps > 0) {
                const QString rawPath =
                        QString::fromWCharArray(entry->path, int(entry->path_len / sizeof(WCHAR)));
                const QString winPath =
                        FileUtil::toNativeSeparators(FileUtil::kernelPathToPath(rawPath));
                if (!winPath.isEmpty() && !FileUtil::isSystemApp(rawPath)) {
                    QosPolicySpec spec;
                    spec.limitId = outLimitId;
                    spec.appId = entry->app_data.app_id;
                    spec.bitsPerSecond = limits->limits[idx].bps * 8ULL;
                    spec.name = QString("%1App_%2")
                                        .arg(QLatin1String(PolicyNamePrefix))
                                        .arg(spec.appId);
                    spec.appPath = winPath;
                    result.append(std::move(spec));
                }
            }
        }

        appPtr += fort_conf_app_entry_size(entry);
    }

    return result;
}

bool QosPolicyManager::updateConf(const QByteArray &confBuf)
{
    QMutexLocker locker(&m_mutex);
    m_confBuf = confBuf;
    return applyPoliciesWmi(computeDesiredPolicies(m_confBuf, m_speedLimitsBuf));
}

bool QosPolicyManager::updateSpeedLimits(const QByteArray &buf, bool onlyFlags)
{
    QMutexLocker locker(&m_mutex);

    if (onlyFlags) {
        if (buf.size() < int(sizeof(FORT_CONF_SPEED_LIMIT_FLAGS))
                || m_speedLimitsBuf.size() < int(sizeof(FORT_CONF_SPEED_LIMITS)))
            return false;

        const auto *f = reinterpret_cast<PCFORT_CONF_SPEED_LIMIT_FLAGS>(buf.constData());
        auto *limits = reinterpret_cast<PFORT_CONF_SPEED_LIMITS>(m_speedLimitsBuf.data());
        limits->enabled_mask = f->enabled_mask;
    } else {
        if (buf.size() < int(sizeof(FORT_CONF_SPEED_LIMITS)))
            return false;

        m_speedLimitsBuf = buf;
    }

    return applyPoliciesWmi(computeDesiredPolicies(m_confBuf, m_speedLimitsBuf));
}

bool QosPolicyManager::syncPolicies()
{
    QMutexLocker locker(&m_mutex);
    return applyPoliciesWmi(computeDesiredPolicies(m_confBuf, m_speedLimitsBuf));
}

void QosPolicyManager::clearAllPolicies()
{
    QMutexLocker locker(&m_mutex);
    if (m_activePolicies.isEmpty())
        return;

    applyPoliciesWmi({});
}

int QosPolicyManager::activePolicyCount() const
{
    QMutexLocker locker(&m_mutex);
    return m_activePolicies.size();
}

bool QosPolicyManager::applyPoliciesWmi(const QVector<QosPolicySpec> &desired)
{
    if (desired.isEmpty() && m_activePolicies.isEmpty())
        return true;

    ComScope com;
    IWbemServices *svc = connectQosWmi();
    if (!svc) {
        qCWarning(LC) << "Cannot connect to WMI ROOT\\StandardCimv2 for QoS policies";
        return false;
    }

    QSet<QString> keepNames;
    keepNames.reserve(desired.size());
    for (const QosPolicySpec &s : desired) {
        keepNames.insert(s.name);
    }

    deleteObsoleteQosPolicies(svc, keepNames);

    bool allOk = true;
    if (!desired.isEmpty()) {
        BstrGuard clsName(QosClassName);
        IWbemClassObject *cls = nullptr;
        if (SUCCEEDED(svc->GetObject(clsName.value, 0, nullptr, &cls, nullptr)) && cls) {
            for (const QosPolicySpec &s : desired) {
                const auto it = m_activePolicies.constFind(s.name);
                if (it != m_activePolicies.constEnd() && it.value() == s)
                    continue;

                if (!putQosPolicyInstance(svc, cls, s)) {
                    allOk = false;
                }
            }
            cls->Release();
        } else {
            allOk = false;
        }
    }

    svc->Release();

    m_activePolicies.clear();
    for (const QosPolicySpec &s : desired) {
        m_activePolicies.insert(s.name, s);
    }

    return allOk;
}
