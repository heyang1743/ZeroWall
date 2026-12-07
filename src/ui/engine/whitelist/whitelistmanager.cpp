#include "whitelistmanager.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QSet>
#include <QSettings>

#include <common/common.h>
#include <conf/app.h>
#include <conf/confappmanager.h>
#include <engine/telemetry/iphelpersnapshot.h>
#include <platform/icodesignverifier.h>
#include <platform/platformfactory.h>
#include <util/codesignutil.h>
#include <util/fileutil.h>

#include <netfw.h>
#include <objbase.h>
#include <oleauto.h>

static void initWhitelistResource()
{
    Q_INIT_RESOURCE(conf_whitelist);
}

namespace {

const QLoggingCategory LC("engine.whitelist");

inline constexpr const char *PresetsResourcePath = ":/whitelist/app_presets.json";

QJsonObject loadPresetsJson()
{
    static const bool resInit = [] {
        initWhitelistResource();
        return true;
    }();
    Q_UNUSED(resInit);

    QFile file(QString::fromLatin1(PresetsResourcePath));
    if (!file.open(QIODevice::ReadOnly)) {
        qCWarning(LC) << "Cannot open whitelist presets resource:" << PresetsResourcePath;
        return {};
    }

    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        qCWarning(LC) << "Invalid whitelist presets JSON:" << err.errorString();
        return {};
    }

    return doc.object();
}

QString expandWinEnvVars(const QString &input)
{
    if (!input.contains(QLatin1Char('%')))
        return input;

    const std::wstring src = input.toStdWString();
    wchar_t buf[MAX_PATH * 2] = {};
    const DWORD len = ExpandEnvironmentStringsW(src.c_str(), buf, MAX_PATH * 2);
    if (len == 0 || len >= MAX_PATH * 2)
        return input;

    return QString::fromWCharArray(buf, int(len - 1));
}

QString cleanRegistryExePath(const QString &rawIconOrCmd)
{
    QString s = rawIconOrCmd.trimmed();
    if (s.isEmpty())
        return {};

    if (s.startsWith(QLatin1Char('"'))) {
        const int endQuote = s.indexOf(QLatin1Char('"'), 1);
        if (endQuote > 1) {
            s = s.mid(1, endQuote - 1);
        }
    } else {
        const int commaIdx = s.lastIndexOf(QLatin1Char(','));
        if (commaIdx > 0) {
            s = s.left(commaIdx);
        }
    }

    s = expandWinEnvVars(s.trimmed());
    if (!s.endsWith(QLatin1String(".exe"), Qt::CaseInsensitive))
        return {};

    const QFileInfo fi(s);
    if (!fi.exists() || !fi.isFile())
        return {};

    const QString baseName = fi.fileName().toLower();
    if (baseName.startsWith(QLatin1String("unins")) || baseName.startsWith(QLatin1String("setup"))
            || baseName.contains(QLatin1String("uninstall"))
            || baseName.contains(QLatin1String("msiexec"))) {
        return {};
    }

    return QDir::toNativeSeparators(fi.absoluteFilePath());
}

void fillSignatureMetadata(WhitelistEntry &entry)
{
    if (entry.isWildcard || FileUtil::isSystemApp(entry.path))
        return;

    QString svc;
    if (FileUtil::isSvcHostService(entry.path, svc))
        return;

    const CodeSignInfo sig = PlatformFactory::codeSignVerifier()->verifyFile(entry.path);
    entry.isSigned = sig.isSigned;
    entry.isSignatureValid = sig.isValid;
    entry.publisher = sig.publisher;
}

void collectUninstallKey(const QString &regPath, QSet<QString> &seenPaths,
        QVector<WhitelistEntry> &out)
{
    QSettings reg(regPath, QSettings::NativeFormat);
    const QStringList subkeys = reg.childGroups();
    for (const QString &sub : subkeys) {
        reg.beginGroup(sub);
        const QString displayName = reg.value(QStringLiteral("DisplayName")).toString().trimmed();
        const QString displayIcon = reg.value(QStringLiteral("DisplayIcon")).toString().trimmed();
        reg.endGroup();

        if (displayName.isEmpty() || displayIcon.isEmpty())
            continue;

        const QString exePath = cleanRegistryExePath(displayIcon);
        if (exePath.isEmpty())
            continue;

        const QString key = exePath.toLower();
        if (seenPaths.contains(key))
            continue;
        seenPaths.insert(key);

        WhitelistEntry entry;
        entry.name = displayName;
        entry.path = exePath;
        entry.source = QStringLiteral("Installed");
        fillSignatureMetadata(entry);
        out.append(std::move(entry));
    }
}

} // namespace

QVector<WhitelistCategory> WhitelistManager::loadPresetCategories()
{
    const QJsonObject root = loadPresetsJson();
    const QJsonArray catArr = root.value(QStringLiteral("categories")).toArray();

    QVector<WhitelistCategory> categories;
    categories.reserve(catArr.size());

    for (const QJsonValue &val : catArr) {
        const QJsonObject obj = val.toObject();
        WhitelistCategory cat;
        cat.id = obj.value(QStringLiteral("id")).toString();
        cat.name = obj.value(QStringLiteral("name")).toString();
        cat.description = obj.value(QStringLiteral("description")).toString();
        cat.defaultSelected = obj.value(QStringLiteral("default_selected")).toBool();

        const QJsonArray entriesArr = obj.value(QStringLiteral("entries")).toArray();
        cat.entries.reserve(entriesArr.size());

        for (const QJsonValue &ev : entriesArr) {
            const QJsonObject eo = ev.toObject();
            WhitelistEntry entry;
            entry.name = eo.value(QStringLiteral("name")).toString();
            entry.path = expandWinEnvVars(eo.value(QStringLiteral("path")).toString());
            entry.isWildcard = eo.value(QStringLiteral("wildcard")).toBool();
            entry.source = cat.name;
            if (!entry.path.isEmpty()) {
                cat.entries.append(std::move(entry));
            }
        }

        if (!cat.id.isEmpty()) {
            categories.append(std::move(cat));
        }
    }

    return categories;
}

QStringList WhitelistManager::loadTrustedPublishers()
{
    static const QStringList cached = [] {
        const QJsonObject root = loadPresetsJson();
        const QJsonArray arr = root.value(QStringLiteral("trusted_publishers")).toArray();
        QStringList list;
        list.reserve(arr.size());
        for (const QJsonValue &v : arr) {
            const QString s = v.toString().trimmed();
            if (!s.isEmpty()) {
                list.append(s);
            }
        }
        return list;
    }();
    return cached;
}

QVector<WhitelistEntry> WhitelistManager::scanWindowsFirewallAllowedApps()
{
    QVector<WhitelistEntry> result;

    const HRESULT coInit = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool needUninit = SUCCEEDED(coInit);

    INetFwPolicy2 *policy = nullptr;
    HRESULT hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
            __uuidof(INetFwPolicy2), reinterpret_cast<void **>(&policy));
    if (FAILED(hr) || !policy) {
        if (needUninit) {
            CoUninitialize();
        }
        return result;
    }

    INetFwRules *rules = nullptr;
    if (SUCCEEDED(policy->get_Rules(&rules)) && rules) {
        IUnknown *pUnk = nullptr;
        if (SUCCEEDED(rules->get__NewEnum(&pUnk)) && pUnk) {
            IEnumVARIANT *pEnum = nullptr;
            if (SUCCEEDED(pUnk->QueryInterface(__uuidof(IEnumVARIANT),
                        reinterpret_cast<void **>(&pEnum)))
                    && pEnum) {
                QSet<QString> seen;
                VARIANT var;
                VariantInit(&var);
                ULONG fetched = 0;

                while (pEnum->Next(1, &var, &fetched) == S_OK && fetched == 1) {
                    if (var.vt == VT_DISPATCH && var.pdispVal) {
                        INetFwRule *rule = nullptr;
                        if (SUCCEEDED(var.pdispVal->QueryInterface(__uuidof(INetFwRule),
                                    reinterpret_cast<void **>(&rule)))
                                && rule) {
                            VARIANT_BOOL enabled = VARIANT_FALSE;
                            NET_FW_ACTION action = NET_FW_ACTION_BLOCK;
                            BSTR appBstr = nullptr;
                            BSTR nameBstr = nullptr;
                            BSTR groupBstr = nullptr;

                            rule->get_Enabled(&enabled);
                            rule->get_Action(&action);
                            rule->get_ApplicationName(&appBstr);
                            rule->get_Name(&nameBstr);
                            rule->get_Grouping(&groupBstr);

                            const QString group = groupBstr ? QString::fromWCharArray(groupBstr)
                                                            : QString();
                            const bool isOwnRule =
                                    group.compare(QLatin1String("ZeroWall"), Qt::CaseInsensitive)
                                    == 0;

                            if (enabled == VARIANT_TRUE && action == NET_FW_ACTION_ALLOW
                                    && appBstr && !isOwnRule) {
                                const QString rawApp =
                                        expandWinEnvVars(QString::fromWCharArray(appBstr));
                                const QFileInfo fi(rawApp);
                                if (fi.exists() && fi.isFile()) {
                                    const QString nativePath =
                                            QDir::toNativeSeparators(fi.absoluteFilePath());
                                    const QString key = nativePath.toLower();
                                    if (!seen.contains(key)) {
                                        seen.insert(key);
                                        WhitelistEntry entry;
                                        entry.name = nameBstr && wcslen(nameBstr) > 0
                                                ? QString::fromWCharArray(nameBstr)
                                                : fi.completeBaseName();
                                        entry.path = nativePath;
                                        entry.source = QStringLiteral("Windows Firewall");
                                        fillSignatureMetadata(entry);
                                        result.append(std::move(entry));
                                    }
                                }
                            }

                            if (appBstr)
                                SysFreeString(appBstr);
                            if (nameBstr)
                                SysFreeString(nameBstr);
                            if (groupBstr)
                                SysFreeString(groupBstr);
                            rule->Release();
                        }
                    }
                    VariantClear(&var);
                }

                pEnum->Release();
            }
            pUnk->Release();
        }
        rules->Release();
    }

    policy->Release();
    if (needUninit) {
        CoUninitialize();
    }

    return result;
}

QVector<WhitelistEntry> WhitelistManager::scanActiveNetworkApps()
{
    QVector<WhitelistEntry> result;

    const auto procs = IpHelperSnapshot::enumerateProcesses();
    QHash<quint32, QString> pidToPath;
    pidToPath.reserve(procs.size());
    for (const SnapshotProcess &p : procs) {
        if (!p.exePath.isEmpty()) {
            pidToPath.insert(p.pid, p.exePath);
        }
    }

    const auto flows = IpHelperSnapshot::enumerateFlows();
    QSet<QString> seen;

    for (const SnapshotFlow &f : flows) {
        const QString exePath = pidToPath.value(f.pid);
        if (exePath.isEmpty())
            continue;

        const QString nativePath = FileUtil::isSystemApp(exePath)
                ? QStringLiteral("System")
                : QDir::toNativeSeparators(exePath);
        const QString key = nativePath.toLower();
        if (seen.contains(key))
            continue;
        seen.insert(key);

        WhitelistEntry entry;
        entry.path = nativePath;
        entry.name = FileUtil::isSystemApp(nativePath) ? FileUtil::systemAppDescription()
                                                       : QFileInfo(nativePath).completeBaseName();
        entry.source = QStringLiteral("Active Network");
        fillSignatureMetadata(entry);
        result.append(std::move(entry));
    }

    return result;
}

QVector<WhitelistEntry> WhitelistManager::scanInstalledApps()
{
    QVector<WhitelistEntry> result;
    QSet<QString> seen;

    collectUninstallKey(
            QStringLiteral("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"),
            seen, result);
    collectUninstallKey(
            QStringLiteral("HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"),
            seen, result);
    collectUninstallKey(
            QStringLiteral("HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"),
            seen, result);

    return result;
}

int WhitelistManager::importEntries(
        ConfAppManager *confAppManager, const QVector<WhitelistEntry> &entries)
{
    if (!confAppManager || entries.isEmpty())
        return 0;

    int addedCount = 0;
    for (const WhitelistEntry &entry : entries) {
        if (entry.path.isEmpty())
            continue;

        QString normPath;
        const qint64 existingId = confAppManager->appIdByPath(entry.path, normPath);
        if (existingId != 0)
            continue; // Never overwrite an existing user rule (e.g. explicitly Blocked app)

        App app;
        app.isWildcard = entry.isWildcard;
        app.blocked = false;
        app.alerted = false;
        app.appOriginPath = entry.path;
        app.appPath = normPath;
        app.appName = entry.name;

        if (confAppManager->addOrUpdateApp(app)) {
            ++addedCount;
        }
    }

    return addedCount;
}

int WhitelistManager::seedCoreSystemApps(ConfAppManager *confAppManager)
{
    const auto categories = loadPresetCategories();
    for (const WhitelistCategory &cat : categories) {
        if (cat.id == QLatin1String("windows-core")) {
            return importEntries(confAppManager, cat.entries);
        }
    }
    return 0;
}

bool WhitelistManager::isAutoTrustedBySignature(
        const QString &exePath, bool trustMicrosoft, bool trustKnownPublishers,
        QString *outPublisher)
{
    if ((!trustMicrosoft && !trustKnownPublishers) || exePath.isEmpty())
        return false;

    auto *verifier = PlatformFactory::codeSignVerifier();
    const CodeSignInfo sig = verifier->verifyFile(exePath);
    if (outPublisher) {
        *outPublisher = sig.publisher;
    }

    if (!sig.isValid)
        return false;

    if (trustMicrosoft && sig.isMicrosoft)
        return true;

    if (trustKnownPublishers) {
        return verifier->isTrustedPublisher(sig.publisher, loadTrustedPublishers());
    }

    return false;
}
