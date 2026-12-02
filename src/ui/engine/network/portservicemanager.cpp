#include "portservicemanager.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLoggingCategory>
#include <QRegularExpression>
#include <QSaveFile>
#include <QUuid>

#include <algorithm>

namespace {

const QLoggingCategory LC("engine.network.ports");

quint8 protocolToMask(const QString &proto)
{
    const QString p = proto.trimmed().toLower();
    if (p == QLatin1String("tcp"))
        return 0x1;
    if (p == QLatin1String("udp"))
        return 0x2;
    return 0x3; // both
}

} // namespace

PortServiceManager::PortServiceManager(const QString &filePath, QObject *parent) :
    QObject(parent), m_filePath(filePath)
{
    ensureBuiltinPresetsLocked();
    rebuildNoiseRangesLocked();
}

void PortServiceManager::setUp()
{
    loadFromDisk();
}

void PortServiceManager::tearDown() { }

bool PortServiceManager::isValidAction(const QString &action)
{
    const QString a = action.trimmed().toLower();
    return a == QLatin1String("allow") || a == QLatin1String("lan_only")
            || a == QLatin1String("block");
}

bool PortServiceManager::isValidProtocol(const QString &proto)
{
    const QString p = proto.trimmed().toLower();
    return p == QLatin1String("tcp") || p == QLatin1String("udp") || p == QLatin1String("both");
}

bool PortServiceManager::isValidDirection(const QString &dir)
{
    const QString d = dir.trimmed().toLower();
    return d == QLatin1String("in") || d == QLatin1String("out") || d == QLatin1String("both");
}

QVector<WfpPortRange> PortServiceManager::parsePortSpecs(const QString &spec, bool *allValid)
{
    QVector<WfpPortRange> out;
    bool okAll = true;

    const QString trimmed = spec.trimmed();
    if (trimmed.isEmpty()) {
        if (allValid)
            *allValid = false;
        return out;
    }

    const QStringList tokens =
            trimmed.split(QRegularExpression(QStringLiteral("[,;\\s]+")), Qt::SkipEmptyParts);
    if (tokens.isEmpty()) {
        if (allValid)
            *allValid = false;
        return out;
    }

    for (const QString &tok : tokens) {
        const QStringList parts = tok.split(QLatin1Char('-'));
        if (parts.size() == 1) {
            bool ok = false;
            const int p = parts[0].toInt(&ok);
            if (!ok || p < 1 || p > 65535) {
                okAll = false;
                continue;
            }
            out.append(WfpPortRange { quint16(p), quint16(p) });
        } else if (parts.size() == 2) {
            bool ok1 = false;
            bool ok2 = false;
            const int p1 = parts[0].toInt(&ok1);
            const int p2 = parts[1].toInt(&ok2);
            if (!ok1 || !ok2 || p1 < 1 || p2 < 1 || p1 > 65535 || p2 > 65535 || p1 > p2) {
                okAll = false;
                continue;
            }
            out.append(WfpPortRange { quint16(p1), quint16(p2) });
        } else {
            okAll = false;
        }
    }

    if (!out.isEmpty()) {
        std::sort(out.begin(), out.end(), [](const WfpPortRange &a, const WfpPortRange &b) {
            if (a.from != b.from)
                return a.from < b.from;
            return a.to < b.to;
        });

        QVector<WfpPortRange> merged;
        merged.reserve(out.size());
        for (const auto &r : out) {
            if (merged.isEmpty() || quint32(r.from) > quint32(merged.back().to) + 1u) {
                merged.append(r);
            } else if (r.to > merged.back().to) {
                merged.back().to = r.to;
            }
        }
        out = std::move(merged);
    }

    if (allValid)
        *allValid = okAll && !out.isEmpty();
    return out;
}

QVector<PortServiceRule> PortServiceManager::builtinPresets()
{
    QVector<PortServiceRule> list;

    auto add = [&](const char *id, const char *name, const char *nameZh, const char *desc,
                       const char *descZh, const char *risk, const char *proto, const char *ports,
                       const char *dir, const char *defAction) {
        PortServiceRule r;
        r.id = QString::fromLatin1(id);
        r.name = QString::fromUtf8(name);
        r.nameZh = QString::fromUtf8(nameZh);
        r.description = QString::fromUtf8(desc);
        r.descriptionZh = QString::fromUtf8(descZh);
        r.riskLevel = QString::fromLatin1(risk);
        r.protocol = QString::fromLatin1(proto);
        r.ports = QString::fromLatin1(ports);
        r.direction = QString::fromLatin1(dir);
        r.action = QString::fromLatin1(defAction);
        r.builtin = true;
        r.enabled = false;
        list.append(std::move(r));
    };

    add("smb", "Windows File Sharing (SMB / NetBIOS)", "SMB 文件共享与 NetBIOS",
            "LAN file & printer sharing; primary ransomware propagation vector.",
            "局域网文件与打印机共享，勒索病毒横向传播高危端口（建议仅限局域网或阻止）", "high",
            "both", "445, 137-139", "in", "lan_only");
    add("rdp", "Remote Desktop (RDP)", "RDP 远程桌面服务",
            "Windows Remote Desktop Protocol; frequent target of brute-force scans.",
            "Windows 远程桌面协议，常遭公网暴力破解（建议仅限局域网或阻止）", "high", "both",
            "3389", "in", "lan_only");
    add("winrm", "Windows Remote Management (WinRM)", "WinRM 远程管理",
            "PowerShell Remoting & WS-Management inbound endpoints.",
            "PowerShell 远程管理端口，个人电脑一般无需对外开放", "high", "tcp", "5985-5986", "in",
            "block");
    add("ssh", "OpenSSH Server (SSH)", "SSH 远程登录服务",
            "Secure Shell remote terminal and SFTP server port.",
            "SSH 远程终端与 SFTP 监听端口", "medium", "tcp", "22", "in", "lan_only");
    add("ssdp", "SSDP / UPnP Device Discovery", "SSDP / UPnP 设备发现",
            "Universal Plug and Play & local media device discovery.",
            "局域网媒体设备与路由器 UPnP 自动发现广播端口", "medium", "both", "1900, 2869", "in",
            "lan_only");
    add("mdns", "mDNS & LLMNR Local Name Resolution", "mDNS / LLMNR 局域网解析",
            "Multicast DNS (Bonjour) & Link-Local Multicast Name Resolution.",
            "局域网多播名称解析（Bonjour / Windows 本地名称解析）", "low", "udp", "5353, 5355",
            "in", "lan_only");
    add("web", "Local Web Server (HTTP / HTTPS)", "本地 Web 服务（HTTP/HTTPS）",
            "Inbound HTTP (80) and HTTPS (443) for local web development or hosting.",
            "本机 Web 服务器入站端口（80 / 443）", "medium", "tcp", "80, 443", "in", "lan_only");
    add("db", "Database Services (MSSQL / MySQL / Redis)", "常见数据库监听端口",
            "Common local database ports that should never be exposed to public networks.",
            "SQL Server (1433) / MySQL (3306) / Redis (6379)，切勿暴露在公网", "high", "tcp",
            "1433, 3306, 6379", "in", "lan_only");

    return list;
}

void PortServiceManager::ensureBuiltinPresetsLocked()
{
    const auto presets = builtinPresets();
    for (const auto &p : presets) {
        bool exists = false;
        for (auto &cur : m_rules) {
            if (cur.id == p.id) {
                cur.builtin = true;
                if (cur.nameZh.isEmpty())
                    cur.nameZh = p.nameZh;
                if (cur.descriptionZh.isEmpty())
                    cur.descriptionZh = p.descriptionZh;
                if (cur.riskLevel.isEmpty())
                    cur.riskLevel = p.riskLevel;
                exists = true;
                break;
            }
        }
        if (!exists) {
            m_rules.append(p);
        }
    }
}

QVector<PortServiceRule> PortServiceManager::rules() const
{
    QMutexLocker locker(&m_mutex);
    return m_rules;
}

QVector<WfpPortServiceRule> PortServiceManager::compiledActiveRules() const
{
    QMutexLocker locker(&m_mutex);
    QVector<WfpPortServiceRule> out;

    for (const auto &r : m_rules) {
        if (!r.enabled)
            continue;
        bool ok = false;
        const auto ranges = parsePortSpecs(r.ports, &ok);
        if (!ok || ranges.isEmpty())
            continue;

        WfpPortServiceRule wr;
        wr.id = r.id;
        wr.name = r.name;
        wr.protoMask = protocolToMask(r.protocol);
        wr.inbound = (r.direction == QLatin1String("in") || r.direction == QLatin1String("both"));
        wr.outbound = (r.direction == QLatin1String("out") || r.direction == QLatin1String("both"));
        wr.action = r.action;
        wr.ports = ranges;
        out.append(std::move(wr));
    }

    return out;
}

bool PortServiceManager::upsertRule(const PortServiceRule &ruleIn, QString &errorOut)
{
    PortServiceRule r = ruleIn;
    r.name = r.name.trimmed();
    r.ports = r.ports.trimmed();
    r.protocol = r.protocol.trimmed().toLower();
    r.direction = r.direction.trimmed().toLower();
    r.action = r.action.trimmed().toLower();
    if (r.riskLevel.isEmpty())
        r.riskLevel = QStringLiteral("medium");

    if (r.name.isEmpty()) {
        errorOut = QStringLiteral("Service name is required");
        return false;
    }
    if (!isValidProtocol(r.protocol)) {
        errorOut = QStringLiteral("Invalid protocol (expected tcp, udp, or both)");
        return false;
    }
    if (!isValidDirection(r.direction)) {
        errorOut = QStringLiteral("Invalid direction (expected in, out, or both)");
        return false;
    }
    if (!isValidAction(r.action)) {
        errorOut = QStringLiteral("Invalid action (expected allow, lan_only, or block)");
        return false;
    }

    bool validPorts = false;
    const auto parsed = parsePortSpecs(r.ports, &validPorts);
    if (!validPorts || parsed.isEmpty()) {
        errorOut = QStringLiteral("Invalid port specification (example: 8080 or 8000-8010, 443)");
        return false;
    }

    if (r.nameZh.isEmpty())
        r.nameZh = r.name;
    if (r.descriptionZh.isEmpty())
        r.descriptionZh = r.description;

    {
        QMutexLocker locker(&m_mutex);
        if (r.id.trimmed().isEmpty()) {
            r.id = QStringLiteral("custom_")
                    + QUuid::createUuid().toString(QUuid::WithoutBraces).left(8);
            r.builtin = false;
            m_rules.append(std::move(r));
        } else {
            bool updated = false;
            for (auto &cur : m_rules) {
                if (cur.id == r.id) {
                    const bool wasBuiltin = cur.builtin;
                    cur = r;
                    cur.builtin = wasBuiltin;
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                r.builtin = false;
                m_rules.append(std::move(r));
            }
        }
        saveToDiskLocked();
    }

    emit rulesChanged();
    return true;
}

bool PortServiceManager::toggleRule(
        const QString &id, bool enabled, const QString &action, QString &errorOut)
{
    const QString normAction = action.trimmed().toLower();
    if (!normAction.isEmpty() && !isValidAction(normAction)) {
        errorOut = QStringLiteral("Invalid action (expected allow, lan_only, or block)");
        return false;
    }

    bool found = false;
    {
        QMutexLocker locker(&m_mutex);
        for (auto &r : m_rules) {
            if (r.id == id) {
                r.enabled = enabled;
                if (!normAction.isEmpty()) {
                    r.action = normAction;
                }
                found = true;
                break;
            }
        }
        if (found) {
            saveToDiskLocked();
        }
    }

    if (!found) {
        errorOut = QStringLiteral("Port service rule not found");
        return false;
    }

    emit rulesChanged();
    return true;
}

bool PortServiceManager::deleteRule(const QString &id, QString &errorOut)
{
    {
        QMutexLocker locker(&m_mutex);
        for (int i = 0; i < m_rules.size(); ++i) {
            if (m_rules[i].id == id) {
                if (m_rules[i].builtin) {
                    errorOut = QStringLiteral("Built-in presets cannot be deleted (disable instead)");
                    return false;
                }
                m_rules.removeAt(i);
                saveToDiskLocked();
                locker.unlock();
                emit rulesChanged();
                return true;
            }
        }
    }

    errorOut = QStringLiteral("Port service rule not found");
    return false;
}

bool PortServiceManager::noiseIgnoreEnabled() const
{
    QMutexLocker locker(&m_mutex);
    return m_noiseIgnoreEnabled;
}

QString PortServiceManager::noisePortsSpec() const
{
    QMutexLocker locker(&m_mutex);
    return m_noisePortsSpec;
}

bool PortServiceManager::setNoiseFilter(bool enabled, const QString &portsSpec, QString &errorOut)
{
    const QString spec = portsSpec.trimmed();
    if (!spec.isEmpty()) {
        bool valid = false;
        parsePortSpecs(spec, &valid);
        if (!valid) {
            errorOut = QStringLiteral(
                    "Invalid noise ports specification (example: 137-139, 1900, 5353, 5355)");
            return false;
        }
    }

    {
        QMutexLocker locker(&m_mutex);
        m_noiseIgnoreEnabled = enabled;
        if (!spec.isEmpty()) {
            m_noisePortsSpec = spec;
        }
        rebuildNoiseRangesLocked();
        saveToDiskLocked();
    }

    emit noiseFilterChanged();
    return true;
}

bool PortServiceManager::isNoisePort(quint16 port) const
{
    if (port == 0)
        return false;
    QMutexLocker locker(&m_mutex);
    if (!m_noiseIgnoreEnabled)
        return false;
    for (const auto &r : m_noiseRanges) {
        if (port >= r.from && port <= r.to)
            return true;
    }
    return false;
}

void PortServiceManager::rebuildNoiseRangesLocked()
{
    m_noiseRanges = parsePortSpecs(m_noisePortsSpec);
}

QJsonObject PortServiceManager::exportConfigJson() const
{
    QMutexLocker locker(&m_mutex);

    QJsonObject root;
    root.insert(QStringLiteral("version"), 1);
    root.insert(QStringLiteral("noiseIgnoreEnabled"), m_noiseIgnoreEnabled);
    root.insert(QStringLiteral("noisePortsSpec"), m_noisePortsSpec);

    QJsonArray arr;
    for (const auto &r : m_rules) {
        QJsonObject o;
        o.insert(QStringLiteral("id"), r.id);
        o.insert(QStringLiteral("name"), r.name);
        o.insert(QStringLiteral("nameZh"), r.nameZh);
        o.insert(QStringLiteral("description"), r.description);
        o.insert(QStringLiteral("descriptionZh"), r.descriptionZh);
        o.insert(QStringLiteral("riskLevel"), r.riskLevel);
        o.insert(QStringLiteral("protocol"), r.protocol);
        o.insert(QStringLiteral("ports"), r.ports);
        o.insert(QStringLiteral("direction"), r.direction);
        o.insert(QStringLiteral("action"), r.action);
        o.insert(QStringLiteral("builtin"), r.builtin);
        o.insert(QStringLiteral("enabled"), r.enabled);
        arr.append(o);
    }
    root.insert(QStringLiteral("rules"), arr);
    return root;
}

bool PortServiceManager::importConfigJson(const QJsonObject &obj, QString &errorOut)
{
    if (obj.isEmpty()) {
        errorOut = QStringLiteral("Empty port services configuration");
        return false;
    }

    QVector<PortServiceRule> loaded;
    const QJsonArray arr = obj.value(QStringLiteral("rules")).toArray();
    for (const QJsonValue &v : arr) {
        const QJsonObject o = v.toObject();
        PortServiceRule r;
        r.id = o.value(QStringLiteral("id")).toString().trimmed();
        r.name = o.value(QStringLiteral("name")).toString().trimmed();
        r.nameZh = o.value(QStringLiteral("nameZh")).toString().trimmed();
        r.description = o.value(QStringLiteral("description")).toString();
        r.descriptionZh = o.value(QStringLiteral("descriptionZh")).toString();
        r.riskLevel = o.value(QStringLiteral("riskLevel")).toString(QStringLiteral("medium"));
        r.protocol = o.value(QStringLiteral("protocol")).toString(QStringLiteral("tcp")).toLower();
        r.ports = o.value(QStringLiteral("ports")).toString().trimmed();
        r.direction = o.value(QStringLiteral("direction")).toString(QStringLiteral("in")).toLower();
        r.action = o.value(QStringLiteral("action")).toString(QStringLiteral("lan_only")).toLower();
        r.builtin = o.value(QStringLiteral("builtin")).toBool(false);
        r.enabled = o.value(QStringLiteral("enabled")).toBool(false);

        bool validPorts = false;
        parsePortSpecs(r.ports, &validPorts);
        if (r.id.isEmpty() || r.name.isEmpty() || !validPorts || !isValidProtocol(r.protocol)
                || !isValidDirection(r.direction) || !isValidAction(r.action)) {
            continue;
        }
        loaded.append(std::move(r));
    }

    {
        QMutexLocker locker(&m_mutex);
        m_rules = std::move(loaded);
        ensureBuiltinPresetsLocked();

        if (obj.contains(QStringLiteral("noiseIgnoreEnabled"))) {
            m_noiseIgnoreEnabled = obj.value(QStringLiteral("noiseIgnoreEnabled")).toBool(true);
        }
        const QString spec = obj.value(QStringLiteral("noisePortsSpec")).toString().trimmed();
        bool validNoise = false;
        if (!spec.isEmpty()) {
            parsePortSpecs(spec, &validNoise);
            if (validNoise) {
                m_noisePortsSpec = spec;
            }
        }
        rebuildNoiseRangesLocked();
        saveToDiskLocked();
    }

    emit rulesChanged();
    emit noiseFilterChanged();
    return true;
}

bool PortServiceManager::loadFromDisk()
{
    if (m_filePath.isEmpty())
        return false;

    QFile f(m_filePath);
    if (!f.exists() || !f.open(QIODevice::ReadOnly))
        return false;

    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject())
        return false;

    QString err;
    return importConfigJson(doc.object(), err);
}

bool PortServiceManager::saveToDiskLocked() const
{
    if (m_filePath.isEmpty())
        return false;

    QDir().mkpath(QFileInfo(m_filePath).absolutePath());

    QJsonObject root;
    root.insert(QStringLiteral("version"), 1);
    root.insert(QStringLiteral("noiseIgnoreEnabled"), m_noiseIgnoreEnabled);
    root.insert(QStringLiteral("noisePortsSpec"), m_noisePortsSpec);

    QJsonArray arr;
    for (const auto &r : m_rules) {
        QJsonObject o;
        o.insert(QStringLiteral("id"), r.id);
        o.insert(QStringLiteral("name"), r.name);
        o.insert(QStringLiteral("nameZh"), r.nameZh);
        o.insert(QStringLiteral("description"), r.description);
        o.insert(QStringLiteral("descriptionZh"), r.descriptionZh);
        o.insert(QStringLiteral("riskLevel"), r.riskLevel);
        o.insert(QStringLiteral("protocol"), r.protocol);
        o.insert(QStringLiteral("ports"), r.ports);
        o.insert(QStringLiteral("direction"), r.direction);
        o.insert(QStringLiteral("action"), r.action);
        o.insert(QStringLiteral("builtin"), r.builtin);
        o.insert(QStringLiteral("enabled"), r.enabled);
        arr.append(o);
    }
    root.insert(QStringLiteral("rules"), arr);

    QSaveFile sf(m_filePath);
    if (!sf.open(QIODevice::WriteOnly)) {
        qCWarning(LC) << "Cannot write port services:" << m_filePath;
        return false;
    }
    sf.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return sf.commit();
}
