#include "processriskanalyzer.h"

#include <QFileInfo>
#include <QSet>

#include <platform/icodesignverifier.h>
#include <platform/platformfactory.h>
#include <util/fileutil.h>

namespace {

const QSet<QString> &sacredSystemNames()
{
    static const QSet<QString> names = {
        QStringLiteral("svchost.exe"),
        QStringLiteral("lsass.exe"),
        QStringLiteral("csrss.exe"),
        QStringLiteral("smss.exe"),
        QStringLiteral("services.exe"),
        QStringLiteral("wininit.exe"),
        QStringLiteral("winlogon.exe"),
        QStringLiteral("explorer.exe"),
        QStringLiteral("dwm.exe"),
        QStringLiteral("taskhostw.exe"),
        QStringLiteral("spoolsv.exe"),
        QStringLiteral("conhost.exe"),
        QStringLiteral("rundll32.exe"),
        QStringLiteral("dllhost.exe"),
        QStringLiteral("sihost.exe"),
        QStringLiteral("ctfmon.exe"),
        QStringLiteral("searchindexer.exe"),
    };
    return names;
}

const QSet<QString> &strictLolBinNames()
{
    static const QSet<QString> names = {
        QStringLiteral("mshta.exe"),
        QStringLiteral("wscript.exe"),
        QStringLiteral("cscript.exe"),
        QStringLiteral("certutil.exe"),
        QStringLiteral("bitsadmin.exe"),
        QStringLiteral("regsvr32.exe"),
        QStringLiteral("rundll32.exe"),
        QStringLiteral("installutil.exe"),
        QStringLiteral("regasm.exe"),
        QStringLiteral("regsvcs.exe"),
        QStringLiteral("cmstp.exe"),
    };
    return names;
}

const QSet<QString> &scriptShellNames()
{
    static const QSet<QString> names = {
        QStringLiteral("powershell.exe"),
        QStringLiteral("pwsh.exe"),
        QStringLiteral("cmd.exe"),
        QStringLiteral("msiexec.exe"),
    };
    return names;
}

const QSet<quint16> &highRiskPorts()
{
    static const QSet<quint16> ports = {
        1337,
        4444,
        4445,
        5555,
        6666,
        6667,
        6697,
        8888,
        9001,
        9050,
        9051,
        12345,
        31337,
        54321,
    };
    return ports;
}

bool isUnderWindowsDir(const QString &normalizedLowerPath)
{
    static const QString winRoot = [] {
        const QString env = qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows"));
        return FileUtil::toNativeSeparators(env).toLower() + QLatin1Char('\\');
    }();
    return normalizedLowerPath.startsWith(winRoot);
}

bool isDriveRootBinary(const QString &normalizedLowerPath)
{
    // e.g. "c:\malware.exe" (only one backslash, right after "c:")
    return normalizedLowerPath.size() > 3 && normalizedLowerPath[1] == QLatin1Char(':')
            && normalizedLowerPath[2] == QLatin1Char('\\')
            && normalizedLowerPath.indexOf(QLatin1Char('\\'), 3) == -1;
}

void scoreSignature(const CodeSignInfo &sig, ProcessRiskReport &report)
{
    if (sig.isSigned && !sig.isValid) {
        report.score += 80;
        report.reasons.append(QStringLiteral("Invalid or tampered digital signature"));
        return;
    }

    if (sig.isSigned && sig.isValid) {
        report.publisher = sig.publisher;
        if (sig.isWeakOrDeprecatedAlg) {
            report.score += 20;
            report.reasons.append(
                    QStringLiteral("Deprecated/weak signature algorithm (%1/%2; PP-26-4956)")
                            .arg(sig.keyAlgorithm.isEmpty() ? QStringLiteral("unknown")
                                                            : sig.keyAlgorithm,
                                    sig.hashAlgorithm.isEmpty() ? QStringLiteral("unknown")
                                                                : sig.hashAlgorithm));
        }
        return;
    }

    report.score += 25;
    report.reasons.append(QStringLiteral("Unsigned executable"));
}

void scoreNetworkBehavior(
        const ProcessRiskContext &ctx, const CodeSignInfo &sig, const QString &fileNameLower,
        ProcessRiskReport &report)
{
    const bool isExternalInternet = !ctx.isLoopback && !ctx.isLocalNet;

    if (ctx.hitThreatZone) {
        report.score += 95;
        report.reasons.append(QStringLiteral("Destination matches threat intelligence blocklist"));
    }

    if (isExternalInternet) {
        if (ProcessRiskAnalyzer::isStrictLolBin(fileNameLower)) {
            report.score += 65;
            report.reasons.append(
                    QStringLiteral("System LOLBin initiating external Internet connection"));
        } else if (ProcessRiskAnalyzer::isScriptShellLolBin(fileNameLower)
                && ProcessRiskAnalyzer::isSuspiciousPort(ctx.remotePort)) {
            report.score += 45;
            report.reasons.append(QStringLiteral("Script shell connecting to high-risk port"));
        }
    }

    if (sig.isValid)
        return;

    if (ctx.inbound && isExternalInternet) {
        report.score += 35;
        report.reasons.append(QStringLiteral("Unsigned process accepting external inbound traffic"));
    }

    if (ctx.remotePort != 0 && ProcessRiskAnalyzer::isSuspiciousPort(ctx.remotePort)) {
        report.score += 40;
        report.reasons.append(
                QStringLiteral("Connection to high-risk port %1").arg(ctx.remotePort));
    }
}

} // namespace

QString ProcessRiskReport::summaryNote() const
{
    if (level == RiskLevel::Suspicious) {
        return QStringLiteral("[Suspicious %1/100] %2").arg(score).arg(reasons.join("; "));
    }

    if (level == RiskLevel::LowRisk) {
        return QStringLiteral("[Low Risk %1/100] %2").arg(score).arg(reasons.join("; "));
    }

    if (!publisher.isEmpty()) {
        return QStringLiteral("Signed: %1").arg(publisher);
    }

    return {};
}

bool ProcessRiskAnalyzer::isSystemProcessSpoofing(const QString &exePath)
{
    if (exePath.isEmpty())
        return false;

    const QString norm = FileUtil::toNativeSeparators(exePath).toLower();
    const QString fileName = QFileInfo(norm).fileName();
    if (!sacredSystemNames().contains(fileName))
        return false;

    return !isUnderWindowsDir(norm);
}

bool ProcessRiskAnalyzer::isHighRiskDirectory(const QString &exePath)
{
    if (exePath.isEmpty())
        return false;

    const QString norm = FileUtil::toNativeSeparators(exePath).toLower();
    if (isDriveRootBinary(norm))
        return true;

    static const QStringList patterns = {
        QStringLiteral("\\temp\\"),
        QStringLiteral("\\tmp\\"),
        QStringLiteral("\\downloads\\"),
        QStringLiteral("\\users\\public\\"),
        QStringLiteral("\\$recycle.bin\\"),
        QStringLiteral("\\inetcache\\"),
        QStringLiteral("\\content.outlook\\"),
        QStringLiteral("\\appdata\\local\\temp\\"),
    };

    for (const QString &p : patterns) {
        if (norm.contains(p))
            return true;
    }

    return false;
}

bool ProcessRiskAnalyzer::isStrictLolBin(const QString &fileNameLower)
{
    return strictLolBinNames().contains(fileNameLower);
}

bool ProcessRiskAnalyzer::isScriptShellLolBin(const QString &fileNameLower)
{
    return scriptShellNames().contains(fileNameLower);
}

bool ProcessRiskAnalyzer::isSuspiciousPort(quint16 port)
{
    return highRiskPorts().contains(port);
}

ProcessRiskReport ProcessRiskAnalyzer::analyze(const ProcessRiskContext &ctx)
{
    ProcessRiskReport report;

    if (ctx.exePath.isEmpty() || FileUtil::isSystemApp(ctx.exePath)) {
        report.level = RiskLevel::Trusted;
        return report;
    }

    QString svcName;
    if (FileUtil::isSvcHostService(ctx.exePath, svcName)) {
        report.level = RiskLevel::Trusted;
        return report;
    }

    const CodeSignInfo sig = ctx.hasPreloadedSignInfo
            ? ctx.signInfo
            : PlatformFactory::codeSignVerifier()->verifyFile(ctx.exePath);

    scoreSignature(sig, report);

    if (isSystemProcessSpoofing(ctx.exePath)) {
        report.score += 90;
        report.reasons.append(
                QStringLiteral("Impersonates Windows system process outside Windows directory"));
    }

    if (!sig.isValid && isHighRiskDirectory(ctx.exePath)) {
        report.score += 45;
        report.reasons.append(QStringLiteral("Running from high-risk temp/download/public path"));
    }

    const QString fileNameLower = QFileInfo(ctx.exePath).fileName().toLower();
    scoreNetworkBehavior(ctx, sig, fileNameLower, report);

    if (report.score > 100) {
        report.score = 100;
    }

    if (report.score >= SuspiciousThreshold) {
        report.level = RiskLevel::Suspicious;
    } else if (report.score >= LowRiskThreshold) {
        report.level = RiskLevel::LowRisk;
    } else {
        report.level = RiskLevel::Trusted;
    }

    return report;
}
