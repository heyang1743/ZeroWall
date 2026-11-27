#ifndef PROCESSRISKANALYZER_H
#define PROCESSRISKANALYZER_H

#include <QString>
#include <QStringList>

#include <util/codesignutil.h>

enum class RiskLevel : qint8 {
    Trusted = 0,
    LowRisk,
    Suspicious,
};

struct ProcessRiskContext
{
    bool inbound : 1 = false;
    bool isLoopback : 1 = false;
    bool isLocalNet : 1 = false;
    bool hitThreatZone : 1 = false;
    bool hasPreloadedSignInfo : 1 = false;

    quint8 ipProto = 0;
    quint16 remotePort = 0;
    quint16 localPort = 0;

    QString exePath;
    CodeSignInfo signInfo;
};

struct ProcessRiskReport
{
    RiskLevel level = RiskLevel::Trusted;
    int score = 0;
    QString publisher;
    QStringList reasons;

    QString summaryNote() const;
};

class ProcessRiskAnalyzer
{
public:
    static constexpr int LowRiskThreshold = 30;
    static constexpr int SuspiciousThreshold = 60;

    static ProcessRiskReport analyze(const ProcessRiskContext &ctx);

    static bool isSystemProcessSpoofing(const QString &exePath);
    static bool isHighRiskDirectory(const QString &exePath);
    static bool isStrictLolBin(const QString &fileNameLower);
    static bool isScriptShellLolBin(const QString &fileNameLower);
    static bool isSuspiciousPort(quint16 port);
};

#endif // PROCESSRISKANALYZER_H
