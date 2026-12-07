#include <platform/platformfactory.h>

#include <engine/qos/qospolicymanager.h>
#include <engine/telemetry/telemetrymanager.h>
#include <engine/wfp/wfpbackend.h>
#include <engine/winfw/winfwbackend.h>
#include <platform/windows/wincodesignverifier.h>

namespace {

ICodeSignVerifier *g_testCodeSignVerifier = nullptr;

} // namespace

namespace PlatformFactory {

PlatformCapabilities capabilities()
{
    PlatformCapabilities caps;
    caps.osName = QStringLiteral("Windows");
    caps.firewallEngineName = QStringLiteral("WFP (User-Mode)");
    caps.telemetryBackendName = QStringLiteral("ETW + WFP NetEvent + IP Helper");
    caps.codeSignBackendName = QStringLiteral("Windows Authenticode (Offline)");
    caps.ipcTransportName = QStringLiteral("Windows Named Pipe (HMAC-SHA384)");
    caps.serviceHostName = QStringLiteral("Windows SCM (ZeroWallSvc)");
    caps.supportsSecondaryFirewall = true;
    caps.supportsQos = true;
    caps.supportsLiveTelemetry = true;
    caps.supportsCodeSignAudit = true;
    return caps;
}

std::unique_ptr<IFirewallEngine> createFirewallEngine()
{
    return std::make_unique<WfpBackend>();
}

std::unique_ptr<ISecondaryFirewallSync> createSecondaryFirewallSync()
{
    return std::make_unique<WinFwBackend>();
}

std::unique_ptr<IQosPolicyEngine> createQosPolicyEngine()
{
    return std::make_unique<QosPolicyManager>();
}

std::unique_ptr<ITelemetryProvider> createTelemetryProvider(
        IFirewallEngine *engine, QObject *parent)
{
    return std::make_unique<TelemetryManager>(engine, parent);
}

ICodeSignVerifier *codeSignVerifier()
{
    if (g_testCodeSignVerifier) {
        return g_testCodeSignVerifier;
    }
    static WinCodeSignVerifier instance;
    return &instance;
}

void setCodeSignVerifierForTesting(ICodeSignVerifier *verifier)
{
    g_testCodeSignVerifier = verifier;
}

} // namespace PlatformFactory
