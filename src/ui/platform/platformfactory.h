#ifndef ZEROWALL_PLATFORM_PLATFORMFACTORY_H
#define ZEROWALL_PLATFORM_PLATFORMFACTORY_H

#include <QString>

#include <memory>

class QObject;
class ICodeSignVerifier;
class IFirewallEngine;
class IQosPolicyEngine;
class ISecondaryFirewallSync;
class ITelemetryProvider;

struct PlatformCapabilities
{
    QString osName;
    QString firewallEngineName;
    QString telemetryBackendName;
    QString codeSignBackendName;
    QString ipcTransportName;
    QString serviceHostName;

    bool supportsSecondaryFirewall = false;
    bool supportsQos = false;
    bool supportsLiveTelemetry = false;
    bool supportsCodeSignAudit = false;
};

namespace PlatformFactory {

// Describes the active OS platform backends compiled into this ZeroWall binary.
PlatformCapabilities capabilities();

// Factory methods constructing the active OS-specific engine implementations.
std::unique_ptr<IFirewallEngine> createFirewallEngine();
std::unique_ptr<ISecondaryFirewallSync> createSecondaryFirewallSync();
std::unique_ptr<IQosPolicyEngine> createQosPolicyEngine();
std::unique_ptr<ITelemetryProvider> createTelemetryProvider(
        IFirewallEngine *engine, QObject *parent = nullptr);

// Process-wide default code signature verifier (overridable for unit tests).
ICodeSignVerifier *codeSignVerifier();
void setCodeSignVerifierForTesting(ICodeSignVerifier *verifier);

} // namespace PlatformFactory

#endif // ZEROWALL_PLATFORM_PLATFORMFACTORY_H
