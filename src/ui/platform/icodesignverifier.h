#ifndef ZEROWALL_PLATFORM_ICODESIGNVERIFIER_H
#define ZEROWALL_PLATFORM_ICODESIGNVERIFIER_H

#include <QString>
#include <QStringList>

#include <util/codesignutil.h>

// Platform-neutral executable code-signature & cryptographic strength verifier.
// Windows: offline Authenticode (WinVerifyTrust + CertGetCertificateChain + PP-26-4956 audit).
// Future macOS: SecStaticCodeCheckValidity + Team ID / Notarization check.
// Future Linux: ELF SHA-256 + package manager / IMA verification.
class ICodeSignVerifier
{
public:
    virtual ~ICodeSignVerifier() = default;

    virtual QString backendName() const = 0;
    virtual CodeSignInfo verifyFile(const QString &filePath) = 0;
    virtual bool isTrustedPublisher(
            const QString &publisher, const QStringList &trustedPublishers) const = 0;
    virtual void clearCache() = 0;
};

#endif // ZEROWALL_PLATFORM_ICODESIGNVERIFIER_H
