#ifndef ZEROWALL_PLATFORM_WINCODESIGNVERIFIER_H
#define ZEROWALL_PLATFORM_WINCODESIGNVERIFIER_H

#include <platform/icodesignverifier.h>

class WinCodeSignVerifier : public ICodeSignVerifier
{
public:
    QString backendName() const override { return QStringLiteral("Windows Authenticode (Offline)"); }

    CodeSignInfo verifyFile(const QString &filePath) override;
    bool isTrustedPublisher(
            const QString &publisher, const QStringList &trustedPublishers) const override;
    void clearCache() override;
};

#endif // ZEROWALL_PLATFORM_WINCODESIGNVERIFIER_H
