#include "wincodesignverifier.h"

CodeSignInfo WinCodeSignVerifier::verifyFile(const QString &filePath)
{
    return CodeSignUtil::verifyFile(filePath);
}

bool WinCodeSignVerifier::isTrustedPublisher(
        const QString &publisher, const QStringList &trustedPublishers) const
{
    return CodeSignUtil::isTrustedPublisher(publisher, trustedPublishers);
}

void WinCodeSignVerifier::clearCache()
{
    CodeSignUtil::clearCache();
}
