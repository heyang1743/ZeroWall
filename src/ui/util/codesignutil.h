#ifndef CODESIGNUTIL_H
#define CODESIGNUTIL_H

#include <QString>
#include <QStringList>

struct CodeSignInfo
{
    bool isSigned : 1 = false;
    bool isValid : 1 = false;
    bool isMicrosoft : 1 = false;
    QString publisher;
};

namespace CodeSignUtil {

// Verifies Windows Authenticode signature (embedded or system catalog) offline without network
// revocation checks. Results are cached per (path, file mtime).
CodeSignInfo verifyFile(const QString &filePath);

// Checks whether publisher matches any trusted publisher prefix/name (case-insensitive).
bool isTrustedPublisher(const QString &publisher, const QStringList &trustedPublishers);

void clearCache();

} // namespace CodeSignUtil

#endif // CODESIGNUTIL_H
