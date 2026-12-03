#ifndef CODESIGNUTIL_H
#define CODESIGNUTIL_H

#include <QString>
#include <QStringList>

struct CodeSignInfo
{
    bool isSigned : 1 = false;
    bool isValid : 1 = false;
    bool isMicrosoft : 1 = false;
    bool isWeakOrDeprecatedAlg : 1 = false; // Flagged per NSA PP-26-4956 (P-256/weak ECC, RSA<2048, SHA-1/MD5)
    bool isCnsa2Aligned : 1 = false; // ML-DSA or RSA>=3072 / ECDSA>=P-384 with SHA-384/512
    int keyBits = 0;
    QString keyAlgorithm; // e.g. "RSA-3072", "ECDSA-P384", "ECDSA-P256", "ML-DSA"
    QString hashAlgorithm; // e.g. "SHA-256", "SHA-384", "SHA-1"
    QString publisher;
};

namespace CodeSignUtil {

// Classifies a certificate's public-key OID / bit length and signature OID against NSA PP-26-4956 & CNSA 2.0.
void classifySignatureStrength(const QString &pubKeyOid, const QString &curveOid, int keyBits,
        const QString &sigAlgOid, CodeSignInfo &outInfo);

// Verifies Windows Authenticode signature (embedded or system catalog) offline without network
// revocation checks. Results are cached per (path, file mtime).
CodeSignInfo verifyFile(const QString &filePath);

// Checks whether publisher matches any trusted publisher prefix/name (case-insensitive).
bool isTrustedPublisher(const QString &publisher, const QStringList &trustedPublishers);

void clearCache();

} // namespace CodeSignUtil

#endif // CODESIGNUTIL_H
