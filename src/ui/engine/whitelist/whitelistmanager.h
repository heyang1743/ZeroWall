#ifndef WHITELISTMANAGER_H
#define WHITELISTMANAGER_H

#include <QString>
#include <QStringList>
#include <QVector>

class ConfAppManager;

struct WhitelistEntry
{
    bool isWildcard : 1 = false;
    bool isSigned : 1 = false;
    bool isSignatureValid : 1 = false;

    QString name;
    QString path;
    QString source;
    QString publisher;
};

struct WhitelistCategory
{
    bool defaultSelected : 1 = false;

    QString id;
    QString name;
    QString description;
    QVector<WhitelistEntry> entries;
};

class WhitelistManager
{
public:
    static QVector<WhitelistCategory> loadPresetCategories();
    static QStringList loadTrustedPublishers();

    // Scans local machine sources for allowed/installed/active programs.
    static QVector<WhitelistEntry> scanWindowsFirewallAllowedApps();
    static QVector<WhitelistEntry> scanActiveNetworkApps();
    static QVector<WhitelistEntry> scanInstalledApps();

    // Imports entries as Allowed apps, skipping any path already present in the DB.
    // Returns the number of newly added apps.
    static int importEntries(ConfAppManager *confAppManager, const QVector<WhitelistEntry> &entries);

    // Seeds essential Windows Core Networking entries into a newly created DB.
    static int seedCoreSystemApps(ConfAppManager *confAppManager);

    // Checks whether an executable qualifies for automatic trust based on Authenticode signature.
    static bool isAutoTrustedBySignature(
            const QString &exePath, bool trustMicrosoft, bool trustKnownPublishers,
            QString *outPublisher = nullptr);
};

#endif // WHITELISTMANAGER_H
