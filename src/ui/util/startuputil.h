#ifndef STARTUPUTIL_H
#define STARTUPUTIL_H

#include <QObject>

#include <util/service/service_types.h>

class StartupUtil
{
public:
    enum AutoRunMode : qint8 { StartupDisabled = 0, StartupCurrentUser, StartupAllUsers };

    static const wchar_t *serviceName();

    static bool isServiceInstalled();
    static void setServiceInstalled(bool install = true);

    static bool isServiceRunning();

    static bool startService();
    static bool startServiceAndWait(int timeoutMs = 5000);
    static bool stopService(ServiceControlCode controlCode = ServiceControlStop);

    // Gracefully closes a running Slint ZeroWallUI.exe via its tray message window.
    static void closeSlintUi(int waitMs = 2000);

    static AutoRunMode autoRunMode();
    static void setAutoRunMode(int mode, const QString &defaultLanguage = QString());

    static bool isExplorerIntegrated();
    static void setExplorerIntegrated(bool integrate);

    static void clearGlobalExplorerIntegrated();

    static bool isSoundsPanelIntegrated();
    static void setSoundsPanelIntegrated(bool integrate);

    static QString registryPasswordHash();
    static void setRegistryPasswordHash(const QString &passwordHash);

    static void setPortable(bool portable);
};

#endif // STARTUPUTIL_H
