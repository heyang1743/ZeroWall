#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTimer>

#include <cstdio>

#define WIN32_LEAN_AND_MEAN
#include <qt_windows.h>

#ifdef USE_VISUAL_LEAK_DETECTOR
#    include <vld.h>
#endif

#include <breakpad/crashhandler.h>
#include <common/processhardening.h>
#include <fort_version.h>

#include <control/controlmanager.h>
#include <engine/security/updatesignature.h>
#include <fortglobal.h>
#include <fortmanager.h>
#include <fortsettings.h>
#include <manager/envmanager.h>
#include <manager/servicemanager.h>
#include <manager/windowmanager.h>
#include <util/fileutil.h>
#include <util/ioc/ioccontainer.h>
#include <util/service/serviceworker.h>
#include <util/startuputil.h>

namespace {

enum FortError {
    FortErrorInstance = 1,
    FortErrorControl,
    FortErrorService,
};

inline bool processArgsParam(const char param, const char *arg2, int &rc)
{
    switch (param) {
    case 's': { // Service: Stop
        const bool restarting = (arg2 && arg2[0] == 'r');
        const auto controlCode =
                restarting ? ServiceControlStopRestarting : ServiceControlStopUninstall;

        rc = StartupUtil::stopService(controlCode) ? 0 : FortErrorService;
    } break;
    case 'i': { // Install
        FortManager::install(arg2);
    } break;
    case 'u': { // Uninstall
        FortManager::uninstall(arg2);
    } break;
    default:
        return false;
    }

    return true;
}

bool processPqcCli(int argc, char *argv[], int &rc)
{
    if (argc < 2)
        return false;
    const QString cmd = QString::fromLocal8Bit(argv[1]);
    if (cmd == QLatin1String("--pqc-keygen")) {
        if (argc < 4) {
            fprintf(stderr, "Usage: ZeroWall --pqc-keygen <private-key.json> <release_pubkeys.h>\n");
            rc = 2;
            return true;
        }
        UpdateSignature::HybridKeyPair kp;
        QString err;
        if (!UpdateSignature::generateHybridKeyPair(kp, err)) {
            fprintf(stderr, "Keygen failed: %s\n", err.toUtf8().constData());
            rc = 1;
            return true;
        }
        const QString privPath = QString::fromLocal8Bit(argv[2]);
        const QString hdrPath = QString::fromLocal8Bit(argv[3]);
        QDir().mkpath(QFileInfo(privPath).absolutePath());
        QDir().mkpath(QFileInfo(hdrPath).absolutePath());
        QFile pf(privPath);
        QFile hf(hdrPath);
        if (!pf.open(QIODevice::WriteOnly | QIODevice::Truncate)
                || pf.write(UpdateSignature::serializePrivateKeyJson(kp)) <= 0
                || !hf.open(QIODevice::WriteOnly | QIODevice::Truncate)
                || hf.write(UpdateSignature::formatPublicKeyHeader(kp)) <= 0) {
            fprintf(stderr, "Failed writing key files\n");
            rc = 1;
            return true;
        }
        printf("Generated Hybrid ML-DSA-65 + ECDSA-P384 keypair (keyId=%s)\n",
                kp.keyId.toUtf8().constData());
        rc = 0;
        return true;
    }

    if (cmd == QLatin1String("--pqc-sign")) {
        if (argc < 5) {
            fprintf(stderr, "Usage: ZeroWall --pqc-sign <private-key.json> <input-file> <output.sig>\n");
            rc = 2;
            return true;
        }
        QFile kf(QString::fromLocal8Bit(argv[2]));
        QFile inf(QString::fromLocal8Bit(argv[3]));
        if (!kf.open(QIODevice::ReadOnly) || !inf.open(QIODevice::ReadOnly)) {
            fprintf(stderr, "Cannot open key or input file\n");
            rc = 1;
            return true;
        }
        UpdateSignature::HybridKeyPair kp;
        QString err;
        if (!UpdateSignature::parsePrivateKeyJson(kf.readAll(), kp, err)) {
            fprintf(stderr, "Key load failed: %s\n", err.toUtf8().constData());
            rc = 1;
            return true;
        }
        QByteArray sigJson;
        if (!UpdateSignature::signPayloadHybrid(kp, inf.readAll(), sigJson, err)) {
            fprintf(stderr, "Sign failed: %s\n", err.toUtf8().constData());
            rc = 1;
            return true;
        }
        QFile outf(QString::fromLocal8Bit(argv[4]));
        if (!outf.open(QIODevice::WriteOnly | QIODevice::Truncate) || outf.write(sigJson) <= 0) {
            fprintf(stderr, "Failed writing signature file\n");
            rc = 1;
            return true;
        }
        printf("Signed with ML-DSA-65 + ECDSA-P384 (keyId=%s)\n", kp.keyId.toUtf8().constData());
        rc = 0;
        return true;
    }

    if (cmd == QLatin1String("--pqc-verify")) {
        if (argc < 4) {
            fprintf(stderr, "Usage: ZeroWall --pqc-verify <input-file> <input.sig>\n");
            rc = 2;
            return true;
        }
        QFile inf(QString::fromLocal8Bit(argv[2]));
        QFile sf(QString::fromLocal8Bit(argv[3]));
        if (!inf.open(QIODevice::ReadOnly) || !sf.open(QIODevice::ReadOnly)) {
            fprintf(stderr, "Cannot open input or signature file\n");
            rc = 1;
            return true;
        }
        QString err;
        if (!UpdateSignature::verifyPayloadWithPinnedKeys(inf.readAll(), sf.readAll(), err)) {
            fprintf(stderr, "Verification FAILED: %s\n", err.toUtf8().constData());
            rc = 1;
            return true;
        }
        printf("Verification OK (ML-DSA-65 + ECDSA-P384 pinned keyId=%s)\n",
                UpdateSignature::pinnedPublicKeys().keyId.toUtf8().constData());
        rc = 0;
        return true;
    }

    return false;
}

bool processArgs(int argc, char *argv[], int &rc)
{
    if (argc <= 1)
        return false;

    const char *arg1 = argv[1];
    if (arg1[0] != '-')
        return false;

    const char *arg2 = (argc > 2 ? argv[2] : nullptr);

    return processArgsParam(arg1[1], arg2, rc);
}

void setupCrashHandler(CrashHandler &crashHandler, const FortSettings &settings)
{
    const QString dumpPath = settings.logsPath();
    const QString fileNamePrefix = "crash_zerowall_" + (settings.isService() ? "svc_" : QString());
    const QString fileNameSuffix = ".dmp";
    constexpr int CRASH_KEEP_FILES = 7;

    QDir dumpDir(dumpPath);
    FileUtil::removeOldFiles(dumpDir, fileNamePrefix, fileNameSuffix, CRASH_KEEP_FILES);

    crashHandler.setFileNamePrefix(fileNamePrefix + APP_VERSION_STR + APP_VERSION_BUILD_STR + '_');
    crashHandler.setFileNameSuffix(fileNameSuffix);
    crashHandler.install(dumpPath);
}

int processControlCommand(ControlManager &controlManager)
{
    // Send control command to running instance
    ProcessCommandResult r;
    return controlManager.processCommandClient(r) ? r.commandResult : FortErrorControl;
}

}

int main(int argc, char *argv[])
{
    // Apply Microsoft SDL / Exploit Guard process mitigations before loading any plugins or Qt
    ZeroWallSecurity::applyProcessHardening(/*isServiceOrHeadless=*/true);

    // Handle pure-crypto PQC CLI commands before FortSettings::setupGlobal() changes CWD
    // and without requiring QApplication / GUI platform plugins (works on headless CI runners).
    {
        int rc = 0;
        if (processPqcCli(argc, argv, rc))
            return rc;
    }

    // Process global settings required before QApplication costruction
    FortSettings settings;
    settings.setupGlobal();

    QApplication::setQuitOnLastWindowClosed(false);

    QApplication app(argc, argv);
    QApplication::setApplicationName(APP_NAME);
    QApplication::setApplicationVersion(APP_VERSION_STR);
    QApplication::setApplicationDisplayName(QLatin1String(APP_NAME) + ' ' + APP_VERSION_STR
            + APP_VERSION_BUILD_STR
            + (settings.isPortable() ? QLatin1String(" Portable") : QString()));

    // Process (un)install arguments
    {
        int rc = 0;
        if (processArgs(argc, argv, rc))
            return rc;
    }

    EnvManager envManager;

    // Initialize settings from command line arguments
    settings.initialize(QCoreApplication::arguments(), &envManager);

    // Setup Crash Handler
#ifndef QT_DEBUG
    CrashHandler crashHandler;
    setupCrashHandler(crashHandler, settings);
#endif

    // Setup IoC Container
    IocContainer ioc;
    ioc.pinToThread();
    ioc.set<FortSettings>(settings);
    ioc.set<EnvManager>(envManager);

    // Setup Control Manager
    ControlManager controlManager;
    ioc.setService<ControlManager>(controlManager);

    if (settings.hasControlCommand()) {
        // Process control command
        return processControlCommand(controlManager);
    }

    // Setup Fort Manager
    FortManager::setupResources();

    FortManager fortManager;
    ioc.set<FortManager>(fortManager);

    // Check running instance
    const bool isHeadlessOrSvc = settings.isService() || settings.isHeadless();
    if (!fortManager.checkRunningInstance(isHeadlessOrSvc, settings.isLaunch() || settings.isHeadless()))
        return FortErrorInstance;

    if (settings.isService()) {
        // Connect to the Service Control Manager before the long initialization
        ioc.setService(new ServiceManager());

        ServiceWorker::run(Fort::serviceManager());
    }

    fortManager.initialize();

    if (settings.isService()) {
        ServiceWorker::setStarted();
    }

    fortManager.start();

    if (!isHeadlessOrSvc) {
        Fort::windowManager()->initialize();
    }

    // Portable headless watchdog: auto-shutdown cleanly if the parent UI process exits
    QTimer parentWatchdog;
    HANDLE parentHandle = nullptr;
    if (settings.isHeadless() && settings.parentPid() != 0) {
        parentHandle = OpenProcess(SYNCHRONIZE, FALSE, settings.parentPid());
        if (!parentHandle) {
            return 0;
        }
        parentWatchdog.setInterval(1000);
        QObject::connect(&parentWatchdog, &QTimer::timeout, &app, [&] {
            if (WaitForSingleObject(parentHandle, 0) != WAIT_TIMEOUT) {
                parentWatchdog.stop();
                QCoreApplication::quit();
            }
        });
        parentWatchdog.start();
    }

    const int rc = QApplication::exec();
    if (parentHandle) {
        CloseHandle(parentHandle);
    }
    return rc;
}
