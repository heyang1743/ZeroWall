#include "controlmanager.h"

#include <QApplication>
#include <QHash>
#include <QLocalServer>
#include <QLocalSocket>
#include <QLoggingCategory>

#include <fort_version.h>

#include <common/processhardening.h>
#include <conf/inioptions.h>
#include <engine/security/securitymanager.h>
#include <fortglobal.h>
#include <fortsettings.h>
#include <rpc/rpcmanager.h>
#include <util/consoleoutput.h>
#include <util/ioc/ioccontainer.h>
#include <util/osutil.h>
#include <util/variantutil.h>

#include "command/controlcommandmanager.h"
#include "command/controlcommandutil.h"
#include "controlworker.h"

using namespace Fort;

namespace {

const QLoggingCategory LC("control");

inline constexpr int maxClientsCount = 9;

bool postCommandError(ProcessCommandResult *r, const char *errorMessage)
{
    if (r) {
        ControlCommandUtil::setErrorResult(*r, errorMessage);
    }
    return false;
}

}

ControlManager::ControlManager(QObject *parent) : QObject(parent) { }

ControlManager::~ControlManager()
{
    close();
}

void ControlManager::setUp()
{
    // ZeroWall uses ZeroWallApiServer (zero-trust mutual auth + HMAC-SHA256) for all IPC.
    // Never expose the legacy ControlManager pipe in Service or Headless mode.
    if (settings()->isService() || settings()->isHeadless()) {
        return;
    }

    // Process control commands from clients
    listen();
}

ControlWorker *ControlManager::newServiceClient(QObject *parent) const
{
    auto socket = new QLocalSocket();
    auto w = new ControlWorker(socket, parent);
    socket->setParent(w);
    w->setupForAsync();
    w->setIsServiceClient(true);

    connect(w, &ControlWorker::requestReady, this, &ControlManager::processRequest);

    w->setServerName(getServerName(/*isService=*/true));

    return w;
}

bool ControlManager::listen()
{
    const bool isService = settings()->isService();
    if (isService || settings()->isHeadless()) {
        qCInfo(LC) << "Legacy ControlManager pipe disabled in service/headless mode";
        return false;
    }

    if (m_server) {
        return m_server->isListening();
    }

    m_server = new QLocalServer(this);
    m_server->setMaxPendingConnections(maxClientsCount);

    // Restrict legacy pipe strictly to the current user (never WorldAccessOption).
    m_server->setSocketOptions(QLocalServer::UserAccessOption);

    if (!m_server->listen(getServerName(/*isService=*/false))) {
        qCWarning(LC) << "Server listen error:" << m_server->errorString();
        return false;
    }

    connect(m_server, &QLocalServer::newConnection, this, &ControlManager::onNewConnection);

    return true;
}

void ControlManager::close()
{
    if (m_server) {
        m_server->close();
        m_server = nullptr;
    }
}

void ControlManager::closeAllClients()
{
    for (ControlWorker *w : m_clients) {
        w->close();
    }
}

bool ControlManager::processCommandClient(ProcessCommandResult &r)
{
    static QHash<QString, Control::Command> g_commandsMap = {
        { "home", Control::CommandMain },
        { "graph", Control::CommandGraph },
        { "filter", Control::CommandFilter },
        { "filter-mode", Control::CommandFilterMode },
        { "block", Control::CommandBlock },
        { "prog", Control::CommandProg },
        { "group", Control::CommandGroup },
        { "conf", Control::CommandConf },
        { "backup", Control::CommandBackup },
        { "zone", Control::CommandZone },
        { "rule", Control::CommandRule },
        { "addr", Control::CommandAddr },
        { "dns", Control::CommandDns },
        { "period", Control::CommandPeriod },
        { "simulate", Control::CommandSimulate },
        { "conn", Control::CommandConn },
        { "traffic", Control::CommandTraffic },
        { "pending", Control::CommandPending },
        { "window", Control::CommandWindow },
        { "ui", Control::CommandUi },
    };

    const auto settings = Fort::settings();

    ConsoleOutput out(settings->outputPath());

    const QString controlCommand = settings->controlCommand();

    const Control::Command command = g_commandsMap.value(controlCommand, Control::CommandNone);

    if (command == Control::CommandNone) {
        out.write({ "Unknown control command:", controlCommand });
        return false;
    }

    QVariantList args = ControlWorker::buildArgs(settings->args());
    if (args.isEmpty()) {
        out.write({ "Empty arguments for command:", controlCommand });
        return false;
    }

    OsUtil::allowOtherForegroundWindows(); // let the running instance to activate a window

    const bool ok = ControlCommandManager::processCommandClient(command, args, r);

    if (!r.errorMessage.isEmpty()) {
        out.write(QStringList { r.errorMessage });
    }

    return ok;
}

bool ControlManager::postCommand(Control::Command command, const QVariantList &args,
        ProcessCommandResult *r, int resultWaitMsecs)
{
    QLocalSocket socket;
    ControlWorker w(&socket);
    w.setupForAsync();

    Control::Command commandOk = Control::CommandNone;

    connect(&w, &ControlWorker::requestReady, this,
            [&commandOk, r](
                    Control::Command command, quint32 /*requestId*/, const QVariantList &args) {
                commandOk = command;

                if (r && args.size() == 2) {
                    r->commandResult = args[0].value<Control::CommandResult>();
                    r->errorMessage = args[1].toString();
                }
            });

    // Connect to UI process or Service
    if (!connectToAnyServer(w)) {
        return postCommandError(r, "Cannot connect to the running instance");
    }

    // Send data
    if (!w.postCommand(command, args)) {
        return postCommandError(r, "Cannot send the command");
    }

    // Read response
    if (!w.waitResult(commandOk, resultWaitMsecs)) {
        return postCommandError(r, "No result from the running instance");
    }

    w.closeForAsync();

    return (commandOk == Control::Rpc_Result_Ok);
}

bool ControlManager::connectToAnyServer(ControlWorker &w)
{
    // Connect to UI process server
    w.setServerName(getServerName(/*isService=*/false));
    if (w.connectToServer())
        return true;

    // Connect to Service server
    w.setServerName(getServerName(/*isService=*/true));
    if (w.connectToServer())
        return true;

    return false;
}

void ControlManager::onNewConnection()
{
    const bool hasPassword = settings()->hasPassword();
    auto *secMgr = IoCPinned() ? IoCPinned()->resolve<SecurityManager>() : nullptr;
    const std::string selfSha =
            ZeroWallSecurity::computeFileSha256Hex(ZeroWallSecurity::currentExecutablePath());

    while (QLocalSocket *socket = m_server->nextPendingConnection()) {
        if (m_clients.size() > maxClientsCount) {
            qCWarning(LC) << "Client dropped: Count limit";
            delete socket;
            continue;
        }

        // Defense-in-depth: enforce zero-trust peer binary SHA-256 verification and respect
        // SecurityManager master password lock on the legacy pipe as well.
        HANDLE pipeHandle = reinterpret_cast<HANDLE>(socket->socketDescriptor());
        ZeroWallSecurity::PeerProcessInfo peerInfo = {};
        const bool peerOk = ZeroWallSecurity::verifyNamedPipePeerProcess(pipeHandle,
                /*isServerSide=*/true, /*strictSameDir=*/true, /*requireSystemServer=*/false,
                selfSha, peerInfo);
        if (!peerOk || (secMgr && secMgr->isLocked())) {
            const QString reason = !peerOk
                    ? QString::fromStdString(peerInfo.rejectReason)
                    : QStringLiteral("Master password lock is active");
            qCWarning(LC) << "Rejected legacy control pipe client:" << reason;
            if (secMgr) {
                secMgr->noteIpcBlockedAttempt(
                        QStringLiteral("LegacyPipe PID %1").arg(peerInfo.pid), reason);
            }
            socket->abort();
            delete socket;
            continue;
        }

        auto w = new ControlWorker(socket, this);
        socket->setParent(w);
        w->setupForAsync();

        w->setIsClientValidated(!hasPassword);

        connect(w, &ControlWorker::disconnected, this, &ControlManager::onDisconnected);
        connect(w, &ControlWorker::requestReady, this, &ControlManager::processRequest);

        m_clients.append(w);

        qCDebug(LC) << "Client connected: id:" << w->id() << "count:" << m_clients.size();
    }
}

void ControlManager::onDisconnected()
{
    ControlWorker *w = qobject_cast<ControlWorker *>(sender());
    if (Q_UNLIKELY(!w))
        return;

    qCDebug(LC) << "Client disconnected: id:" << w->id();

    w->deleteLater();
    m_clients.removeOne(w);
}

bool ControlManager::processRequest(
        Control::Command command, quint32 requestId, const QVariantList &args)
{
    ControlWorker *w = qobject_cast<ControlWorker *>(sender());
    if (Q_UNLIKELY(!w))
        return false;

    // DBG: qCDebug(LC) << "Client requested: id:" << w->id() << command << args.size();

    // XXX: OsUtil::setThreadIsBusy(true);

    ProcessCommandResult r;
    r.disableCmdLine = ini().disableCmdLine();

    const bool ok = ControlCommandManager::processCommand(
            {
                    .worker = w,
                    .command = command,
                    .requestId = requestId,
                    .args = args,
            },
            r);

    if (!ok) {
        qCDebug(LC) << "Bad command:" << command << args << "Error:" << r.errorMessage;
    }

    // XXX: OsUtil::setThreadIsBusy(false);

    return ok;
}

QString ControlManager::getServerName(bool isService)
{
    return QLatin1String(APP_BASE) + (isService ? "Svc" : OsUtil::userName()) + "Pipe";
}
