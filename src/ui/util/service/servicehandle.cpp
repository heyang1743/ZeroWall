#include "servicehandle.h"

#include <QThread>

#define WIN32_LEAN_AND_MEAN
#include <qt_windows.h>

#include "service_types.h"
#include "servicemanageriface.h"

ServiceHandle::ServiceHandle(
        const wchar_t *serviceName, quint32 managerAccess, quint32 serviceAccess)
{
    openService(serviceName, managerAccess, serviceAccess);
}

ServiceHandle::~ServiceHandle()
{
    closeService();
}

bool ServiceHandle::queryIsRunning()
{
    return queryState() == SERVICE_RUNNING;
}

bool ServiceHandle::queryIsStopped()
{
    return queryState() == SERVICE_STOPPED;
}

bool ServiceHandle::startService()
{
    return StartServiceW(SC_HANDLE(m_serviceHandle), 0, nullptr);
}

bool ServiceHandle::ensureServiceStarted()
{
    return startService() || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
}

bool ServiceHandle::stopService(ServiceControlCode controlCode)
{
    SERVICE_STATUS status;
    return ControlService(SC_HANDLE(m_serviceHandle), controlCode, &status);
}

bool ServiceHandle::stopServiceWait(ServiceControlCode controlCode)
{
    if (queryIsStopped())
        return true;

    stopService(controlCode);

    // Wait up to 5 seconds for clean WFP/ETW/QoS teardown & SQLite flush
    for (int i = 0; i < 50; ++i) {
        if (queryIsStopped())
            return true;

        QThread::msleep(100);
    }

    return queryIsStopped();
}

bool ServiceHandle::changeServiceConfig(quint32 serviceType, const wchar_t *binaryPath)
{
    return ChangeServiceConfigW(SC_HANDLE(m_serviceHandle), serviceType, SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE, binaryPath, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
}

bool ServiceHandle::createService(const CreateServiceArg &csa)
{
    const DWORD startType = csa.manualStart ? SERVICE_DEMAND_START : SERVICE_AUTO_START;
    m_serviceHandle = CreateServiceW(SC_HANDLE(m_managerHandle), csa.serviceName,
            csa.serviceDisplay, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, startType,
            SERVICE_ERROR_NORMAL, csa.command, csa.serviceGroup, nullptr, csa.dependencies, nullptr,
            nullptr);

    if (!isServiceOpened())
        return false;

    SERVICE_DESCRIPTION sd = { (LPWSTR) csa.serviceDescription };
    ChangeServiceConfig2(SC_HANDLE(m_serviceHandle), SERVICE_CONFIG_DESCRIPTION, &sd);

    // Assign dedicated per-service SID (NT SERVICE\ZeroWallSvc) for fine-grained WFP/ACL isolation
    SERVICE_SID_INFO sidInfo = {};
    sidInfo.dwServiceSidType = SERVICE_SID_TYPE_UNRESTRICTED;
    ChangeServiceConfig2(SC_HANDLE(m_serviceHandle), SERVICE_CONFIG_SERVICE_SID_INFO, &sidInfo);

    return true;
}

bool ServiceHandle::deleteService()
{
    return DeleteService(SC_HANDLE(m_serviceHandle));
}

bool ServiceHandle::setupServiceRestartConfig()
{
    constexpr int actionsCount = 3;

    SC_ACTION actions[actionsCount];
    actions[0].Type = SC_ACTION_RESTART;
    actions[0].Delay = 1000;
    actions[1].Type = SC_ACTION_RESTART;
    actions[1].Delay = 3000;
    actions[2].Type = SC_ACTION_RESTART;
    actions[2].Delay = 5000;

    SERVICE_FAILURE_ACTIONS sfa;
    sfa.dwResetPeriod = 86400; // reset failure counter after 24h
    sfa.lpCommand = nullptr;
    sfa.lpRebootMsg = nullptr;
    sfa.cActions = actionsCount;
    sfa.lpsaActions = actions;

    return ChangeServiceConfig2(SC_HANDLE(m_serviceHandle), SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);
}

quint32 ServiceHandle::queryState()
{
    SERVICE_STATUS status;
    if (QueryServiceStatus(SC_HANDLE(m_serviceHandle), &status)) {
        return status.dwCurrentState;
    }
    return 0;
}

void ServiceHandle::openService(
        const wchar_t *serviceName, quint32 managerAccess, quint32 serviceAccess)
{
    m_managerHandle = OpenSCManagerW(nullptr, nullptr, managerAccess);
    if (!m_managerHandle)
        return;

    if (serviceAccess != 0) {
        m_serviceHandle = OpenServiceW(SC_HANDLE(m_managerHandle), serviceName, serviceAccess);
    }
}

void ServiceHandle::closeService()
{
    if (m_serviceHandle) {
        CloseServiceHandle(SC_HANDLE(m_serviceHandle));
    }
    if (m_managerHandle) {
        CloseServiceHandle(SC_HANDLE(m_managerHandle));
    }
}
