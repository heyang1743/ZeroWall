#include "wfpeventlistener.h"

#include <QLoggingCategory>

#include <cstring>

#include <common/common.h>

#include <ntsecapi.h>

namespace {

const QLoggingCategory LC("engine.telemetry.wfpevent");

// Audit subcategory GUIDs for Filtering Platform Packet Drop & Connection
inline constexpr GUID AuditSubcatPacketDrop = { 0x0cce9225, 0x69ae, 0x11d9,
    { 0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
inline constexpr GUID AuditSubcatConnection = { 0x0cce9226, 0x69ae, 0x11d9,
    { 0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };

bool enableSecurityPrivilege()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;

    LUID luid = {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_SECURITY_NAME, &luid)) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE
                && GetLastError() == ERROR_SUCCESS;
    }

    CloseHandle(token);
    return ok;
}

void enableWfpAuditing(HANDLE engine)
{
    FWP_VALUE0 enableVal = {};
    enableVal.type = FWP_UINT32;
    enableVal.uint32 = 1;
    FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &enableVal);

    FWP_VALUE0 keywords = {};
    keywords.type = FWP_UINT32;
    keywords.uint32 = FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST | FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST
            | FWPM_NET_EVENT_KEYWORD_CAPABILITY_DROP | FWPM_NET_EVENT_KEYWORD_CAPABILITY_ALLOW
            | FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW;
    FwpmEngineSetOption0(engine, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &keywords);

    if (!enableSecurityPrivilege()) {
        qCWarning(LC) << "Could not enable SeSecurityPrivilege for WFP auditing:" << GetLastError();
    }

    AUDIT_POLICY_INFORMATION policies[2] = {};
    policies[0].AuditSubCategoryGuid = AuditSubcatPacketDrop;
    policies[0].AuditingInformation = POLICY_AUDIT_EVENT_FAILURE;
    policies[1].AuditSubCategoryGuid = AuditSubcatConnection;
    policies[1].AuditingInformation = POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE;
    if (!AuditSetSystemPolicy(policies, 2)) {
        qCWarning(LC) << "AuditSetSystemPolicy failed:" << GetLastError();
    }
}

bool isLoopbackV4(quint32 ipHostOrder)
{
    return (ipHostOrder & 0xFF000000U) == 0x7F000000U;
}

bool isLoopbackV6(const ip6_addr_t &ip)
{
    for (int i = 0; i < 15; ++i) {
        if (ip.data[i] != 0)
            return false;
    }
    return ip.data[15] == 1;
}

void CALLBACK onWfpNetEventCallback(void *context, const FWPM_NET_EVENT5 *event)
{
    if (!context || !event)
        return;

    static_cast<WfpEventListener *>(context)->handleNetEvent(event);
}

} // namespace

WfpEventListener::WfpEventListener(QObject *parent) : QObject(parent)
{
    qRegisterMetaType<WfpNetEventData>("WfpNetEventData");
}

WfpEventListener::~WfpEventListener()
{
    stop();
}

bool WfpEventListener::start(void *wfpEngineHandle)
{
    if (m_subHandle)
        return true;
    if (!wfpEngineHandle)
        return false;

    HANDLE engine = static_cast<HANDLE>(wfpEngineHandle);
    enableWfpAuditing(engine);

    FWPM_NET_EVENT_ENUM_TEMPLATE0 tmpl = {};
    FWPM_NET_EVENT_SUBSCRIPTION0 sub = {};
    sub.enumTemplate = &tmpl;

    HANDLE subHandle = nullptr;
    const DWORD status = FwpmNetEventSubscribe4(
            engine, &sub, &onWfpNetEventCallback, this, &subHandle);
    if (status != ERROR_SUCCESS) {
        qCWarning(LC) << "FwpmNetEventSubscribe4 failed:" << Qt::hex << status;
        return false;
    }

    m_engineHandle = wfpEngineHandle;
    m_subHandle = subHandle;
    return true;
}

void WfpEventListener::stop()
{
    if (m_subHandle && m_engineHandle) {
        FwpmNetEventUnsubscribe0(
                static_cast<HANDLE>(m_engineHandle), static_cast<HANDLE>(m_subHandle));
    }
    m_subHandle = nullptr;
    m_engineHandle = nullptr;
}

void WfpEventListener::handleNetEvent(const void *rawEvent)
{
    const auto *ev = static_cast<const FWPM_NET_EVENT5 *>(rawEvent);

    WfpNetEventData data;
    if (ev->type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP && ev->classifyDrop) {
        data.isDrop = true;
        data.filterId = ev->classifyDrop->filterId;
        data.inbound = (ev->classifyDrop->msFwpDirection == FWP_DIRECTION_INBOUND);
    } else if (ev->type == FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW && ev->classifyAllow) {
        data.isDrop = false;
        data.filterId = ev->classifyAllow->filterId;
        data.inbound = (ev->classifyAllow->msFwpDirection == FWP_DIRECTION_INBOUND);
    } else {
        return;
    }

    const FWPM_NET_EVENT_HEADER3 &hdr = ev->header;
    data.ipProto = hdr.ipProtocol;
    data.localPort = hdr.localPort;
    data.remotePort = hdr.remotePort;

    if (hdr.ipVersion == FWP_IP_VERSION_V4) {
        data.isIPv6 = false;
        data.localIp.v4 = hdr.localAddrV4;
        data.remoteIp.v4 = hdr.remoteAddrV4;
        data.isLoopback = isLoopbackV4(data.remoteIp.v4) || isLoopbackV4(data.localIp.v4);
    } else if (hdr.ipVersion == FWP_IP_VERSION_V6) {
        data.isIPv6 = true;
        std::memcpy(data.localIp.v6.data, hdr.localAddrV6.byteArray16, 16);
        std::memcpy(data.remoteIp.v6.data, hdr.remoteAddrV6.byteArray16, 16);
        data.isLoopback = isLoopbackV6(data.remoteIp.v6) || isLoopbackV6(data.localIp.v6);
    } else {
        return;
    }

    if ((hdr.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) != 0 && hdr.appId.data
            && hdr.appId.size >= sizeof(wchar_t)) {
        const auto *wstr = reinterpret_cast<const wchar_t *>(hdr.appId.data);
        const size_t maxChars = hdr.appId.size / sizeof(wchar_t);
        const size_t len = wcsnlen(wstr, maxChars);
        data.kernelAppPath = QString::fromWCharArray(wstr, qsizetype(len));
    }

    emit netEventReceived(data);
}
