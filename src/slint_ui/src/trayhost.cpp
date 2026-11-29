#include "trayhost.h"

#include <windows.h>
#include <dwmapi.h>
#include <shellapi.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace {

constexpr UINT WM_TRAY_CALLBACK = WM_APP + 101;
constexpr UINT WM_TRAY_UPDATE_TIP = WM_APP + 102;
constexpr UINT IDI_ZEROWALL = 101;

constexpr UINT CMD_OPEN = 1001;
constexpr UINT CMD_TOGGLE_FILTER = 1002;
constexpr UINT CMD_MODE_ALLOW_ALL = 1010;
constexpr UINT CMD_MODE_BLOCK_ALL = 1011;
constexpr UINT CMD_MODE_ASK = 1012;
constexpr UINT CMD_MODE_AUTO_LEARN = 1013;
constexpr UINT CMD_QUIT = 1099;

HICON loadCrispIcon(int cx, int cy)
{
    HINSTANCE hInst = GetModuleHandleW(nullptr);
    return static_cast<HICON>(
            LoadImageW(hInst, MAKEINTRESOURCEW(IDI_ZEROWALL), IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR));
}

HICON loadCrispTrayIcon()
{
    return loadCrispIcon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));
}

struct StyleEnumParam
{
    DWORD pid = 0;
    bool darkMode = true;
};

BOOL CALLBACK styleWindowEnumProc(HWND hwnd, LPARAM lParam)
{
    auto *p = reinterpret_cast<StyleEnumParam *>(lParam);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != p->pid || !IsWindowVisible(hwnd)) {
        return TRUE;
    }

    // DWMWA_USE_IMMUTABLE_DARK_MODE = 20 (Win10 2004+ / Win11)
    BOOL dark = p->darkMode ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));

    HICON smallIcon = loadCrispIcon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));
    HICON bigIcon = loadCrispIcon(GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON));
    if (smallIcon) {
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(smallIcon));
    }
    if (bigIcon) {
        SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(bigIcon));
    }
    return TRUE;
}

} // namespace

TrayHost::TrayHost() = default;

TrayHost::~TrayHost()
{
    stop();
}

void TrayHost::start(Callbacks callbacks)
{
    if (m_thread.joinable()) {
        return;
    }
    m_callbacks = std::move(callbacks);
    m_thread = std::thread(&TrayHost::threadMain, this);
}

void TrayHost::stop()
{
    m_stopping.store(true);
    if (m_hwnd) {
        PostMessageW(static_cast<HWND>(m_hwnd), WM_CLOSE, 0, 0);
    }
    if (m_thread.joinable()) {
        m_thread.join();
    }
}

void TrayHost::updateStatus(bool connected, bool filterEnabled, int filterMode, int alertCount)
{
    m_connected.store(connected);
    m_filterEnabled.store(filterEnabled);
    m_filterMode.store(filterMode);
    m_alertCount.store(alertCount);

    if (m_hwnd) {
        PostMessageW(static_cast<HWND>(m_hwnd), WM_TRAY_UPDATE_TIP, 0, 0);
    }
}

void TrayHost::setChinese(bool zh)
{
    m_zh.store(zh);
    if (m_hwnd) {
        PostMessageW(static_cast<HWND>(m_hwnd), WM_TRAY_UPDATE_TIP, 0, 0);
    }
}

void TrayHost::showBalloon(const std::wstring &title, const std::wstring &text)
{
    if (!m_hwnd) {
        return;
    }
    NOTIFYICONDATAW nid = {};
    nid.cbSize = sizeof(nid);
    nid.hWnd = static_cast<HWND>(m_hwnd);
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_WARNING | NIIF_RESPECT_QUIET_TIME;
    wcsncpy_s(nid.szInfoTitle, title.c_str(), _TRUNCATE);
    wcsncpy_s(nid.szInfo, text.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void TrayHost::styleTopLevelWindow(bool darkMode)
{
    StyleEnumParam param;
    param.pid = GetCurrentProcessId();
    param.darkMode = darkMode;
    EnumWindows(styleWindowEnumProc, reinterpret_cast<LPARAM>(&param));
}

namespace {

HWND findOwnTopLevelWindow()
{
    struct FindParam
    {
        DWORD pid = 0;
        HWND found = nullptr;
    };
    FindParam p { GetCurrentProcessId(), nullptr };
    EnumWindows(
            [](HWND hwnd, LPARAM lParam) -> BOOL {
                auto *fp = reinterpret_cast<FindParam *>(lParam);
                DWORD pid = 0;
                GetWindowThreadProcessId(hwnd, &pid);
                if (pid != fp->pid || !IsWindowVisible(hwnd)) {
                    return TRUE;
                }
                wchar_t title[64] = {};
                if (GetWindowTextW(hwnd, title, 64) > 0 && wcsstr(title, L"ZeroWall") != nullptr) {
                    fp->found = hwnd;
                    return FALSE;
                }
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&p));
    return p.found;
}

} // namespace

bool TrayHost::getTopLevelWindowRect(int &x, int &y, int &w, int &h, bool &maximized)
{
    HWND hwnd = findOwnTopLevelWindow();
    if (!hwnd) {
        return false;
    }
    WINDOWPLACEMENT wp = {};
    wp.length = sizeof(wp);
    if (!GetWindowPlacement(hwnd, &wp)) {
        return false;
    }
    maximized = (wp.showCmd == SW_SHOWMAXIMIZED);
    const RECT &rc = wp.rcNormalPosition;
    x = rc.left;
    y = rc.top;
    w = rc.right - rc.left;
    h = rc.bottom - rc.top;
    return (w >= 640 && h >= 420);
}

void TrayHost::applyTopLevelWindowRect(int x, int y, int w, int h, bool maximized)
{
    if (w < 860 || h < 560) {
        return;
    }
    HWND hwnd = findOwnTopLevelWindow();
    if (!hwnd) {
        return;
    }
    RECT rc { x, y, x + w, y + h };
    if (MonitorFromRect(&rc, MONITOR_DEFAULTTONULL) != nullptr) {
        SetWindowPos(hwnd, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (maximized) {
        ShowWindow(hwnd, SW_MAXIMIZE);
    }
}

void TrayHost::addTrayIcon()
{
    if (!m_hwnd) {
        return;
    }
    NOTIFYICONDATAW nid = {};
    nid.cbSize = sizeof(nid);
    nid.hWnd = static_cast<HWND>(m_hwnd);
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_CALLBACK;
    nid.hIcon = static_cast<HICON>(m_icon);
    wcsncpy_s(nid.szTip, L"ZeroWall Smart Firewall", _TRUNCATE);
    Shell_NotifyIconW(NIM_ADD, &nid);

    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
}

void TrayHost::removeTrayIcon()
{
    if (!m_hwnd) {
        return;
    }
    NOTIFYICONDATAW nid = {};
    nid.cbSize = sizeof(nid);
    nid.hWnd = static_cast<HWND>(m_hwnd);
    nid.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &nid);
}

void TrayHost::showContextMenu()
{
    HMENU menu = CreatePopupMenu();
    if (!menu) {
        return;
    }

    const bool zh = m_zh.load();
    AppendMenuW(menu, MF_STRING, CMD_OPEN, zh ? L"打开 ZeroWall 主界面" : L"Open ZeroWall");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

    const bool enabled = m_filterEnabled.load();
    AppendMenuW(menu, MF_STRING | (enabled ? MF_CHECKED : 0), CMD_TOGGLE_FILTER,
            zh ? L"启用防火墙保护" : L"Firewall Protection Enabled");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

    const int mode = m_filterMode.load();
    AppendMenuW(menu, MF_STRING | (mode == 3 ? MF_CHECKED : 0), CMD_MODE_ALLOW_ALL,
            zh ? L"模式：默认放行（黑名单）" : L"Mode: Allow (if not blocked)");
    AppendMenuW(menu, MF_STRING | (mode == 2 ? MF_CHECKED : 0), CMD_MODE_BLOCK_ALL,
            zh ? L"模式：默认拦截（白名单）" : L"Mode: Block (if not allowed)");
    AppendMenuW(menu, MF_STRING | (mode == 1 ? MF_CHECKED : 0), CMD_MODE_ASK,
            zh ? L"模式：新程序弹窗询问" : L"Mode: Ask to Connect");
    AppendMenuW(menu, MF_STRING | (mode == 0 ? MF_CHECKED : 0), CMD_MODE_AUTO_LEARN,
            zh ? L"模式：自动学习放行" : L"Mode: Auto-Learn");

    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, CMD_QUIT, zh ? L"退出 ZeroWall 界面" : L"Quit ZeroWall UI");

    SetMenuDefaultItem(menu, CMD_OPEN, FALSE);

    POINT pt = {};
    GetCursorPos(&pt);
    HWND hwnd = static_cast<HWND>(m_hwnd);
    SetForegroundWindow(hwnd);
    UINT cmd = TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0,
            hwnd, nullptr);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);

    switch (cmd) {
    case CMD_OPEN:
        if (m_callbacks.onShowWindow) {
            m_callbacks.onShowWindow();
        }
        break;
    case CMD_TOGGLE_FILTER:
        if (m_callbacks.onToggleFilter) {
            m_callbacks.onToggleFilter(!enabled);
        }
        break;
    case CMD_MODE_ALLOW_ALL:
        if (m_callbacks.onSetFilterMode) {
            m_callbacks.onSetFilterMode(3);
        }
        break;
    case CMD_MODE_BLOCK_ALL:
        if (m_callbacks.onSetFilterMode) {
            m_callbacks.onSetFilterMode(2);
        }
        break;
    case CMD_MODE_ASK:
        if (m_callbacks.onSetFilterMode) {
            m_callbacks.onSetFilterMode(1);
        }
        break;
    case CMD_MODE_AUTO_LEARN:
        if (m_callbacks.onSetFilterMode) {
            m_callbacks.onSetFilterMode(0);
        }
        break;
    case CMD_QUIT:
        if (m_callbacks.onQuit) {
            m_callbacks.onQuit();
        }
        break;
    default:
        break;
    }
}

long long __stdcall TrayHost::wndProc(
        void *hwndPtr, unsigned int msg, unsigned long long wParam, long long lParam)
{
    HWND hwnd = static_cast<HWND>(hwndPtr);
    auto *self = reinterpret_cast<TrayHost *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    if (msg == WM_NCCREATE) {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (!self) {
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (msg == self->m_taskbarCreatedMsg && self->m_taskbarCreatedMsg != 0) {
        self->addTrayIcon();
        return 0;
    }

    switch (msg) {
    case WM_TRAY_CALLBACK: {
        const UINT ev = LOWORD(lParam);
        if (ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK || ev == NIN_SELECT) {
            if (self->m_callbacks.onShowWindow) {
                self->m_callbacks.onShowWindow();
            }
        } else if (ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU) {
            self->showContextMenu();
        }
        return 0;
    }
    case WM_TRAY_UPDATE_TIP: {
        NOTIFYICONDATAW nid = {};
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_TIP;

        const bool zh = self->m_zh.load();
        std::wstring tip = L"ZeroWall — ";
        if (!self->m_connected.load()) {
            tip += zh ? L"后台引擎未连接" : L"Service Disconnected";
        } else if (!self->m_filterEnabled.load()) {
            tip += zh ? L"防护已暂停" : L"Protection Paused";
        } else {
            tip += zh ? L"运行防护中" : L"Protected";
            const int alerts = self->m_alertCount.load();
            if (alerts > 0) {
                tip += zh ? (L" (" + std::to_wstring(alerts) + L" 条告警)")
                          : (L" (" + std::to_wstring(alerts) + L" alerts)");
            }
        }
        wcsncpy_s(nid.szTip, tip.c_str(), _TRUNCATE);
        Shell_NotifyIconW(NIM_MODIFY, &nid);
        return 0;
    }
    case WM_CLOSE:
        self->removeTrayIcon();
        DestroyWindow(hwnd);
        if (!self->m_stopping.load() && self->m_callbacks.onQuit) {
            self->m_callbacks.onQuit();
        }
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

void TrayHost::threadMain()
{
    HINSTANCE hInst = GetModuleHandleW(nullptr);
    constexpr wchar_t ClassName[] = L"ZeroWallTrayHostWindow";

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = reinterpret_cast<WNDPROC>(&TrayHost::wndProc);
    wc.hInstance = hInst;
    wc.lpszClassName = ClassName;
    RegisterClassExW(&wc);

    m_taskbarCreatedMsg = RegisterWindowMessageW(L"TaskbarCreated");
    m_icon = loadCrispTrayIcon();

    HWND hwnd = CreateWindowExW(
            0, ClassName, L"ZeroWallTray", 0, 0, 0, 0, 0, nullptr, nullptr, hInst, this);
    m_hwnd = hwnd;

    if (hwnd) {
        addTrayIcon();
        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    m_hwnd = nullptr;
    if (m_icon) {
        DestroyIcon(static_cast<HICON>(m_icon));
        m_icon = nullptr;
    }
    UnregisterClassW(ClassName, hInst);
}
