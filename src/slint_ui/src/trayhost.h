#pragma once

#include <atomic>
#include <functional>
#include <string>
#include <thread>

// Native Win32 system tray host (Shell_NotifyIconW) running on its own ultra-lightweight
// hidden message window thread. Loads the full-bleed ZeroWall.ico at exact system tray DPI
// so the tray icon is crisp and full-sized on 100%-250% displays.
class TrayHost
{
public:
    struct Callbacks
    {
        std::function<void()> onShowWindow;
        std::function<void(bool enabled)> onToggleFilter;
        std::function<void(int mode)> onSetFilterMode;
        std::function<void()> onPause15Min;
        std::function<void(bool lockAll)> onToggleLockdown;
        std::function<void(const std::string &profile)> onSetNetworkProfile;
        std::function<void()> onQuit;
    };

    TrayHost();
    ~TrayHost();

    TrayHost(const TrayHost &) = delete;
    TrayHost &operator=(const TrayHost &) = delete;

    void start(Callbacks callbacks);
    void stop();

    void updateStatus(bool connected, bool filterEnabled, int filterMode, int alertCount,
            int blockTraffic = 0, int networkProfile = 0);
    void setChinese(bool zh);
    void showBalloon(const std::wstring &title, const std::wstring &text);

    // Utility to apply Win11 Dark/Light titlebar, rounded corners & icon to any visible ZeroWall top-level HWND.
    static void styleTopLevelWindow(bool darkMode, bool maximized = false);

    // Save/restore top-level ZeroWall window geometry safely across monitor changes.
    static bool getTopLevelWindowRect(int &x, int &y, int &w, int &h, bool &maximized);
    static void applyTopLevelWindowRect(int x, int y, int w, int h, bool maximized);

    // Frameless window native Win32 subclass (WM_NCHITTEST drag/resize/Aero Snap + WM_GETMINMAXINFO).
    static void installFramelessSubclass(std::function<void(bool maximized)> onMaximizedChanged);
    static void setFramelessLayoutMetrics(int sidebarWidthLogical, bool modalOpen);
    static void minimizeTopLevelWindow();
    static bool toggleMaximizeTopLevelWindow(bool currentlyMaximized);
    static bool isTopLevelWindowMaximized();

private:
    void threadMain();
    void addTrayIcon();
    void removeTrayIcon();
    void showContextMenu();

    static long long __stdcall wndProc(void *hwnd, unsigned int msg, unsigned long long wParam,
            long long lParam);

    Callbacks m_callbacks;
    std::atomic<bool> m_connected { false };
    std::atomic<bool> m_filterEnabled { true };
    std::atomic<bool> m_stopping { false };
    std::atomic<bool> m_zh { true };
    std::atomic<int> m_filterMode { 3 };
    std::atomic<int> m_alertCount { 0 };
    std::atomic<int> m_blockTraffic { 0 };
    std::atomic<int> m_networkProfile { 0 }; // 0=home, 1=work, 2=public

    void *m_hwnd = nullptr; // HWND
    void *m_icon = nullptr; // HICON
    unsigned int m_taskbarCreatedMsg = 0;
    std::thread m_thread;
};
