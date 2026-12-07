#pragma once

#include <functional>
#include <string>

// Platform-neutral desktop system tray contract.
// Windows: Win32 Shell_NotifyIconW DPI-aware tray host (TrayHost).
// Future macOS: NSStatusItem / NSMenu.
// Future Linux: StatusNotifierItem over D-Bus.
class ITrayHost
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

    virtual ~ITrayHost() = default;

    virtual const char *backendName() const = 0;

    virtual void start(Callbacks callbacks) = 0;
    virtual void stop() = 0;

    virtual void updateStatus(bool connected, bool filterEnabled, int filterMode, int alertCount,
            int blockTraffic = 0, int networkProfile = 0) = 0;
    virtual void setChinese(bool zh) = 0;
    virtual void showBalloon(const std::wstring &title, const std::wstring &text) = 0;
};
