#include <windows.h>
#include <commdlg.h>
#include <psapi.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "app.h"
#include "apiclient.h"
#include "minijson.h"
#include "trafficchart.h"
#include "trayhost.h"
#include <common/processhardening.h>

using ZeroWallChart::RawTrafficSample;

namespace {

constexpr size_t TrafficHistorySize = 60;

void debugLog(const char *msg)
{
    static FILE *f = []() -> FILE * {
        wchar_t path[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"ZEROWALL_UI_LOG", path, MAX_PATH) > 0) {
            FILE *fp = nullptr;
            _wfopen_s(&fp, path, L"a");
            return fp;
        }
        return nullptr;
    }();
    if (f) {
        std::fprintf(f, "%s\n", msg);
        std::fflush(f);
    }
}

std::string formatBytesRate(int64_t bytesPerSec)
{
    double v = static_cast<double>(std::max<int64_t>(0, bytesPerSec));
    const char *units[] = { "B/s", "KB/s", "MB/s", "GB/s" };
    int idx = 0;
    while (v >= 1024.0 && idx < 3) {
        v /= 1024.0;
        ++idx;
    }
    char buf[48];
    if (idx == 0) {
        std::snprintf(buf, sizeof(buf), "%.0f %s", v, units[idx]);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", v, units[idx]);
    }
    return buf;
}

std::string formatBytesTotal(int64_t bytes)
{
    double v = static_cast<double>(std::max<int64_t>(0, bytes));
    const char *units[] = { "B", "KB", "MB", "GB", "TB" };
    int idx = 0;
    while (v >= 1024.0 && idx < 4) {
        v /= 1024.0;
        ++idx;
    }
    char buf[48];
    if (idx == 0) {
        std::snprintf(buf, sizeof(buf), "%.0f %s", v, units[idx]);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", v, units[idx]);
    }
    return buf;
}

std::string sanitizeSingleLineText(const std::string &raw, size_t maxBytes = 1024)
{
    if (raw.empty()) {
        return {};
    }
    std::string out;
    out.reserve(std::min(raw.size(), maxBytes + 4));
    bool prevSpace = true; // trims leading whitespace automatically
    bool truncated = false;
    for (size_t i = 0; i < raw.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(raw[i]);
        if (ch < 0x20 || ch == 0x7F) {
            if (!prevSpace) {
                if (out.size() >= maxBytes) {
                    truncated = true;
                    break;
                }
                out.push_back(' ');
                prevSpace = true;
            }
            continue;
        }
        if (ch == ' ') {
            if (!prevSpace) {
                if (out.size() >= maxBytes) {
                    truncated = true;
                    break;
                }
                out.push_back(' ');
                prevSpace = true;
            }
            continue;
        }
        // Check UTF-8 sequence length so we never split a multi-byte character
        size_t seqLen = 1;
        if ((ch & 0xE0) == 0xC0) {
            seqLen = 2;
        } else if ((ch & 0xF0) == 0xE0) {
            seqLen = 3;
        } else if ((ch & 0xF8) == 0xF0) {
            seqLen = 4;
        }
        if (i + seqLen > raw.size()) {
            seqLen = raw.size() - i;
        }
        if (out.size() + seqLen > maxBytes) {
            truncated = true;
            break;
        }
        out.append(raw, i, seqLen);
        i += seqLen - 1;
        prevSpace = false;
    }
    while (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    if (truncated) {
        out.append("...");
    }
    return out;
}

std::wstring utf8ToWide(const std::string &s)
{
    if (s.empty()) {
        return {};
    }
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(std::max(0, len)), L'\0');
    if (len > 0) {
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len);
    }
    return out;
}

std::string wideToUtf8(const std::wstring &w)
{
    if (w.empty()) {
        return {};
    }
    int len = WideCharToMultiByte(
            CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(std::max(0, len)), '\0');
    if (len > 0) {
        WideCharToMultiByte(
                CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    }
    return out;
}

bool detectSystemChinese()
{
    return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE;
}

std::wstring uiPrefsPath(bool portable)
{
    if (portable) {
        wchar_t exePath[MAX_PATH] = {};
        if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) > 0) {
            std::wstring dir(exePath);
            const size_t pos = dir.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                dir.resize(pos);
            }
            const std::wstring dataDir = dir + L"\\Data";
            CreateDirectoryW(dataDir.c_str(), nullptr);
            return dataDir + L"\\ui.ini";
        }
    }

    wchar_t localApp[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, MAX_PATH) > 0) {
        const std::wstring dir = std::wstring(localApp) + L"\\ZeroWall";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir + L"\\ui.ini";
    }
    return {};
}

void loadUiPrefs(bool portable, bool &darkMode, bool &zh, bool &reducedMotion, int &chartMode)
{
    darkMode = true;
    zh = detectSystemChinese();
    reducedMotion = false;
    chartMode = 0;

    const std::wstring path = uiPrefsPath(portable);
    if (path.empty()) {
        return;
    }
    const int d = GetPrivateProfileIntW(L"UI", L"DarkMode", -1, path.c_str());
    if (d == 0 || d == 1) {
        darkMode = (d == 1);
    }
    const int lang = GetPrivateProfileIntW(L"UI", L"Chinese", -1, path.c_str());
    if (lang == 0 || lang == 1) {
        zh = (lang == 1);
    }
    const int rm = GetPrivateProfileIntW(L"UI", L"ReducedMotion", 0, path.c_str());
    reducedMotion = (rm == 1);
    const int cm = GetPrivateProfileIntW(L"UI", L"ChartMode", 0, path.c_str());
    chartMode = (cm == 1) ? 1 : 0;
}

void saveUiPrefs(bool portable, bool darkMode, bool zh, bool reducedMotion, int chartMode)
{
    const std::wstring path = uiPrefsPath(portable);
    if (path.empty()) {
        return;
    }
    WritePrivateProfileStringW(L"UI", L"DarkMode", darkMode ? L"1" : L"0", path.c_str());
    WritePrivateProfileStringW(L"UI", L"Chinese", zh ? L"1" : L"0", path.c_str());
    WritePrivateProfileStringW(
            L"UI", L"ReducedMotion", reducedMotion ? L"1" : L"0", path.c_str());
    WritePrivateProfileStringW(
            L"UI", L"ChartMode", chartMode == 1 ? L"1" : L"0", path.c_str());
}

struct WindowGeometry
{
    bool valid = false;
    int x = 0;
    int y = 0;
    int w = 1166;
    int h = 720;
    bool maximized = false;
    bool sidebarCollapsed = false;
};

WindowGeometry loadWindowGeometry(bool portable)
{
    WindowGeometry g;
    const std::wstring path = uiPrefsPath(portable);
    if (path.empty()) {
        return g;
    }
    g.sidebarCollapsed = GetPrivateProfileIntW(L"Window", L"SidebarCollapsed", 0, path.c_str()) == 1;
    const int w = GetPrivateProfileIntW(L"Window", L"Width", 0, path.c_str());
    const int h = GetPrivateProfileIntW(L"Window", L"Height", 0, path.c_str());
    if (w >= 906 && h >= 560) {
        g.valid = true;
        g.x = GetPrivateProfileIntW(L"Window", L"X", 120, path.c_str());
        g.y = GetPrivateProfileIntW(L"Window", L"Y", 80, path.c_str());
        g.w = w;
        g.h = h;
        g.maximized = GetPrivateProfileIntW(L"Window", L"Maximized", 0, path.c_str()) == 1;
    }
    return g;
}

void saveWindowGeometry(bool portable, const WindowGeometry &g)
{
    const std::wstring path = uiPrefsPath(portable);
    if (path.empty()) {
        return;
    }
    WritePrivateProfileStringW(L"Window", L"SidebarCollapsed",
            g.sidebarCollapsed ? L"1" : L"0", path.c_str());
    if (g.valid) {
        WritePrivateProfileStringW(L"Window", L"X", std::to_wstring(g.x).c_str(), path.c_str());
        WritePrivateProfileStringW(L"Window", L"Y", std::to_wstring(g.y).c_str(), path.c_str());
        WritePrivateProfileStringW(L"Window", L"Width", std::to_wstring(g.w).c_str(), path.c_str());
        WritePrivateProfileStringW(L"Window", L"Height", std::to_wstring(g.h).c_str(), path.c_str());
        WritePrivateProfileStringW(
                L"Window", L"Maximized", g.maximized ? L"1" : L"0", path.c_str());
    }
}

std::string toLowerAscii(std::string s)
{
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return s;
}

bool containsIcase(const std::string &haystack, const std::string &needleLower)
{
    if (needleLower.empty()) {
        return true;
    }
    return toLowerAscii(haystack).find(needleLower) != std::string::npos;
}

bool copyToClipboardUtf8(const std::string &text)
{
    if (text.empty()) {
        return false;
    }
    const std::wstring wide = utf8ToWide(text);
    const size_t bytes = (wide.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) {
        return false;
    }
    void *dst = GlobalLock(mem);
    if (!dst) {
        GlobalFree(mem);
        return false;
    }
    std::memcpy(dst, wide.c_str(), bytes);
    GlobalUnlock(mem);

    if (!OpenClipboard(nullptr)) {
        GlobalFree(mem);
        return false;
    }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, mem)) {
        CloseClipboard();
        GlobalFree(mem);
        return false;
    }
    CloseClipboard();
    return true;
}

void openDataFolder(bool portable)
{
    std::wstring dir;
    if (portable) {
        wchar_t exePath[MAX_PATH] = {};
        if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) > 0) {
            dir = exePath;
            const size_t pos = dir.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                dir.resize(pos);
            }
            dir += L"\\Data";
            CreateDirectoryW(dir.c_str(), nullptr);
        }
    } else {
        wchar_t progData[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"PROGRAMDATA", progData, MAX_PATH) > 0) {
            std::wstring candidate = std::wstring(progData) + L"\\ZeroWall";
            if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
                dir = candidate;
            }
        }
        if (dir.empty()) {
            wchar_t localApp[MAX_PATH] = {};
            if (GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, MAX_PATH) > 0) {
                dir = std::wstring(localApp) + L"\\ZeroWall";
                CreateDirectoryW(dir.c_str(), nullptr);
            }
        }
    }
    if (!dir.empty()) {
        ShellExecuteW(nullptr, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

std::wstring browseSaveCsv(bool zh)
{
    wchar_t fileBuf[MAX_PATH * 4] = L"ZeroWall-Connections.csv";
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = FindWindowW(nullptr, L"ZeroWall — Smart Firewall");
    ofn.lpstrFilter = zh ? L"CSV 表格文件 (*.csv)\0*.csv\0所有文件 (*.*)\0*.*\0"
                         : L"CSV Files (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = static_cast<DWORD>(std::size(fileBuf));
    ofn.lpstrDefExt = L"csv";
    ofn.lpstrTitle = zh ? L"导出连接历史日志为 CSV" : L"Export Connection History to CSV";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetSaveFileNameW(&ofn)) {
        return fileBuf;
    }
    return {};
}

std::string csvEscape(const std::string &field)
{
    // Defeat Excel / WPS CSV Formula Injection (DDE / formula execution) by prefixing a
    // leading single quote when the first non-empty character is a spreadsheet formula trigger.
    std::string safe = field;
    if (!safe.empty()) {
        const char first = safe.front();
        if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t'
                || first == '\r') {
            safe.insert(safe.begin(), '\'');
        }
    }
    std::string out = "\"";
    for (char c : safe) {
        if (c == '"') {
            out += "\"\"";
        } else if (c == '\r' || c == '\n') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    out.push_back('"');
    return out;
}

std::string browseForExe(bool zh)
{
    wchar_t fileBuf[MAX_PATH * 4] = {};
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = FindWindowW(nullptr, L"ZeroWall — Smart Firewall");
    ofn.lpstrFilter = zh ? L"应用程序 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0"
                         : L"Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = static_cast<DWORD>(std::size(fileBuf));
    ofn.lpstrTitle = zh ? L"选择要添加规则的程序" : L"Select Program Executable";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if (GetOpenFileNameW(&ofn)) {
        return wideToUtf8(fileBuf);
    }
    return {};
}

std::wstring browseSaveJsonBackup(bool zh)
{
    wchar_t fileBuf[MAX_PATH * 4] = L"ZeroWall-backup.json";
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = FindWindowW(nullptr, L"ZeroWall — Smart Firewall");
    ofn.lpstrFilter = zh ? L"ZeroWall 配置备份 (*.json)\0*.json\0所有文件 (*.*)\0*.*\0"
                         : L"ZeroWall Backup (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = static_cast<DWORD>(std::size(fileBuf));
    ofn.lpstrDefExt = L"json";
    ofn.lpstrTitle = zh ? L"导出 ZeroWall 配置备份" : L"Export ZeroWall Configuration Backup";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetSaveFileNameW(&ofn)) {
        return fileBuf;
    }
    return {};
}

std::wstring browseOpenJsonBackup(bool zh)
{
    wchar_t fileBuf[MAX_PATH * 4] = {};
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = FindWindowW(nullptr, L"ZeroWall — Smart Firewall");
    ofn.lpstrFilter = zh ? L"ZeroWall 配置备份 (*.json)\0*.json\0所有文件 (*.*)\0*.*\0"
                         : L"ZeroWall Backup (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = static_cast<DWORD>(std::size(fileBuf));
    ofn.lpstrTitle = zh ? L"选择 ZeroWall 配置备份文件" : L"Select ZeroWall Backup File";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn)) {
        return fileBuf;
    }
    return {};
}

void openExternalHttpsUrl(const std::string &url)
{
    if (url.rfind("https://", 0) != 0 || url.size() <= 8 || url.size() > 2048) {
        return;
    }
    // Reject control chars, whitespace, quotes, and shell metacharacters
    for (unsigned char c : url) {
        if (c <= 0x20 || c >= 0x7F || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>') {
            return;
        }
    }
    const std::wstring wurl = utf8ToWide(url);
    ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

std::string sanitizeHexToken(const std::string &in)
{
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (std::isxdigit(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    return out;
}

std::string sanitizeIpToken(const std::string &in)
{
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (std::isxdigit(c) || c == '.' || c == ':') {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

struct PresetCategoryCache
{
    std::string id;
    std::string name;
    std::string description;
    bool selected = false;
    minijson::Array entries;
};

struct CachedActivityProc
{
    ActivityProcItem item;
    int64_t inSpeed = 0;
    int64_t outSpeed = 0;
    int64_t totalBytes = 0;
    int flowCount = 0;
};

class ZeroWallAppController
{
public:
    ZeroWallAppController()
    {
        m_trafficRaw.resize(TrafficHistorySize, RawTrafficSample { 0, 0 });
    }

    ~ZeroWallAppController()
    {
        m_tray.stop();
        m_api.stop();
    }

    void start(bool startMinimized)
    {
        m_isPortable = ApiClient::isPortableMode();
        loadUiPrefs(m_isPortable, m_darkMode, m_zh, m_reducedMotion, m_chartMode);
        m_winGeom = loadWindowGeometry(m_isPortable);
        m_tray.setChinese(m_zh);

        // Only auto-start ZeroWallSvc in installed mode (never register/start a service in portable mode)
        if (!m_isPortable && !ApiClient::isServiceRunning() && ApiClient::isServiceInstalled()) {
            std::thread([] { ApiClient::requestStartService(); }).detach();
        }

        m_api.setConnectionCallback([this](bool connected) {
            slint::invoke_from_event_loop([this, connected] { onConnectionChanged(connected); });
        });

        m_api.setEventCallback([this](const std::string &event, const minijson::Value &data) {
            slint::invoke_from_event_loop([this, event, data] { onBackendEvent(event, data); });
        });

        TrayHost::Callbacks cbs;
        cbs.onShowWindow = [this] {
            slint::invoke_from_event_loop([this] { showMainWindow(); });
        };
        cbs.onToggleFilter = [this](bool enabled) {
            minijson::Value p = minijson::Value::object();
            p.set("enabled", enabled);
            m_api.callAsync("filter.setEnabled", p,
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] { applyStatus(res); });
                        }
                    });
        };
        cbs.onSetFilterMode = [this](int mode) {
            minijson::Value p = minijson::Value::object();
            p.set("mode", mode);
            m_api.callAsync("filter.setMode", p,
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] { applyStatus(res); });
                        }
                    });
        };
        cbs.onPause15Min = [this] {
            minijson::Value p = minijson::Value::object();
            p.set("minutes", 15);
            m_api.callAsync("filter.pause", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyStatus(res);
                                showToast(tr("已暂停防护 15 分钟（到期自动恢复）",
                                                  "Protection paused for 15 minutes"),
                                        "warning");
                            } else {
                                showToast(tr("暂停失败: ", "Pause failed: ") + err, "danger");
                            }
                        });
                    });
        };
        cbs.onToggleLockdown = [this](bool lockAll) {
            minijson::Value p = minijson::Value::object();
            p.set("blockTraffic", lockAll ? 4 : 0);
            m_api.callAsync("filter.setBlockTraffic", p,
                    [this, lockAll](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, lockAll, res, err] {
                            if (ok) {
                                applyStatus(res);
                                showToast(lockAll
                                                ? tr("已开启紧急断网锁定", "Emergency Lockdown enabled")
                                                : tr("已解除紧急锁定", "Emergency Lockdown disabled"),
                                        lockAll ? "danger" : "success");
                            } else {
                                showToast(tr("操作失败: ", "Failed: ") + err, "danger");
                            }
                        });
                    });
        };
        cbs.onSetNetworkProfile = [this](const std::string &profile) {
            minijson::Value p = minijson::Value::object();
            p.set("profile", profile);
            m_api.callAsync("network.setProfile", p,
                    [this, profile](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, profile, res, err] {
                            if (ok) {
                                applyNetworkStatus(res);
                                refreshStatus();
                                showToast(profile == "public"
                                                ? tr("已切换为「公共网络」强化防护",
                                                          "Switched to Public hardened profile")
                                                : profile == "work"
                                                ? tr("已切换为「工作专用网络」",
                                                          "Switched to Work private profile")
                                                : tr("已切换为「家庭信任网络」",
                                                          "Switched to Home trusted profile"),
                                        profile == "public" ? "warning" : "success");
                            } else {
                                showToast(tr("切换网络情景失败: ", "Failed to switch profile: ")
                                                + err,
                                        "danger");
                            }
                        });
                    });
        };
        cbs.onQuit = [this] {
            slint::invoke_from_event_loop([this] {
                if (m_quitting) {
                    return;
                }
                m_quitting = true;
                if (m_connected && m_isHeadless) {
                    m_api.callAsync("backend.shutdown", minijson::Value::object(), nullptr);
                }
                releaseWindow();
                slint::quit_event_loop();
            });
        };

        m_tray.start(std::move(cbs));
        m_api.start();

        if (!startMinimized) {
            showMainWindow();
        }
    }

    void showMainWindow()
    {
        debugLog("showMainWindow: enter");
        const bool newlyCreated = !m_window.has_value();
        if (newlyCreated) {
            createWindow();
        }
        if (auto *w = win()) {
            debugLog("showMainWindow: calling w->show()");
            w->set_sidebar_collapsed(m_winGeom.sidebarCollapsed);
            w->set_chart_mode(m_chartMode);
            w->show();
            debugLog("showMainWindow: after w->show()");
            syncWindowWithCachedState();
            auto attachNativeFrame = [this, newlyCreated]() {
                TrayHost::installFramelessSubclass([this](bool maximized) {
                    slint::invoke_from_event_loop([this, maximized] {
                        if (auto *cur = win()) {
                            cur->set_is_maximized(maximized);
                        }
                    });
                });
                TrayHost::setFramelessLayoutMetrics(m_winGeom.sidebarCollapsed ? 64 : 232, false);
                if (newlyCreated && m_winGeom.valid) {
                    TrayHost::applyTopLevelWindowRect(m_winGeom.x, m_winGeom.y, m_winGeom.w,
                            m_winGeom.h, m_winGeom.maximized);
                }
                const bool maxd = TrayHost::isTopLevelWindowMaximized();
                if (auto *cur = win()) {
                    cur->set_is_maximized(maxd);
                }
                TrayHost::styleTopLevelWindow(m_darkMode, maxd);
            };
            attachNativeFrame();
            // Also re-run on first event-loop tick in case winit creates/shows HWND lazily inside run_event_loop()
            slint::Timer::single_shot(std::chrono::milliseconds(30), [this, attachNativeFrame] {
                if (win()) {
                    attachNativeFrame();
                }
            });
            refreshAllForActivePage();
            debugLog("showMainWindow: done");
        }
    }

    void releaseWindow()
    {
        if (auto *w = win()) {
            m_winGeom.sidebarCollapsed = w->get_sidebar_collapsed();
            int x = 0, y = 0, ww = 0, hh = 0;
            bool maxd = false;
            if (TrayHost::getTopLevelWindowRect(x, y, ww, hh, maxd)) {
                m_winGeom.valid = true;
                m_winGeom.x = x;
                m_winGeom.y = y;
                m_winGeom.w = ww;
                m_winGeom.h = hh;
                m_winGeom.maximized = maxd;
            }
            saveWindowGeometry(m_isPortable, m_winGeom);

            w->hide();
            m_window.reset();
            m_trafficModel.reset();
            m_trafficBarsModel.reset();
            SetProcessWorkingSetSize(GetCurrentProcess(), static_cast<SIZE_T>(-1),
                    static_cast<SIZE_T>(-1));
        }
    }

private:
    AppWindow *win()
    {
        return m_window ? m_window->operator->() : nullptr;
    }

    std::string tr(const char *zh, const char *en) const
    {
        return m_zh ? std::string(zh) : std::string(en);
    }

    void createWindow()
    {
        m_window.emplace(AppWindow::create());
        auto *w = win();

        w->global<Theme>().set_dark_mode(m_darkMode);
        w->global<Theme>().set_reduced_motion(m_reducedMotion);
        w->global<I18n>().set_zh(m_zh);

        // Close button hides to tray and destroys the Slint window to keep tray RAM < 5 MB
        w->window().on_close_requested([this]() {
            if (!m_quitting) {
                slint::invoke_from_event_loop([this] { releaseWindow(); });
            }
            return slint::CloseRequestResponse::HideWindow;
        });

        // Frameless window native Win32 operations (drag & 8-way resize handled natively in WM_NCHITTEST)
        w->on_window_minimize([]() { TrayHost::minimizeTopLevelWindow(); });

        w->on_window_toggle_maximize([this]() {
            if (auto *cur = win()) {
                const bool nowMax = TrayHost::toggleMaximizeTopLevelWindow(cur->get_is_maximized());
                cur->set_is_maximized(nowMax);
            }
        });

        w->on_window_close_to_tray([this]() {
            if (!m_quitting) {
                releaseWindow();
            }
        });

        w->on_sidebar_toggled([](bool collapsed) {
            TrayHost::setFramelessLayoutMetrics(collapsed ? 64 : 232, false);
        });

        w->on_page_selected([this](int page) {
            const bool changed = (page != m_activePage);
            m_activePage = page;
            if (changed && !m_reducedMotion) {
                if (auto *cur = win()) {
                    cur->set_page_opacity(0.35f);
                    slint::Timer::single_shot(std::chrono::milliseconds(16), [this] {
                        if (auto *cur2 = win()) {
                            cur2->set_page_opacity(1.0f);
                        }
                    });
                }
            }
            if (m_activePage == 0) {
                pushTrafficHistoryToWindow(/*snapScale=*/true);
            }
            refreshAllForActivePage();
        });

        w->on_chart_mode_changed([this](int mode) {
            m_chartMode = (mode == 1) ? 1 : 0;
            saveUiPrefs(m_isPortable, m_darkMode, m_zh, m_reducedMotion, m_chartMode);
            pushTrafficHistoryToWindow(/*snapScale=*/true);
        });

        w->on_chart_series_changed([this](bool showDownload, bool showUpload) {
            if (!showDownload && !showUpload) {
                showDownload = true;
                showUpload = true;
            }
            m_chartShowDownload = showDownload;
            m_chartShowUpload = showUpload;
            pushTrafficHistoryToWindow(/*snapScale=*/true);
        });

        w->on_reduced_motion_changed([this](bool rm) {
            m_reducedMotion = rm;
            saveUiPrefs(m_isPortable, m_darkMode, m_zh, m_reducedMotion, m_chartMode);
            showToast(rm ? tr("已开启减弱动态效果", "Reduced Motion enabled")
                         : tr("已恢复完整界面动效", "UI animations enabled"),
                    "info");
        });

        w->on_refresh_current_page([this]() {
            refreshAllForActivePage();
            showToast(tr("已刷新当前页面数据", "Refreshed current view"), "info");
        });

        w->on_copy_text([this](slint::SharedString text) {
            if (copyToClipboardUtf8(std::string(text))) {
                showToast(tr("已复制到剪贴板", "Copied to clipboard"), "success");
            }
        });

        w->on_open_data_folder([this]() { openDataFolder(m_isPortable); });

        w->on_set_filter_enabled([this](bool enabled) {
            minijson::Value p = minijson::Value::object();
            p.set("enabled", enabled);
            m_api.callAsync("filter.setEnabled", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyStatus(res);
                            } else {
                                showToast("Error: " + err);
                            }
                        });
                    });
        });

        w->on_set_filter_mode([this](int mode) {
            minijson::Value p = minijson::Value::object();
            p.set("mode", mode);
            m_api.callAsync("filter.setMode", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyStatus(res);
                                showToast(tr("过滤模式已切换", "Filter mode updated"));
                            } else {
                                showToast(tr("错误: ", "Error: ") + err);
                            }
                        });
                    });
        });

        w->on_pause_filter([this](int mins) {
            minijson::Value p = minijson::Value::object();
            p.set("minutes", mins);
            m_api.callAsync("filter.pause", p,
                    [this, mins](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, mins, res, err] {
                            if (ok) {
                                applyStatus(res);
                                if (mins > 0) {
                                    showToast(m_zh
                                            ? ("已暂停防火墙保护 " + std::to_string(mins)
                                                    + " 分钟（到期自动恢复）")
                                            : ("Protection paused for " + std::to_string(mins)
                                                    + " min (auto-resumes)"));
                                } else {
                                    showToast(tr("防火墙保护已立即恢复",
                                            "Firewall protection resumed"));
                                }
                            } else {
                                showToast(tr("错误: ", "Error: ") + err);
                            }
                        });
                    });
        });

        w->on_toggle_lockdown([this](bool lock) {
            minijson::Value p = minijson::Value::object();
            p.set("index", lock ? 4 : 0);
            m_api.callAsync("filter.setBlockTraffic", p,
                    [this, lock](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, lock, res, err] {
                            if (ok) {
                                applyStatus(res);
                                showToast(lock ? tr("已开启紧急断网锁定（所有网络已切断）",
                                                         "Emergency Lockdown ON (all traffic blocked)")
                                               : tr("已解除断网锁定，网络已恢复",
                                                         "Lockdown disabled, network restored"));
                            } else {
                                showToast(tr("错误: ", "Error: ") + err);
                            }
                        });
                    });
        });

        w->on_refresh_apps([this](slint::SharedString search, slint::SharedString filter) {
            const std::string newSearch(search);
            const std::string newFilter(filter);
            const bool filterChanged = (newFilter != m_appFilter);
            m_appSearch = newSearch;
            m_appFilter = newFilter;
            if (filterChanged) {
                ++m_appSearchSeq;
                refreshApps();
            } else {
                const int seq = ++m_appSearchSeq;
                slint::Timer::single_shot(std::chrono::milliseconds(150), [this, seq] {
                    if (m_appSearchSeq == seq) {
                        refreshApps();
                    }
                });
            }
        });

        w->on_set_apps_sort([this](slint::SharedString sortKey) {
            m_appSort = std::string(sortKey);
            pushAppsToWindow();
        });

        w->on_set_app_action([this](int appId, slint::SharedString action) {
            minijson::Value p = minijson::Value::object();
            p.set("appId", appId);
            p.set("action", std::string(action));
            m_api.callAsync("apps.setAction", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                refreshStatus();
                                refreshApps();
                                showToast(tr("程序规则已更新", "Program rule updated"));
                            } else {
                                showToast(tr("错误: ", "Error: ") + err);
                            }
                        });
                    });
        });

        w->on_allow_app_temp([this](int appId, int mins) {
            minijson::Value p = minijson::Value::object();
            p.set("appId", appId);
            p.set("action", "allow");
            p.set("timerMinutes", mins);
            m_api.callAsync("apps.update", p,
                    [this, mins](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, mins, err] {
                            if (ok) {
                                refreshStatus();
                                refreshApps();
                                showToast(m_zh
                                        ? ("已临时放行 " + std::to_string(mins) + " 分钟")
                                        : ("Temporarily allowed for " + std::to_string(mins)
                                                + " min"));
                            } else {
                                showToast(tr("错误: ", "Error: ") + err);
                            }
                        });
                    });
        });

        w->on_open_app_edit([this](int appId) {
            minijson::Value p = minijson::Value::object();
            p.set("appId", appId);
            m_api.callAsync("apps.get", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (!ok) {
                                showToast(tr("读取程序详情失败: ", "Failed to load rule: ") + err);
                                return;
                            }
                            auto *cur = win();
                            if (!cur) {
                                return;
                            }
                            cur->set_edit_app_id(res.get("appId").asInt(0));
                            cur->set_edit_app_name(slint::SharedString(res.get("name").asString()));
                            cur->set_edit_app_path(
                                    slint::SharedString(res.get("originPath").asString()));
                            cur->set_edit_app_notes(
                                    slint::SharedString(res.get("notes").asString()));

                            std::string act = "allow";
                            if (res.get("killProcess").asBool(false)) {
                                act = "kill";
                            } else if (res.get("blocked").asBool(false)) {
                                act = "block";
                            } else if (res.get("ask").asBool(false)) {
                                act = "ask";
                            }
                            cur->set_edit_app_action(slint::SharedString(act));
                            cur->set_edit_app_lan_only(res.get("lanOnly").asBool(false));
                            cur->set_edit_app_block_in(res.get("blockInbound").asBool(false));
                            cur->set_edit_app_block_out(res.get("blockOutbound").asBool(false));
                            cur->set_edit_app_filters(
                                    slint::SharedString(res.get("filtersText").asString()));
                            cur->set_edit_app_timer_min(res.get("timerMinutesLeft").asInt(0));
                            cur->set_edit_app_speed_kbps(slint::SharedString(
                                    std::to_string(res.get("outLimitKBps").asInt(0))));
                            cur->set_edit_app_publisher(
                                    slint::SharedString(res.get("publisher").asString()));
                            cur->set_edit_app_sig_valid(res.get("isSignatureValid").asBool(false));
                            cur->set_edit_app_sha256(
                                    slint::SharedString(res.get("sha256").asString()));
                            cur->set_show_app_edit(true);
                        });
                    });
        });

        w->on_save_app_edit([this]() {
            auto *cur = win();
            if (!cur) {
                return;
            }
            int speedKBps = 0;
            try {
                const std::string spStr(cur->get_edit_app_speed_kbps());
                if (!spStr.empty()) {
                    speedKBps = std::max(0, std::stoi(spStr));
                }
            } catch (...) {
                speedKBps = 0;
            }

            minijson::Value p = minijson::Value::object();
            p.set("appId", cur->get_edit_app_id());
            p.set("name", std::string(cur->get_edit_app_name()));
            p.set("notes", std::string(cur->get_edit_app_notes()));
            p.set("action", std::string(cur->get_edit_app_action()));
            p.set("lanOnly", cur->get_edit_app_lan_only());
            p.set("blockInbound", cur->get_edit_app_block_in());
            p.set("blockOutbound", cur->get_edit_app_block_out());
            p.set("filtersText", std::string(cur->get_edit_app_filters()));
            p.set("timerMinutes", cur->get_edit_app_timer_min());
            p.set("outLimitKBps", speedKBps);

            m_api.callAsync("apps.update", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                if (auto *w2 = win()) {
                                    w2->set_show_app_edit(false);
                                }
                                refreshStatus();
                                refreshApps();
                                showToast(tr("程序规则已保存并同步到 WFP",
                                        "Program rule saved & synced to WFP"));
                            } else {
                                showToast(tr("保存失败: ", "Save failed: ") + err);
                            }
                        });
                    });
        });

        w->on_add_program_dialog([this]() {
            const std::string chosen = browseForExe(m_zh);
            if (chosen.empty()) {
                return;
            }
            minijson::Value p = minijson::Value::object();
            p.set("path", chosen);
            p.set("action", "allow");
            m_api.callAsync("apps.addPath", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                refreshStatus();
                                refreshApps();
                                showToast(tr("已添加程序规则", "Program rule added"));
                            } else {
                                showToast(tr("添加失败: ", "Add failed: ") + err);
                            }
                        });
                    });
        });

        w->on_delete_app([this](int appId) {
            minijson::Value p = minijson::Value::object();
            p.set("appId", appId);
            m_api.callAsync("apps.delete", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                refreshStatus();
                                refreshApps();
                                showToast(tr("程序规则已删除", "Program removed"));
                            } else {
                                showToast(tr("错误: ", "Error: ") + err);
                            }
                        });
                    });
        });

        w->on_clear_alerts([this]() {
            m_api.callAsync("apps.clearAlerts", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this] {
                                refreshStatus();
                                refreshApps();
                                showToast(tr("已清空待审核告警", "Alerts cleared"));
                            });
                        }
                    });
        });

        w->on_open_whitelist_dialog([this]() {
            if (auto *cur = win()) {
                cur->set_show_whitelist_dialog(true);
                loadWhitelistPresets();
            }
        });

        w->on_toggle_preset([this](int idx, bool val) {
            if (idx >= 0 && static_cast<size_t>(idx) < m_presetsCache.size()) {
                m_presetsCache[static_cast<size_t>(idx)].selected = val;
                pushPresetsToWindow();
            }
        });

        w->on_import_selected_presets([this]() {
            minijson::Value entries = minijson::Value::array();
            for (const auto &cat : m_presetsCache) {
                if (!cat.selected)
                    continue;
                for (const auto &e : cat.entries) {
                    entries.push(e);
                }
            }
            minijson::Value p = minijson::Value::object();
            p.set("entries", std::move(entries));
            m_api.callAsync("whitelist.import", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (auto *cur = win()) {
                                cur->set_show_whitelist_dialog(false);
                            }
                            if (ok) {
                                const int count = res.get("imported").asInt(0);
                                showToast(m_zh
                                        ? ("已导入 " + std::to_string(count) + " 条预置白名单规则")
                                        : ("Imported " + std::to_string(count)
                                                + " trusted preset rules"));
                                refreshStatus();
                                refreshApps();
                            } else {
                                showToast(tr("导入失败: ", "Import failed: ") + err);
                            }
                        });
                    });
        });

        w->on_scan_local_apps([this]() {
            if (auto *cur = win()) {
                cur->set_whitelist_scanning(true);
            }
            m_api.callAsync("whitelist.scanLocal", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (auto *cur = win()) {
                                cur->set_whitelist_scanning(false);
                            }
                            if (!ok) {
                                showToast("Scan failed: " + err);
                                return;
                            }
                            m_scannedCache.clear();
                            for (const auto &v : res.get("entries").asArray()) {
                                ScanEntryItem item;
                                item.name = slint::SharedString(v.get("name").asString());
                                item.path = slint::SharedString(v.get("path").asString());
                                item.source = slint::SharedString(v.get("source").asString());
                                item.publisher = slint::SharedString(v.get("publisher").asString());
                                item.is_signed = v.get("isSigned").asBool(false);
                                item.is_signature_valid = v.get("isSignatureValid").asBool(false);
                                item.selected = item.is_signature_valid;
                                m_scannedCache.push_back(std::move(item));
                            }
                            pushScannedToWindow();
                        });
                    });
        });

        w->on_filter_scanned([this](slint::SharedString q) {
            m_scanSearch = std::string(q);
            pushScannedToWindow();
        });

        w->on_toggle_scanned([this](int idx, bool val) {
            if (idx >= 0 && static_cast<size_t>(idx) < m_scannedVisibleIdx.size()) {
                const size_t realIdx = m_scannedVisibleIdx[static_cast<size_t>(idx)];
                if (realIdx < m_scannedCache.size()) {
                    m_scannedCache[realIdx].selected = val;
                    pushScannedToWindow();
                }
            }
        });

        w->on_select_all_valid_signed([this]() {
            for (auto &item : m_scannedCache) {
                item.selected = item.is_signature_valid;
            }
            pushScannedToWindow();
        });

        w->on_select_all_scanned([this](bool selected) {
            for (size_t realIdx : m_scannedVisibleIdx) {
                if (realIdx < m_scannedCache.size()) {
                    m_scannedCache[realIdx].selected = selected;
                }
            }
            pushScannedToWindow();
        });

        w->on_import_selected_scanned([this]() {
            minijson::Value entries = minijson::Value::array();
            for (const auto &item : m_scannedCache) {
                if (!item.selected)
                    continue;
                minijson::Value e = minijson::Value::object();
                e.set("name", std::string(item.name));
                e.set("path", std::string(item.path));
                e.set("isWildcard", false);
                entries.push(std::move(e));
            }
            minijson::Value p = minijson::Value::object();
            p.set("entries", std::move(entries));
            m_api.callAsync("whitelist.import", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (auto *cur = win()) {
                                cur->set_show_whitelist_dialog(false);
                            }
                            if (ok) {
                                const int count = res.get("imported").asInt(0);
                                showToast(m_zh
                                        ? ("已导入 " + std::to_string(count) + " 个本机程序规则")
                                        : ("Imported " + std::to_string(count)
                                                + " local programs"),
                                        "success");
                                refreshStatus();
                                refreshApps();
                            } else {
                                showToast(tr("导入失败: ", "Import failed: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_refresh_activity([this]() { refreshActivity(); });

        w->on_filter_activity([this](slint::SharedString search, slint::SharedString sortKey) {
            m_activitySearch = std::string(search);
            m_activitySort = std::string(sortKey);
            pushActivityToWindow();
        });

        w->on_set_activity_paused([this](bool paused) {
            m_activityPaused = paused;
            if (!paused) {
                refreshActivity();
            }
        });

        w->on_block_process_path([this](slint::SharedString path) {
            minijson::Value p = minijson::Value::object();
            p.set("path", std::string(path));
            p.set("action", "block");
            m_api.callAsync("apps.addPath", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                showToast(tr("已通过 WFP 拦截该程序", "Process blocked in WFP"),
                                        "success");
                                refreshStatus();
                            } else {
                                showToast(tr("拦截失败: ", "Block failed: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_allow_process_path([this](slint::SharedString path) {
            minijson::Value p = minijson::Value::object();
            p.set("path", std::string(path));
            p.set("action", "allow");
            m_api.callAsync("apps.addPath", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                showToast(tr("已放行该程序", "Process allowed"), "success");
                                refreshStatus();
                            } else {
                                showToast(tr("放行失败: ", "Allow failed: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_refresh_connections([this](slint::SharedString search, slint::SharedString filter) {
            const std::string newSearch(search);
            const std::string newFilter(filter);
            const bool filterChanged = (newFilter != m_historyFilter);
            m_historySearch = newSearch;
            m_historyFilter = newFilter;
            if (filterChanged) {
                ++m_histSearchSeq;
                refreshConnections();
            } else {
                const int seq = ++m_histSearchSeq;
                slint::Timer::single_shot(std::chrono::milliseconds(150), [this, seq] {
                    if (m_histSearchSeq == seq) {
                        refreshConnections();
                    }
                });
            }
        });

        w->on_clear_connections([this]() {
            m_api.callAsync("connections.clear", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this] {
                                refreshConnections();
                                showToast(tr("已清空连接日志", "Connection log cleared"), "success");
                            });
                        }
                    });
        });

        w->on_export_connections_csv([this]() { exportConnectionsCsv(); });

        w->on_refresh_stats([this](slint::SharedString period) {
            m_statsPeriod = std::string(period);
            refreshStats();
        });

        w->on_open_virustotal([this](slint::SharedString sha256) {
            const std::string token = sanitizeHexToken(std::string(sha256));
            if (!token.empty()) {
                lookupVtFileInternal("", token);
            }
        });

        w->on_open_ip_lookup([this](slint::SharedString ip) {
            const std::string token = sanitizeIpToken(std::string(ip));
            if (!token.empty()) {
                lookupVtIpInternal(token);
            }
        });

        w->on_lookup_vt_file([this](slint::SharedString path) {
            lookupVtFileInternal(std::string(path), "");
        });

        w->on_lookup_vt_ip([this](slint::SharedString ip) {
            lookupVtIpInternal(std::string(ip));
        });

        w->on_set_tamper_protection([this](bool enabled) {
            minijson::Value p = minijson::Value::object();
            p.set("enabled", enabled);
            m_api.callAsync("security.setTamperProtection", p,
                    [this, enabled](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, enabled, res, err] {
                            if (ok) {
                                applySecurityStatus(res);
                                refreshSecurityAudit();
                                showToast(enabled
                                        ? tr("防篡改保护已开启（WFP自愈 + 服务锁定）",
                                                "Tamper protection enabled")
                                        : tr("防篡改保护已关闭", "Tamper protection disabled"),
                                        enabled ? "success" : "warning");
                            } else {
                                refreshSecurityStatus();
                                showToast(tr("操作被拦截: ", "Blocked: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_set_master_password(
                [this](slint::SharedString curPwd, slint::SharedString newPwd) {
                    minijson::Value p = minijson::Value::object();
                    p.set("currentPassword", std::string(curPwd));
                    p.set("newPassword", std::string(newPwd));
                    const bool clearing = newPwd.empty();
                    m_api.callAsync("security.setPassword", p,
                            [this, clearing](
                                    bool ok, const minijson::Value &res, const std::string &err) {
                                slint::invoke_from_event_loop([this, ok, clearing, res, err] {
                                    if (ok) {
                                        applySecurityStatus(res);
                                        refreshSecurityAudit();
                                        showToast(clearing
                                                ? tr("已清除管理主密码", "Master password cleared")
                                                : tr("管理主密码已保存（PBKDF2-600k）",
                                                        "Master password saved (PBKDF2-600k)"),
                                                "success");
                                    } else {
                                        showToast(tr("密码设置失败: ", "Password error: ") + err,
                                                "danger");
                                    }
                                });
                            });
                });

        w->on_unlock_security([this](slint::SharedString pwd) {
            minijson::Value p = minijson::Value::object();
            p.set("password", std::string(pwd));
            m_api.callAsync("security.unlock", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applySecurityStatus(res);
                                refreshSecurityAudit();
                                showToast(tr("安全锁已解锁", "Security lock unlocked"), "success");
                            } else {
                                showToast(tr("解锁失败: ", "Unlock failed: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_lock_security([this]() {
            m_api.callAsync("security.lock", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] {
                                applySecurityStatus(res);
                                refreshSecurityAudit();
                                showToast(tr("已锁定规则修改权限", "Security lock engaged"), "info");
                            });
                        }
                    });
        });

        w->on_verify_security_audit([this]() {
            refreshSecurityStatus();
            refreshSecurityAudit(true);
        });

        w->on_reseal_config([this]() {
            m_api.callAsync("security.reseal", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applySecurityStatus(res);
                                refreshSecurityAudit();
                                showToast(tr("已刷新配置 HMAC-SHA256 封签",
                                        "Configuration HMAC seal refreshed"),
                                        "success");
                            } else {
                                showToast(tr("刷新失败: ", "Reseal failed: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_save_vt_api_key([this](slint::SharedString key) {
            minijson::Value p = minijson::Value::object();
            p.set("apiKey", std::string(key));
            const bool cleared = key.empty();
            m_api.callAsync("vt.setApiKey", p,
                    [this, cleared](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, cleared, err] {
                            if (ok) {
                                refreshSecurityStatus();
                                refreshSecurityAudit();
                                showToast(cleared
                                        ? tr("已清除 VirusTotal API Key", "VirusTotal API key cleared")
                                        : tr("VirusTotal API Key 已通过 DPAPI 加密保存",
                                                "VirusTotal API key saved with DPAPI encryption"),
                                        "success");
                            } else {
                                showToast(tr("保存失败: ", "Save failed: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_language_changed([this](bool zh) {
            m_zh = zh;
            saveUiPrefs(m_isPortable, m_darkMode, m_zh, m_reducedMotion, m_chartMode);
            m_tray.setChinese(m_zh);
            if (auto *cur = win()) {
                cur->global<I18n>().set_zh(m_zh);
            }
            if (m_connected && m_activePage == 4) {
                refreshDomainPresets();
                refreshZones();
            }
            if (m_activePage == 0) {
                pushTrafficHistoryToWindow(/*snapScale=*/false);
            }
            showToast(tr("界面语言已切换为简体中文", "Language switched to English"), "info");
        });

        w->on_theme_changed([this](bool dark) {
            m_darkMode = dark;
            saveUiPrefs(m_isPortable, m_darkMode, m_zh, m_reducedMotion, m_chartMode);
            TrayHost::styleTopLevelWindow(m_darkMode, TrayHost::isTopLevelWindowMaximized());
            if (m_activePage == 0) {
                pushTrafficHistoryToWindow(/*snapScale=*/false);
            }
        });

        w->on_refresh_domains([this]() { refreshDomains(); });

        w->on_filter_domains([this](slint::SharedString ruleSearch, slint::SharedString ruleFilter,
                                     slint::SharedString dnsSearch, bool dnsPaused) {
            m_domainRuleSearch = std::string(ruleSearch);
            m_domainRuleFilter = std::string(ruleFilter);
            m_dnsStreamSearch = std::string(dnsSearch);
            const bool resumed = (m_dnsStreamPaused && !dnsPaused);
            m_dnsStreamPaused = dnsPaused;
            pushDomainsToWindow();
            if (resumed) {
                refreshDomains();
            }
        });

        w->on_add_domain_rule(
                [this](slint::SharedString domain, bool blocked, bool auditOnly) {
                    const std::string d(domain);
                    if (d.empty()) {
                        showToast(tr("请输入域名（如 bilibili.com）",
                                "Please enter a domain (e.g. bilibili.com)"));
                        return;
                    }
                    minijson::Value p = minijson::Value::object();
                    p.set("domain", d);
                    p.set("blocked", blocked);
                    p.set("enabled", true);
                    p.set("auditOnly", auditOnly);
                    m_api.callAsync("domains.upsert", p,
                            [this, blocked, auditOnly](
                                    bool ok, const minijson::Value &res, const std::string &err) {
                                slint::invoke_from_event_loop(
                                        [this, ok, blocked, auditOnly, res, err] {
                                            if (ok) {
                                                applyDomains(res);
                                                if (auto *cur = win()) {
                                                    cur->set_new_domain_input(
                                                            slint::SharedString(""));
                                                }
                                                if (!blocked) {
                                                    showToast(tr("已加入防误杀保护域名（优先放行）",
                                                            "Domain protected (allow overrides block)"));
                                                } else if (auditOnly) {
                                                    showToast(tr("已添加域名观察规则（仅记录不拦截）",
                                                            "Domain added in Observe-Only mode"));
                                                } else {
                                                    showToast(tr("已添加无侵入域名拦截规则（ETW 动态同步）",
                                                            "Passive ETW domain block added"));
                                                }
                                            } else {
                                                showToast(tr("添加失败: ", "Failed: ") + err);
                                            }
                                        });
                            });
                });

        w->on_toggle_domain_enabled([this](slint::SharedString domain, bool enabled) {
            minijson::Value p = minijson::Value::object();
            p.set("domain", std::string(domain));
            p.set("enabled", enabled);
            m_api.callAsync("domains.toggle", p,
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] { applyDomains(res); });
                        }
                    });
        });

        w->on_toggle_domain_audit([this](slint::SharedString domain, bool auditOnly) {
            minijson::Value p = minijson::Value::object();
            p.set("domain", std::string(domain));
            p.set("auditOnly", auditOnly);
            m_api.callAsync("domains.toggle", p,
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] { applyDomains(res); });
                        }
                    });
        });

        w->on_delete_domain_rule([this](slint::SharedString domain) {
            minijson::Value p = minijson::Value::object();
            p.set("domain", std::string(domain));
            m_api.callAsync("domains.delete", p,
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] {
                                applyDomains(res);
                                showToast(tr("域名规则已移除", "Domain rule removed"));
                            });
                        }
                    });
        });

        w->on_refresh_domain_presets([this]() { refreshDomainPresets(); });

        w->on_toggle_domain_preset_expanded([this](int idx) {
            if (idx >= 0 && static_cast<size_t>(idx) < m_domainPresetsCache.size()) {
                auto &cat = m_domainPresetsCache[static_cast<size_t>(idx)];
                cat.expanded = !cat.expanded;
                const std::string id(cat.id);
                if (cat.expanded) {
                    m_expandedPresets.insert(id);
                } else {
                    m_expandedPresets.erase(id);
                }
                pushDomainPresetsToWindow();
            }
        });

        w->on_remove_domain_preset([this](slint::SharedString categoryId) {
            minijson::Value p = minijson::Value::object();
            p.set("categoryId", std::string(categoryId));
            m_api.callAsync("domains.removePreset", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyDomainPresets(res);
                                refreshDomains();
                                const int removed = res.get("removedCount").asInt(0);
                                showToast(m_zh
                                        ? ("已撤销该预设分类，移除 " + std::to_string(removed)
                                                + " 条预设域名（自定义规则保留）")
                                        : ("Removed preset category (-" + std::to_string(removed)
                                                + " preset domains; custom rules preserved)"),
                                        "success");
                            } else {
                                showToast(tr("撤销失败: ", "Failed to unapply: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_apply_domain_preset(
                [this](slint::SharedString categoryId, bool blocked, bool auditOnly) {
                    minijson::Value p = minijson::Value::object();
                    p.set("categoryId", std::string(categoryId));
                    p.set("blocked", blocked);
                    p.set("auditOnly", auditOnly);
                    m_api.callAsync("domains.applyPreset", p,
                            [this, blocked, auditOnly](
                                    bool ok, const minijson::Value &res, const std::string &err) {
                                slint::invoke_from_event_loop(
                                        [this, ok, blocked, auditOnly, res, err] {
                                            if (ok) {
                                                applyDomainPresets(res);
                                                refreshDomains();
                                                const int added = res.get("addedCount").asInt(0);
                                                if (!blocked) {
                                                    showToast(m_zh
                                                            ? ("已增量应用保护预设，新增 "
                                                                    + std::to_string(added)
                                                                    + " 个域名（保留已有自定义规则）")
                                                            : ("Applied protect preset: +"
                                                                    + std::to_string(added)
                                                                    + " domains (user rules preserved)"));
                                                } else if (auditOnly) {
                                                    showToast(m_zh
                                                            ? ("已增量应用观察预设，新增 "
                                                                    + std::to_string(added)
                                                                    + " 个域名（仅记录不拦截）")
                                                            : ("Applied observe preset: +"
                                                                    + std::to_string(added)
                                                                    + " domains (audit only)"));
                                                } else {
                                                    showToast(m_zh
                                                            ? ("已增量应用拦截预设，新增 "
                                                                    + std::to_string(added)
                                                                    + " 个域名（保留已有自定义规则）")
                                                            : ("Applied block preset: +"
                                                                    + std::to_string(added)
                                                                    + " domains (user rules preserved)"));
                                                }
                                            } else {
                                                showToast(tr("应用预设失败: ",
                                                                  "Failed to apply preset: ")
                                                        + err);
                                            }
                                        });
                            });
                });

        w->on_set_preset_interval([this](int days) {
            minijson::Value p = minijson::Value::object();
            p.set("intervalDays", days);
            m_api.callAsync("domains.setPresetInterval", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyDomainPresets(res);
                                showToast(tr("预设规则自动更新周期已保存",
                                        "Preset auto-update schedule saved"));
                            } else {
                                showToast(tr("保存失败: ", "Failed: ") + err);
                            }
                        });
                    });
        });

        w->on_update_domain_presets_now([this]() {
            if (auto *cur = win()) {
                cur->set_preset_updating(true);
            }
            m_api.callAsync("domains.updatePresets", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyDomainPresets(res);
                                showToast(tr("正在后台增量检查并合并预设规则...",
                                        "Checking & incrementally merging preset updates..."));
                            } else {
                                if (auto *cur = win()) {
                                    cur->set_preset_updating(false);
                                }
                                showToast(tr("更新失败: ", "Update failed: ") + err);
                            }
                        });
                    });
        });

        w->on_check_app_update([this]() {
            m_api.callAsync("update.check", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyUpdateStatus(res);
                                showToast(tr("正在检查 GitHub 最新版本...",
                                        "Checking GitHub for the latest release..."));
                            } else {
                                showToast(tr("检查更新失败: ", "Update check failed: ") + err);
                            }
                        });
                    });
        });

        w->on_download_app_update([this]() {
            m_api.callAsync("update.download", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyUpdateStatus(res);
                                showToast(tr("正在下载更新包并准备 SHA-256 校验...",
                                        "Downloading update package (SHA-256 verified)..."));
                            } else {
                                showToast(tr("下载失败: ", "Download failed: ") + err);
                            }
                        });
                    });
        });

        w->on_install_app_update([this]() {
            // Provide a user-session staging directory so ZeroWallSvc (Session 0 SYSTEM) never
            // launches interactive GUIs in Session 0; ZeroWallUI verifies SHA-256 and runs UAC.
            std::wstring stagingDir;
            wchar_t localApp[MAX_PATH] = {};
            if (GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, MAX_PATH) > 0) {
                std::wstring base = std::wstring(localApp) + L"\\ZeroWall";
                CreateDirectoryW(base.c_str(), nullptr);
                stagingDir = base + L"\\UpdateStaging";
                CreateDirectoryW(stagingDir.c_str(), nullptr);
            }
            minijson::Value params = minijson::Value::object();
            if (!stagingDir.empty()) {
                params.set("clientStagingDir", wideToUtf8(stagingDir));
            }

            m_api.callAsync("update.install", params,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (!ok) {
                                showToast(tr("安装启动失败: ", "Failed to launch installer: ")
                                        + err);
                                return;
                            }
                            applyUpdateStatus(res);

                            if (res.get("launchInClient").asBool(false)) {
                                const std::string pathUtf8 = res.get("installerPath").asString();
                                const std::string expectedSha =
                                        sanitizeHexToken(res.get("expectedSha256").asString());
                                const bool isPort = res.get("isPortable").asBool(m_isPortable);
                                const std::wstring wpath = utf8ToWide(pathUtf8);

                                // Client-side TOCTOU re-verification immediately before launch
                                const std::string actualSha =
                                        ZeroWallSecurity::computeFileSha256Hex(wpath);
                                if (expectedSha.size() != 64
                                        || !ZeroWallSecurity::constantTimeEquals(
                                                actualSha, expectedSha)) {
                                    DeleteFileW(wpath.c_str());
                                    showToast(tr("更新包二次 SHA-256 校验失败，已拦截启动！",
                                            "Pre-launch SHA-256 verification failed; blocked!"));
                                    return;
                                }

                                if (isPort) {
                                    const std::wstring arg = L"/select,\"" + wpath + L"\"";
                                    ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(),
                                            nullptr, SW_SHOWNORMAL);
                                } else {
                                    SHELLEXECUTEINFOW sei = {};
                                    sei.cbSize = sizeof(sei);
                                    sei.lpVerb = L"runas";
                                    sei.lpFile = wpath.c_str();
                                    sei.lpParameters = L"/LAUNCH";
                                    sei.nShow = SW_SHOWNORMAL;
                                    if (!ShellExecuteExW(&sei)) {
                                        showToast(tr("启动安装程序失败（已取消 UAC 或系统拒绝）",
                                                "Failed to launch installer (UAC cancelled or error)"));
                                        return;
                                    }
                                }
                            }

                            showToast(m_isPortable
                                    ? tr("已打开更新压缩包所在文件夹（便携版直接覆盖程序文件，不会删除 Data 配置）",
                                              "Opened downloaded ZIP folder (replace binaries only; Data/ config is preserved)")
                                    : tr("已启动更新安装程序（覆盖升级会自动保留您的规则与预设）",
                                              "Installer launched (upgrade preserves all your rules & presets)"));
                        });
                    });
        });

        w->on_set_update_interval([this](int days) {
            minijson::Value p = minijson::Value::object();
            p.set("intervalDays", days);
            m_api.callAsync("update.setInterval", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyUpdateStatus(res);
                                showToast(tr("软件自动更新周期已保存",
                                        "Software auto-update schedule saved"));
                            } else {
                                showToast(tr("保存失败: ", "Failed: ") + err);
                            }
                        });
                    });
        });

        w->on_open_release_url([this](slint::SharedString url) {
            std::string u(url);
            if (u.empty()) {
                u = "https://github.com/heyang1743/ZeroWall/releases";
            }
            openExternalHttpsUrl(u);
        });

        w->on_refresh_zones([this]() { refreshZones(); });

        w->on_subscribe_zone([this](slint::SharedString code) {
            minijson::Value p = minijson::Value::object();
            p.set("sourceCode", std::string(code));
            p.set("enableGlobalBlock", true);
            m_api.callAsync("zones.subscribe", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                showToast(tr("已订阅并开始同步威胁情报源",
                                        "Subscribed & started downloading feed"));
                                refreshZones();
                            } else {
                                showToast(tr("订阅失败: ", "Subscribe failed: ") + err);
                            }
                        });
                    });
        });

        w->on_toggle_zone([this](int zoneId, bool enabled) {
            minijson::Value p = minijson::Value::object();
            p.set("zoneId", zoneId);
            p.set("enabled", enabled);
            m_api.callAsync("zones.toggle", p,
                    [this](bool ok, const minijson::Value &, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this] { refreshZones(); });
                        }
                    });
        });

        w->on_delete_zone([this](int zoneId) {
            minijson::Value p = minijson::Value::object();
            p.set("zoneId", zoneId);
            m_api.callAsync("zones.delete", p,
                    [this](bool ok, const minijson::Value &, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this] {
                                refreshZones();
                                showToast(tr("已移除威胁情报源", "Feed removed"));
                            });
                        }
                    });
        });

        w->on_update_all_zones([this]() {
            m_api.callAsync("zones.updateAll", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &, const std::string &) {
                        slint::invoke_from_event_loop([this, ok] {
                            showToast(ok ? tr("正在后台更新全部威胁情报源...",
                                                   "Updating all threat intelligence feeds...")
                                         : tr("启动威胁情报更新失败",
                                                   "Failed to start feed updater"));
                        });
                    });
        });

        w->on_disable_all_zones([this]() {
            m_api.callAsync("zones.disableAll", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                refreshZones();
                                refreshStatus();
                                showToast(tr("已停用全部威胁情报拦截源，网页访问立即恢复",
                                        "All threat feeds disabled — website blocks cleared"));
                            } else {
                                showToast(tr("操作失败: ", "Failed: ") + err);
                            }
                        });
                    });
        });

        w->on_run_website_diag([this](slint::SharedString target) {
            const std::string t(target);
            if (t.empty()) {
                showToast(tr("请输入要诊断的域名或 IP", "Please enter a domain or IP"));
                return;
            }
            minijson::Value p = minijson::Value::object();
            p.set("target", t);
            m_api.callAsync("diagnostics.checkWebsite", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (!ok) {
                                showToast(tr("诊断失败: ", "Diagnostics failed: ") + err);
                                return;
                            }
                            auto *cur = win();
                            if (!cur)
                                return;

                            cur->set_diag_status(
                                    slint::SharedString(res.get("status").asString()));
                            cur->set_diag_has_stale_nrpt(res.get("hasStaleNrpt").asBool(false));

                            m_lastDiagIps.clear();
                            std::string ipsJoined;
                            for (const auto &v : res.get("resolvedIps").asArray()) {
                                const std::string ip = v.asString();
                                if (!ip.empty()) {
                                    m_lastDiagIps.push_back(ip);
                                    if (!ipsJoined.empty()) {
                                        ipsJoined += ", ";
                                    }
                                    ipsJoined += ip;
                                }
                            }
                            cur->set_diag_ips_text(slint::SharedString(ipsJoined));
                            cur->set_diag_can_whitelist(
                                    !m_lastDiagIps.empty()
                                    && !res.get("allWhitelisted").asBool(false));

                            std::vector<slint::SharedString> findings;
                            const char *key = m_zh ? "findingsZh" : "findingsEn";
                            for (const auto &v : res.get(key).asArray()) {
                                findings.emplace_back(v.asString());
                            }
                            cur->set_diag_findings(
                                    std::make_shared<slint::VectorModel<slint::SharedString>>(
                                            std::move(findings)));
                        });
                    });
        });

        w->on_whitelist_diag_ips([this]() {
            if (m_lastDiagIps.empty()) {
                return;
            }
            std::string joined;
            for (const auto &ip : m_lastDiagIps) {
                if (!joined.empty()) {
                    joined += "\n";
                }
                joined += ip;
            }
            addAllowIpInternal(joined, true);
        });

        w->on_clean_nrpt([this]() {
            m_api.callAsync("diagnostics.cleanNrpt", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                refreshStatus();
                                if (auto *cur = win()) {
                                    cur->set_diag_has_stale_nrpt(false);
                                }
                                showToast(tr("已清理系统 NRPT 规则并刷新 DNS 缓存",
                                        "Cleared NRPT rule and flushed Windows DNS cache"));
                            } else {
                                showToast(tr("清理失败: ", "Cleanup failed: ") + err);
                            }
                        });
                    });
        });

        w->on_add_allow_ip([this](slint::SharedString ip) {
            addAllowIpInternal(std::string(ip), false);
        });

        w->on_remove_allow_ip([this](slint::SharedString ip) {
            minijson::Value p = minijson::Value::object();
            p.set("ip", std::string(ip));
            m_api.callAsync("netguard.removeAllowIp", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyAllowIps(res);
                                showToast(tr("已移除放行例外", "IP exception removed"));
                            } else {
                                showToast(tr("移除失败: ", "Remove failed: ") + err);
                            }
                        });
                    });
        });

        w->on_update_bool_setting([this](slint::SharedString key, bool val) {
            minijson::Value p = minijson::Value::object();
            p.set(std::string(key), val);
            m_api.callAsync("settings.set", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applySettings(res);
                                refreshStatus();
                                showToast(tr("设置已保存", "Setting saved"));
                            } else {
                                showToast(tr("保存失败: ", "Failed: ") + err);
                            }
                        });
                    });
        });

        w->on_set_auto_run([this](bool enabled) {
            minijson::Value p = minijson::Value::object();
            p.set("autoRunMode", enabled ? 1 : 0);
            m_api.callAsync("settings.set", p,
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] {
                                applySettings(res);
                                showToast(tr("开机启动设置已更新", "Startup preference updated"));
                            });
                        }
                    });
        });

        w->on_start_portable_engine([this]() {
            showToast(tr("正在启动临时便携引擎（不注册 Windows 服务）...",
                    "Starting temporary portable engine (no Windows Service registered)..."));
            std::thread([this] {
                ApiClient::requestStartPortableBackend();
                slint::invoke_from_event_loop([this] { refreshServiceState(); });
            }).detach();
        });

        w->on_start_service([this]() {
            showToast(tr("正在请求管理员权限启动 ZeroWallSvc...",
                    "Requesting Administrator privileges to start ZeroWallSvc..."));
            std::thread([this] {
                ApiClient::requestStartService();
                slint::invoke_from_event_loop([this] { refreshServiceState(); });
            }).detach();
        });

        w->on_stop_service([this]() {
            showToast(tr("正在请求管理员权限停止 ZeroWallSvc...",
                    "Requesting Administrator privileges to stop ZeroWallSvc..."));
            std::thread([this] {
                ApiClient::requestStopService();
                slint::invoke_from_event_loop([this] {
                    refreshServiceState();
                    showToast(tr("ZeroWallSvc 已停止", "ZeroWallSvc stopped"));
                });
            }).detach();
        });

        w->on_install_service([this]() {
            showToast(tr("正在请求管理员权限安装 ZeroWallSvc...",
                    "Requesting Administrator privileges to install ZeroWallSvc..."));
            std::thread([this] {
                if (ApiClient::requestInstallService()) {
                    ApiClient::requestStartService();
                }
                slint::invoke_from_event_loop([this] { refreshServiceState(); });
            }).detach();
        });

        w->on_uninstall_service([this]() {
            showToast(tr("正在请求管理员权限卸载 ZeroWallSvc...",
                    "Requesting Administrator privileges to uninstall ZeroWallSvc..."));
            std::thread([this] {
                ApiClient::requestUninstallService();
                slint::invoke_from_event_loop([this] {
                    refreshServiceState();
                    showToast(tr("ZeroWallSvc 已彻底卸载", "ZeroWallSvc removed cleanly"));
                });
            }).detach();
        });

        w->on_toggle_noise_filter([this](bool enabled) {
            minijson::Value p = minijson::Value::object();
            p.set("enabled", enabled);
            m_api.callAsync("ports.setNoiseFilter", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                refreshConnections();
                            } else {
                                showToast(tr("更新降噪配置失败: ", "Failed to update noise filter: ")
                                                + err,
                                        "danger");
                            }
                        });
                    });
        });

        w->on_refresh_network([this]() {
            m_api.callAsync("network.refresh", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] { applyNetworkStatus(res); });
                        }
                    });
        });

        w->on_set_network_profile(
                [this](slint::SharedString key, slint::SharedString profile) {
                    minijson::Value p = minijson::Value::object();
                    p.set("networkKey", std::string(key));
                    p.set("profile", std::string(profile));
                    m_api.callAsync("network.setProfile", p,
                            [this, profile](
                                    bool ok, const minijson::Value &res, const std::string &err) {
                                slint::invoke_from_event_loop([this, ok, profile, res, err] {
                                    if (ok) {
                                        applyNetworkStatus(res);
                                        refreshSettings();
                                        const std::string pr(profile);
                                        showToast(pr == "public"
                                                        ? tr("已切换为「公共网络」强化防护",
                                                                  "Switched to Public hardened profile")
                                                        : pr == "work"
                                                        ? tr("已切换为「工作专用网络」",
                                                                  "Switched to Work private profile")
                                                        : tr("已切换为「家庭信任网络」",
                                                                  "Switched to Home trusted profile"),
                                                pr == "public" ? "warning" : "success");
                                    } else {
                                        showToast(tr("切换网络情景失败: ",
                                                          "Failed to switch profile: ")
                                                        + err,
                                                "danger");
                                    }
                                });
                            });
                });

        w->on_set_network_policy([this](bool autoFollow, bool autoStealth, bool blockIn) {
            minijson::Value p = minijson::Value::object();
            p.set("autoFollowNetwork", autoFollow);
            p.set("autoStealthOnPublic", autoStealth);
            p.set("blockInboundOnPublic", blockIn);
            m_api.callAsync("network.setPolicy", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyNetworkStatus(res);
                                refreshSettings();
                            } else {
                                showToast(tr("更新网络策略失败: ", "Policy update failed: ") + err,
                                        "danger");
                            }
                        });
                    });
        });

        w->on_add_trusted_subnet([this](slint::SharedString cidr) {
            minijson::Value p = minijson::Value::object();
            p.set("cidr", std::string(cidr));
            m_api.callAsync("network.addTrustedSubnet", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyNetworkStatus(res);
                                showToast(tr("已添加信任局域网子网", "Trusted subnet added"),
                                        "success");
                            } else {
                                showToast(tr("子网格式无效: ", "Invalid subnet: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_remove_trusted_subnet([this](slint::SharedString cidr) {
            minijson::Value p = minijson::Value::object();
            p.set("cidr", std::string(cidr));
            m_api.callAsync("network.removeTrustedSubnet", p,
                    [this](bool ok, const minijson::Value &res, const std::string &) {
                        if (ok) {
                            slint::invoke_from_event_loop([this, res] { applyNetworkStatus(res); });
                        }
                    });
        });

        w->on_refresh_ports([this]() {
            refreshPorts();
            refreshListeningPorts();
        });

        w->on_toggle_port_rule(
                [this](slint::SharedString id, bool enabled, slint::SharedString action) {
                    minijson::Value p = minijson::Value::object();
                    p.set("id", std::string(id));
                    p.set("enabled", enabled);
                    p.set("action", std::string(action));
                    m_api.callAsync("ports.toggle", p,
                            [this](bool ok, const minijson::Value &res, const std::string &err) {
                                slint::invoke_from_event_loop([this, ok, res, err] {
                                    if (ok) {
                                        applyPortRules(res);
                                        showToast(tr("端口规则已更新并实时下发 WFP",
                                                          "Port rule updated in WFP"),
                                                "success");
                                    } else {
                                        showToast(tr("更新端口规则失败: ",
                                                          "Failed to update port rule: ")
                                                        + err,
                                                "danger");
                                    }
                                });
                            });
                });

        w->on_upsert_port_rule([this](slint::SharedString name, slint::SharedString ports,
                                       slint::SharedString proto, slint::SharedString dir,
                                       slint::SharedString action) {
            minijson::Value p = minijson::Value::object();
            p.set("name", std::string(name));
            p.set("ports", std::string(ports));
            p.set("protocol", std::string(proto));
            p.set("direction", std::string(dir));
            p.set("action", std::string(action));
            p.set("enabled", true);
            m_api.callAsync("ports.upsert", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyPortRules(res);
                                showToast(tr("已添加自定义端口规则", "Custom port rule added"),
                                        "success");
                            } else {
                                showToast(tr("添加端口规则失败: ", "Invalid port rule: ") + err,
                                        "danger");
                            }
                        });
                    });
        });

        w->on_delete_port_rule([this](slint::SharedString id) {
            minijson::Value p = minijson::Value::object();
            p.set("id", std::string(id));
            m_api.callAsync("ports.delete", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                applyPortRules(res);
                                showToast(tr("已删除自定义端口规则", "Port rule removed"), "info");
                            } else {
                                showToast(tr("删除失败: ", "Delete failed: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_quick_block_listening_port(
                [this](slint::SharedString proto, int port, slint::SharedString procName) {
                    minijson::Value p = minijson::Value::object();
                    const std::string pr = toLowerAscii(std::string(proto));
                    p.set("name",
                            (m_zh ? "阻止端口 " : "Block Port ") + std::to_string(port) + " ("
                                    + std::string(procName) + ")");
                    p.set("ports", std::to_string(port));
                    p.set("protocol", (pr == "udp") ? "udp" : "tcp");
                    p.set("direction", "in");
                    p.set("action", "block");
                    p.set("enabled", true);
                    m_api.callAsync("ports.upsert", p,
                            [this, port](
                                    bool ok, const minijson::Value &res, const std::string &err) {
                                slint::invoke_from_event_loop([this, ok, port, res, err] {
                                    if (ok) {
                                        applyPortRules(res);
                                        showToast(m_zh
                                                        ? ("已通过 WFP 阻止入站端口 "
                                                                + std::to_string(port))
                                                        : ("Blocked inbound port "
                                                                + std::to_string(port)
                                                                + " via WFP"),
                                                "success");
                                    } else {
                                        showToast(tr("阻止端口失败: ", "Failed to block port: ")
                                                        + err,
                                                "danger");
                                    }
                                });
                            });
                });

        w->on_export_config_backup([this]() { exportConfigBackup(); });
        w->on_import_config_backup([this]() { importConfigBackup(); });
        w->on_confirm_import_backup([this]() { executeConfirmedBackupImport(); });

        w->on_save_noise_ports([this](slint::SharedString spec) {
            minijson::Value p = minijson::Value::object();
            p.set("enabled", true);
            p.set("portsSpec", std::string(spec));
            m_api.callAsync("ports.setNoiseFilter", p,
                    [this](bool ok, const minijson::Value &res, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, res, err] {
                            if (ok) {
                                if (auto *cur = win()) {
                                    cur->set_history_noise_ignore(
                                            res.get("noiseIgnoreEnabled").asBool(true));
                                    cur->set_history_noise_ports_spec(slint::SharedString(
                                            res.get("noisePortsSpec").asString()));
                                }
                                refreshConnections();
                                showToast(tr("已更新日志降噪端口列表",
                                                  "Updated ignored noise ports"),
                                        "success");
                            } else {
                                showToast(tr("端口格式无效: ", "Invalid ports: ") + err, "danger");
                            }
                        });
                    });
        });

        w->on_inspect_app_path([this](slint::SharedString exePath) {
            std::string p(exePath);
            const size_t slash = p.find_last_of("\\/");
            const std::string needle = (slash != std::string::npos) ? p.substr(slash + 1) : p;
            m_appSearch = needle;
            m_appFilter = "all";
            m_activePage = 1;
            if (auto *cur = win()) {
                cur->set_app_search_text(slint::SharedString(needle));
                cur->set_app_filter(slint::SharedString("all"));
                cur->set_active_page(1);
            }
            refreshApps();
        });
    }

    void syncWindowWithCachedState()
    {
        auto *w = win();
        if (!w) {
            return;
        }
        refreshServiceState();
        w->set_connected(m_connected);
        w->set_is_portable(m_isPortable);
        w->set_is_headless(m_isHeadless);
        w->set_active_page(m_activePage);
        w->set_filter_enabled(m_filterEnabled);
        w->set_filter_mode(m_filterMode);
        w->set_alerted_apps(m_alertedApps);
        w->set_chart_show_download(m_chartShowDownload);
        w->set_chart_show_upload(m_chartShowUpload);
        if (m_activePage == 0) {
            pushTrafficHistoryToWindow(/*snapScale=*/true);
        }
    }

    void refreshServiceState()
    {
        const bool installed = ApiClient::isServiceInstalled();
        const bool running = ApiClient::isServiceRunning();
        if (auto *w = win()) {
            w->set_service_installed(installed);
            w->set_service_running(running);
        }
    }

    void onConnectionChanged(bool connected)
    {
        m_connected = connected;
        m_tray.updateStatus(m_connected, m_filterEnabled, m_filterMode, m_alertedApps);
        if (auto *w = win()) {
            w->set_connected(connected);
            refreshServiceState();
        }
        if (connected) {
            refreshStatus();
            refreshSettings();
            refreshUpdateStatus();
            refreshSecurityStatus();
            refreshAllForActivePage();
        }
    }

    void onBackendEvent(const std::string &event, const minijson::Value &data)
    {
        if (event == "trafficTick") {
            const int64_t inSpd = data.get("inSpeed").asInt64(0);
            const int64_t outSpd = data.get("outSpeed").asInt64(0);
            const int flows = data.get("activeFlows").asInt(0);
            const int procs = data.get("activeProcs").asInt(0);

            if (inSpd > 0) {
                m_sessionInBytes += inSpd;
            }
            if (outSpd > 0) {
                m_sessionOutBytes += outSpd;
            }

            m_trafficRaw.pop_front();
            m_trafficRaw.push_back(RawTrafficSample { inSpd, outSpd });
            if (m_validTrafficSamples < TrafficHistorySize) {
                ++m_validTrafficSamples;
            }

            if (auto *w = win()) {
                w->set_in_speed_text(slint::SharedString(formatBytesRate(inSpd)));
                w->set_out_speed_text(slint::SharedString(formatBytesRate(outSpd)));
                w->set_active_flows(flows);
                w->set_active_procs(procs);
                if (m_activePage == 0) {
                    pushTrafficHistoryToWindow(/*snapScale=*/false);
                }

                if (m_activePage == 2 && !m_activityPaused && (++m_activityTickCounter % 2 == 0)) {
                    refreshActivity();
                }
                if (m_updateDownloading) {
                    refreshUpdateStatus();
                }
            }
        } else if (event == "statusChanged") {
            applyStatus(data);
        } else if (event == "updateStatus") {
            applyUpdateStatus(data);
        } else if (event == "domainPresetsUpdated") {
            applyDomainPresets(data);
            refreshDomains();
            const std::string err = data.get("lastError").asString();
            if (!err.empty()) {
                showToast(tr("预设更新失败: ", "Preset update failed: ") + err, "danger");
            } else {
                const int added = data.get("lastAddedCount").asInt(0);
                showToast(m_zh
                        ? ("预设增量更新完成，新增 " + std::to_string(added)
                                + " 个域名（已保留您的自定义规则）")
                        : ("Preset incremental update finished: +" + std::to_string(added)
                                + " domains (user rules preserved)"),
                        "success");
            }
        } else if (event == "zonesUpdated") {
            refreshZones();
            const auto &names = data.get("updatedNames").asArray();
            if (!names.empty()) {
                std::string joined;
                for (size_t i = 0; i < names.size(); ++i) {
                    if (i > 0)
                        joined += ", ";
                    joined += names[i].asString();
                }
                showToast(m_zh ? ("威胁情报源已更新: " + joined)
                               : ("Threat feeds updated: " + joined),
                        "success");
            }
        } else if (event == "securityStatus") {
            applySecurityStatus(data);
        } else if (event == "securityAlert") {
            refreshSecurityStatus();
            refreshSecurityAudit();
            showToast(tr("安全防篡改告警: ", "Security Alert: ")
                            + data.get("detail").asString(),
                    "warning");
        } else if (event == "vtReportReady") {
            applyVtReport(data);
        } else if (event == "networkStatus") {
            applyNetworkStatus(data);
        } else if (event == "portsChanged") {
            applyPortRules(data);
        } else if (event == "riskAlert") {
            const int appId = data.get("appId").asInt(0);
            const std::string name = data.get("name").asString();
            const std::string path = data.get("path").asString();
            const std::string notes = data.get("notes").asString();
            const std::string parentName = data.get("parentName").asString();
            const std::string cmdline = data.get("cmdline").asString();
            const std::string remoteInfo = data.get("remoteInfo").asString();
            const std::string sha256 = data.get("sha256").asString();

            m_tray.showBalloon(m_zh ? L"ZeroWall 智能风险告警" : L"ZeroWall Smart Risk Alert",
                    utf8ToWide(name + ": " + notes));

            showMainWindow();
            if (auto *w = win()) {
                w->set_alert_app_id(appId);
                w->set_alert_app_name(slint::SharedString(name));
                w->set_alert_app_path(slint::SharedString(path));
                w->set_alert_app_notes(slint::SharedString(notes));
                w->set_alert_parent_name(slint::SharedString(parentName));
                w->set_alert_cmdline(slint::SharedString(cmdline));
                w->set_alert_remote_info(slint::SharedString(remoteInfo));
                w->set_alert_sha256(slint::SharedString(sha256));
                w->set_show_risk_alert(true);
            }
            refreshStatus();
        }
    }

    void pushTrafficHistoryToWindow(bool snapScale = false)
    {
        auto *w = win();
        if (!w || m_activePage != 0)
            return;

        int64_t observedVisiblePeak = 0;
        int64_t sumIn = 0;
        int64_t sumOut = 0;
        const size_t total = m_trafficRaw.size();
        const size_t validCount = std::min(total, m_validTrafficSamples);
        const size_t validStart = total - validCount;

        for (size_t i = 0; i < total; ++i) {
            const auto &s = m_trafficRaw[i];
            if (m_chartShowDownload) {
                observedVisiblePeak = std::max(observedVisiblePeak, s.inSpeed);
            }
            if (m_chartShowUpload) {
                observedVisiblePeak = std::max(observedVisiblePeak, s.outSpeed);
            }
            if (i >= validStart) {
                sumIn += std::max<int64_t>(0, s.inSpeed);
                sumOut += std::max<int64_t>(0, s.outSpeed);
            }
        }

        const int64_t targetScale = ZeroWallChart::computeNiceTrafficScale(observedVisiblePeak);
        m_displayScaleMax = snapScale
                ? targetScale
                : ZeroWallChart::smoothTrafficScale(m_displayScaleMax, targetScale);
        const int64_t scaleMax = std::max<int64_t>(1024LL, m_displayScaleMax);

        const int64_t avgDenom = std::max<int64_t>(1, static_cast<int64_t>(validCount));
        w->set_traffic_peak_text(slint::SharedString(formatBytesRate(observedVisiblePeak)));
        w->set_traffic_scale_top_text(slint::SharedString(ZeroWallChart::formatAxisRate(scaleMax)));
        w->set_traffic_mid_text(slint::SharedString(ZeroWallChart::formatAxisRate(scaleMax / 2)));
        w->set_traffic_avg_text(slint::SharedString("↓ " + formatBytesRate(sumIn / avgDenom)
                + " · ↑ " + formatBytesRate(sumOut / avgDenom)));
        w->set_session_total_text(slint::SharedString("↓ " + formatBytesTotal(m_sessionInBytes)
                + " · ↑ " + formatBytesTotal(m_sessionOutBytes)));

        // Mode 0: Native GPU-Vector Cubic Bezier SVG Paths (Zero bitmap, zero mosaic at any DPI)
        if (m_chartMode == 0) {
            const auto dlPaths = ZeroWallChart::buildMonotoneCurvePaths(
                    m_trafficRaw, /*isDownload=*/true, scaleMax);
            const auto ulPaths = ZeroWallChart::buildMonotoneCurvePaths(
                    m_trafficRaw, /*isDownload=*/false, scaleMax);

            w->set_traffic_dl_stroke_path(slint::SharedString(dlPaths.strokePath));
            w->set_traffic_dl_area_path(slint::SharedString(dlPaths.areaPath));
            w->set_traffic_dl_last_ratio(dlPaths.lastRatio);
            w->set_traffic_ul_stroke_path(slint::SharedString(ulPaths.strokePath));
            w->set_traffic_ul_area_path(slint::SharedString(ulPaths.areaPath));
            w->set_traffic_ul_last_ratio(ulPaths.lastRatio);

            const bool createModel = (!m_trafficModel || m_trafficModel->row_count() != total);
            std::vector<TrafficSample> initialSamples;
            if (createModel) {
                initialSamples.reserve(total);
            }

            for (size_t i = 0; i < total; ++i) {
                const auto &s = m_trafficRaw[i];
                TrafficSample ts;
                ts.in_ratio = static_cast<float>(std::clamp(
                        static_cast<double>(s.inSpeed) / static_cast<double>(scaleMax), 0.0, 1.0));
                ts.out_ratio = static_cast<float>(std::clamp(
                        static_cast<double>(s.outSpeed) / static_cast<double>(scaleMax), 0.0, 1.0));
                ts.has_in = (s.inSpeed > 0);
                ts.has_out = (s.outSpeed > 0);
                ts.in_text = slint::SharedString(formatBytesRate(s.inSpeed));
                ts.out_text = slint::SharedString(formatBytesRate(s.outSpeed));
                const size_t secsAgo = (total > 1) ? (total - 1 - i) : 0;
                ts.age_text = slint::SharedString(secsAgo == 0
                                ? (m_zh ? "现在" : "Now")
                                : ("-" + std::to_string(secsAgo) + "s"));
                if (createModel) {
                    initialSamples.push_back(std::move(ts));
                } else {
                    m_trafficModel->set_row_data(i, ts);
                }
            }

            if (createModel) {
                m_trafficModel = std::make_shared<slint::VectorModel<TrafficSample>>(
                        std::move(initialSamples));
                w->set_traffic_history(m_trafficModel);
            }
        }

        // Mode 1: 30-Bucket Explicit-X Top-Rounded Vector Bars (always updated when in Bar Mode or first init)
        if (m_chartMode == 1 || !m_trafficBarsModel) {
            const auto buckets = ZeroWallChart::buildBarBuckets(
                    m_trafficRaw, scaleMax, ZeroWallChart::BarBucketCount);
            const size_t bCount = buckets.size();
            const bool createBars =
                    (!m_trafficBarsModel || m_trafficBarsModel->row_count() != bCount);
            std::vector<TrafficSample> initialBars;
            if (createBars) {
                initialBars.reserve(bCount);
            }

            for (size_t i = 0; i < bCount; ++i) {
                const auto &b = buckets[i];
                TrafficSample ts;
                ts.in_ratio = b.inRatio;
                ts.out_ratio = b.outRatio;
                ts.has_in = (b.inSpeed > 0);
                ts.has_out = (b.outSpeed > 0);
                ts.in_text = slint::SharedString(formatBytesRate(b.inSpeed));
                ts.out_text = slint::SharedString(formatBytesRate(b.outSpeed));
                if (b.endSecAgo == 0) {
                    ts.age_text = slint::SharedString(m_zh ? "现在" : "Now");
                } else {
                    ts.age_text = slint::SharedString(
                            "-" + std::to_string(b.startSecAgo) + "~-" + std::to_string(b.endSecAgo)
                            + "s");
                }
                if (createBars) {
                    initialBars.push_back(std::move(ts));
                } else {
                    m_trafficBarsModel->set_row_data(i, ts);
                }
            }

            if (createBars) {
                m_trafficBarsModel = std::make_shared<slint::VectorModel<TrafficSample>>(
                        std::move(initialBars));
                w->set_traffic_bars(m_trafficBarsModel);
            }
        }
    }

    void applyStatus(const minijson::Value &r)
    {
        m_filterEnabled = r.get("filterEnabled").asBool(true);
        m_filterMode = r.get("filterMode").asInt(3);
        m_alertedApps = r.get("alertedApps").asInt(0);
        m_blockTraffic = r.get("blockTraffic").asInt(0);
        m_isHeadless = r.get("isHeadless").asBool(false);
        const std::string netProf = r.get("networkProfile").asString("home");
        m_networkProfileInt = (netProf == "public") ? 2 : (netProf == "work") ? 1 : 0;
        m_tray.updateStatus(m_connected, m_filterEnabled, m_filterMode, m_alertedApps,
                m_blockTraffic, m_networkProfileInt);

        auto *w = win();
        if (!w)
            return;

        const std::string ver = r.get("version").asString();
        if (!ver.empty()) {
            w->set_app_version(slint::SharedString(ver));
        }
        w->set_net_active_profile(slint::SharedString(netProf));
        w->set_active_port_rules_count(r.get("activePortRulesCount").asInt(0));
        const std::string noiseSpec = r.get("noisePortsSpec").asString();
        if (!noiseSpec.empty()) {
            w->set_history_noise_ports_spec(slint::SharedString(noiseSpec));
        }
        w->set_is_headless(m_isHeadless);
        w->set_filter_enabled(m_filterEnabled);
        w->set_filter_mode(m_filterMode);
        w->set_block_traffic(r.get("blockTraffic").asInt(0));
        w->set_paused_minutes_left(r.get("pausedMinutesLeft").asInt(0));
        w->set_has_nrpt_rule(r.get("hasNrptRule").asBool(false));
        w->set_wfp_active(r.get("wfpActive").asBool(false));
        w->set_smart_risk_guard(r.get("smartRiskGuard").asBool(true));
        w->set_trust_all_valid_signed(r.get("trustAllValidSigned").asBool(true));
        w->set_winfw_enabled(r.get("winFwEnabled").asBool(false));
        w->set_total_apps(r.get("totalApps").asInt(0));
        w->set_allowed_apps(r.get("allowedApps").asInt(0));
        w->set_blocked_apps(r.get("blockedApps").asInt(0));
        w->set_alerted_apps(m_alertedApps);
        w->set_in_speed_text(slint::SharedString(formatBytesRate(r.get("inSpeed").asInt64(0))));
        w->set_out_speed_text(slint::SharedString(formatBytesRate(r.get("outSpeed").asInt64(0))));
        w->set_active_flows(r.get("activeFlows").asInt(0));
        w->set_active_procs(r.get("activeProcs").asInt(0));
    }

    void applySettings(const minijson::Value &r)
    {
        auto *w = win();
        if (!w)
            return;
        w->set_smart_risk_guard(r.get("smartRiskGuard").asBool(true));
        w->set_trust_all_valid_signed(r.get("trustAllValidSigned").asBool(true));
        w->set_trust_microsoft_signed(r.get("trustMicrosoftSigned").asBool(true));
        w->set_trust_signed_publishers(r.get("trustSignedPublishers").asBool(false));
        w->set_winfw_enabled(r.get("winFirewallEnabled").asBool(false));
        w->set_boot_filter(r.get("bootFilter").asBool(false));
        w->set_stealth_mode(r.get("stealthMode").asBool(false));
        w->set_filter_local_net(r.get("filterLocalNet").asBool(false));
        w->set_auto_run(r.get("autoRunMode").asInt(0) > 0);
        w->set_service_installed(r.get("isServiceInstalled").asBool(false));
        w->set_service_running(r.get("isServiceRunning").asBool(false));
    }

    void refreshAllForActivePage()
    {
        if (!m_connected)
            return;
        refreshStatus();
        if (m_activePage == 1) {
            refreshApps();
        } else if (m_activePage == 2) {
            refreshActivity();
        } else if (m_activePage == 3) {
            refreshConnections();
            refreshStats();
        } else if (m_activePage == 4) {
            refreshDomains();
            refreshDomainPresets();
            refreshZones();
            refreshAllowIps();
        } else if (m_activePage == 5) {
            refreshNetworkStatus();
            refreshPorts();
            refreshListeningPorts();
        } else if (m_activePage == 6) {
            refreshSettings();
            refreshUpdateStatus();
            refreshSecurityStatus();
            refreshSecurityAudit();
        }
    }

    void refreshStatus()
    {
        m_api.callAsync("status.get", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applyStatus(res); });
                    }
                });
    }

    void pushAppsToWindow()
    {
        auto *w = win();
        if (!w)
            return;
        std::vector<AppItem> list = m_appsCache;
        if (m_appSort == "name") {
            std::stable_sort(list.begin(), list.end(), [](const AppItem &a, const AppItem &b) {
                return toLowerAscii(std::string(a.name)) < toLowerAscii(std::string(b.name));
            });
        } else if (m_appSort == "blocked") {
            std::stable_sort(list.begin(), list.end(), [](const AppItem &a, const AppItem &b) {
                if (a.blocked != b.blocked)
                    return a.blocked > b.blocked;
                return toLowerAscii(std::string(a.name)) < toLowerAscii(std::string(b.name));
            });
        } else {
            // "alerts": alerted first, then blocked, then name
            std::stable_sort(list.begin(), list.end(), [](const AppItem &a, const AppItem &b) {
                if (a.alerted != b.alerted)
                    return a.alerted > b.alerted;
                return toLowerAscii(std::string(a.name)) < toLowerAscii(std::string(b.name));
            });
        }
        w->set_apps(std::make_shared<slint::VectorModel<AppItem>>(std::move(list)));
    }

    void refreshApps()
    {
        minijson::Value p = minijson::Value::object();
        p.set("search", m_appSearch);
        p.set("filter", m_appFilter);
        p.set("limit", 250);
        p.set("withSignatures", true);

        m_api.callAsync("apps.list", p,
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        m_appsCache.clear();
                        for (const auto &v : res.get("items").asArray()) {
                            AppItem item;
                            item.app_id = v.get("appId").asInt(0);
                            item.name = slint::SharedString(v.get("name").asString());
                            item.path = slint::SharedString(v.get("originPath").asString());
                            item.notes = slint::SharedString(
                                    sanitizeSingleLineText(v.get("notes").asString(), 512));
                            item.blocked = v.get("blocked").asBool(false);
                            item.alerted = v.get("alerted").asBool(false);
                            item.is_wildcard = v.get("isWildcard").asBool(false);
                            item.is_signed = v.get("isSigned").asBool(false);
                            item.is_signature_valid = v.get("isSignatureValid").asBool(false);
                            item.publisher = slint::SharedString(v.get("publisher").asString());
                            item.lan_only = v.get("lanOnly").asBool(false);
                            item.block_inbound = v.get("blockInbound").asBool(false);
                            item.block_outbound = v.get("blockOutbound").asBool(false);
                            item.has_filters = v.get("hasFilters").asBool(false);
                            item.has_speed_limit = v.get("outLimitId").asInt(0) > 0;
                            item.has_timer = v.get("hasTimer").asBool(false);
                            m_appsCache.push_back(std::move(item));
                        }
                        pushAppsToWindow();
                    });
                });
    }

    void pushActivityToWindow()
    {
        auto *w = win();
        if (!w)
            return;

        const std::string q = toLowerAscii(m_activitySearch);
        std::vector<const CachedActivityProc *> filtered;
        filtered.reserve(m_activityCache.size());
        for (const auto &c : m_activityCache) {
            if (!q.empty()) {
                const bool hit = containsIcase(std::string(c.item.name), q)
                        || containsIcase(std::string(c.item.path), q)
                        || containsIcase(std::string(c.item.top_remote), q)
                        || containsIcase(std::string(c.item.cmdline), q)
                        || containsIcase(std::to_string(c.item.pid), q);
                if (!hit)
                    continue;
            }
            filtered.push_back(&c);
        }

        std::stable_sort(filtered.begin(), filtered.end(),
                [this](const CachedActivityProc *a, const CachedActivityProc *b) {
                    if (m_activitySort == "in")
                        return a->inSpeed > b->inSpeed;
                    if (m_activitySort == "out")
                        return a->outSpeed > b->outSpeed;
                    if (m_activitySort == "flows")
                        return a->flowCount > b->flowCount;
                    if (m_activitySort == "total")
                        return a->totalBytes > b->totalBytes;
                    return (a->inSpeed + a->outSpeed) > (b->inSpeed + b->outSpeed);
                });

        std::vector<ActivityProcItem> procs;
        procs.reserve(filtered.size());
        for (const auto *c : filtered) {
            procs.push_back(c->item);
        }
        w->set_activity_procs(
                std::make_shared<slint::VectorModel<ActivityProcItem>>(std::move(procs)));
    }

    void refreshActivity()
    {
        m_api.callAsync("activity.snapshot", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        m_activityCache.clear();
                        for (const auto &v : res.get("procs").asArray()) {
                            CachedActivityProc cp;
                            ActivityProcItem &p = cp.item;
                            p.pid = v.get("pid").asInt(0);
                            p.app_id = v.get("appId").asInt(0);
                            p.name = slint::SharedString(v.get("name").asString());
                            p.path = slint::SharedString(v.get("path").asString());
                            p.parent_name = slint::SharedString(v.get("parentName").asString());
                            p.cmdline = slint::SharedString(
                                    sanitizeSingleLineText(v.get("cmdline").asString(), 1024));
                            cp.inSpeed = v.get("inSpeed").asInt64(0);
                            cp.outSpeed = v.get("outSpeed").asInt64(0);
                            cp.totalBytes =
                                    v.get("inBytes").asInt64(0) + v.get("outBytes").asInt64(0);
                            cp.flowCount = v.get("flowCount").asInt(0);
                            p.speed_in_text = slint::SharedString(formatBytesRate(cp.inSpeed));
                            p.speed_out_text = slint::SharedString(formatBytesRate(cp.outSpeed));
                            p.total_text = slint::SharedString(formatBytesTotal(cp.totalBytes));
                            p.flow_count = cp.flowCount;

                            const auto &flows = v.get("flows").asArray();
                            if (!flows.empty()) {
                                const auto &f = flows[0];
                                std::string host = f.get("remoteHost").asString();
                                if (host.empty()) {
                                    host = f.get("remoteIp").asString();
                                }
                                std::string endpoint = f.get("proto").asString() + " " + host + ":"
                                        + std::to_string(f.get("remotePort").asInt(0));
                                p.top_remote = slint::SharedString(endpoint);
                            }
                            m_activityCache.push_back(std::move(cp));
                        }
                        pushActivityToWindow();
                    });
                });
    }

    void exportConnectionsCsv()
    {
        if (m_connectionsCache.empty()) {
            showToast(tr("当前没有可导出的连接日志", "No connection logs to export"), "warning");
            return;
        }
        const std::wstring path = browseSaveCsv(m_zh);
        if (path.empty()) {
            return;
        }
        FILE *fp = nullptr;
        _wfopen_s(&fp, path.c_str(), L"wb");
        if (!fp) {
            showToast(tr("无法写入导出文件", "Failed to write CSV file"), "danger");
            return;
        }
        // UTF-8 BOM for clean Excel rendering of Chinese text
        static const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
        std::fwrite(bom, 1, 3, fp);
        const char *header = "Time,Action,Direction,Protocol,App,RemoteEndpoint,RemoteIP,Reason,Path\r\n";
        std::fwrite(header, 1, std::strlen(header), fp);

        for (const auto &c : m_connectionsCache) {
            std::string line = csvEscape(std::string(c.time_text)) + ","
                    + csvEscape(c.blocked ? "Blocked" : "Allowed") + ","
                    + csvEscape(c.inbound ? "Inbound" : "Outbound") + ","
                    + csvEscape(std::string(c.proto)) + ","
                    + csvEscape(std::string(c.app_name)) + ","
                    + csvEscape(std::string(c.remote_endpoint)) + ","
                    + csvEscape(std::string(c.remote_ip)) + ","
                    + csvEscape(std::string(c.reason)) + ","
                    + csvEscape(std::string(c.path)) + "\r\n";
            std::fwrite(line.data(), 1, line.size(), fp);
        }
        std::fclose(fp);
        showToast(m_zh ? ("已导出 " + std::to_string(m_connectionsCache.size()) + " 条连接日志到 CSV")
                       : ("Exported " + std::to_string(m_connectionsCache.size())
                               + " rows to CSV"),
                "success");
    }

    void refreshConnections()
    {
        minijson::Value p = minijson::Value::object();
        p.set("search", m_historySearch);
        p.set("filter", m_historyFilter);
        p.set("limit", 250);

        m_api.callAsync("connections.list", p,
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        auto *w = win();
                        if (!w)
                            return;
                        m_connectionsCache.clear();
                        for (const auto &v : res.get("items").asArray()) {
                            ConnectionLogItem c;
                            c.conn_id = v.get("connId").asInt(0);
                            c.time_text = slint::SharedString(v.get("timeText").asString());
                            c.app_name = slint::SharedString(v.get("appName").asString());
                            c.path = slint::SharedString(v.get("path").asString());
                            c.proto = slint::SharedString(v.get("proto").asString());
                            c.inbound = v.get("inbound").asBool(false);
                            c.blocked = v.get("blocked").asBool(false);
                            c.alerted = v.get("alerted").asBool(false);
                            const std::string ip = v.get("remoteIp").asString();
                            std::string host = v.get("remoteHost").asString();
                            if (host.empty()) {
                                host = ip;
                            }
                            const int rport = v.get("remotePort").asInt(0);
                            c.remote_endpoint = slint::SharedString(
                                    host + ":" + std::to_string(rport));
                            c.remote_ip = slint::SharedString(ip);
                            c.reason = slint::SharedString(
                                    sanitizeSingleLineText(v.get("reason").asString(), 512));
                            m_connectionsCache.push_back(std::move(c));
                        }
                        w->set_history_noise_ignore(res.get("noiseIgnoreEnabled").asBool(true));
                        const std::string nspec = res.get("noisePortsSpec").asString();
                        if (!nspec.empty()) {
                            w->set_history_noise_ports_spec(slint::SharedString(nspec));
                        }
                        w->set_history_skipped_noise(res.get("skippedNoiseCount").asInt(0));
                        w->set_history_connections(
                                std::make_shared<slint::VectorModel<ConnectionLogItem>>(
                                        m_connectionsCache));
                    });
                });
    }

    void refreshNetworkStatus()
    {
        m_api.callAsync("network.status", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applyNetworkStatus(res); });
                    }
                });
    }

    void applyNetworkStatus(const minijson::Value &r)
    {
        const std::string prof = r.get("activeProfile").asString("home");
        m_networkProfileInt = (prof == "public") ? 2 : (prof == "work") ? 1 : 0;
        m_tray.updateStatus(m_connected, m_filterEnabled, m_filterMode, m_alertedApps,
                m_blockTraffic, m_networkProfileInt);

        auto *w = win();
        if (!w)
            return;

        w->set_net_active_profile(slint::SharedString(prof));
        w->set_net_active_key(slint::SharedString(r.get("activeNetworkKey").asString()));
        w->set_net_primary_name(slint::SharedString(r.get("primaryName").asString()));
        w->set_net_primary_desc(slint::SharedString(r.get("primaryDescription").asString()));
        w->set_net_primary_kind(slint::SharedString(r.get("primaryKind").asString("ethernet")));
        w->set_net_primary_ipv4(slint::SharedString(r.get("primaryIpv4").asString()));
        w->set_net_primary_gateway(slint::SharedString(r.get("primaryGateway").asString()));
        w->set_net_primary_subnet(slint::SharedString(r.get("primarySubnet").asString()));
        w->set_net_auto_follow(r.get("autoFollowNetwork").asBool(true));
        w->set_net_auto_stealth(r.get("autoStealthOnPublic").asBool(true));
        w->set_net_block_inbound(r.get("blockInboundOnPublic").asBool(true));
        w->set_net_effective_block_in(r.get("effectiveBlockInbound").asBool(false));

        std::vector<slint::SharedString> subnets;
        for (const auto &v : r.get("trustedSubnets").asArray()) {
            subnets.emplace_back(v.asString());
        }
        w->set_net_trusted_subnets(
                std::make_shared<slint::VectorModel<slint::SharedString>>(std::move(subnets)));

        std::vector<NetworkAdapterItem> adapters;
        for (const auto &v : r.get("adapters").asArray()) {
            NetworkAdapterItem a;
            a.id = slint::SharedString(v.get("id").asString());
            a.friendly_name = slint::SharedString(v.get("friendlyName").asString());
            a.description = slint::SharedString(v.get("description").asString());
            a.kind = slint::SharedString(v.get("kind").asString("other"));
            a.ipv4 = slint::SharedString(v.get("ipv4").asString());
            a.ipv6 = slint::SharedString(v.get("ipv6").asString());
            a.gateway = slint::SharedString(v.get("gateway").asString());
            a.subnet_cidr = slint::SharedString(v.get("subnetCidr").asString());
            a.is_primary = v.get("isPrimary").asBool(false);
            adapters.push_back(std::move(a));
        }
        w->set_net_adapters(
                std::make_shared<slint::VectorModel<NetworkAdapterItem>>(std::move(adapters)));

        std::vector<KnownNetworkItem> known;
        for (const auto &v : r.get("knownNetworks").asArray()) {
            KnownNetworkItem kn;
            kn.key = slint::SharedString(v.get("key").asString());
            kn.label = slint::SharedString(v.get("label").asString());
            kn.profile = slint::SharedString(v.get("profile").asString("home"));
            known.push_back(std::move(kn));
        }
        w->set_net_known(std::make_shared<slint::VectorModel<KnownNetworkItem>>(std::move(known)));
    }

    void refreshPorts()
    {
        m_api.callAsync("ports.list", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applyPortRules(res); });
                    }
                });
    }

    void applyPortRules(const minijson::Value &r)
    {
        auto *w = win();
        if (!w)
            return;

        std::vector<PortServiceItem> list;
        for (const auto &v : r.get("rules").asArray()) {
            PortServiceItem p;
            p.id = slint::SharedString(v.get("id").asString());
            const std::string nameZh = v.get("nameZh").asString();
            const std::string nameEn = v.get("name").asString();
            p.name = slint::SharedString((m_zh && !nameZh.empty()) ? nameZh : nameEn);
            const std::string descZh = v.get("descriptionZh").asString();
            const std::string descEn = v.get("description").asString();
            p.description = slint::SharedString((m_zh && !descZh.empty()) ? descZh : descEn);
            p.risk_level = slint::SharedString(v.get("riskLevel").asString("medium"));
            p.protocol = slint::SharedString(v.get("protocol").asString("tcp"));
            p.ports = slint::SharedString(v.get("ports").asString());
            p.direction = slint::SharedString(v.get("direction").asString("in"));
            p.action = slint::SharedString(v.get("action").asString("lan_only"));
            p.builtin = v.get("builtin").asBool(false);
            p.enabled = v.get("enabled").asBool(false);
            list.push_back(std::move(p));
        }
        w->set_port_rules(std::make_shared<slint::VectorModel<PortServiceItem>>(std::move(list)));
    }

    void refreshListeningPorts()
    {
        m_api.callAsync("ports.listening", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        auto *w = win();
                        if (!w)
                            return;
                        const std::string filterLower =
                                toLowerAscii(std::string(w->get_listen_search()));
                        std::vector<ListeningPortItem> list;
                        for (const auto &v : res.get("items").asArray()) {
                            ListeningPortItem item;
                            item.proto = slint::SharedString(v.get("proto").asString("TCP"));
                            item.local_address =
                                    slint::SharedString(v.get("localAddress").asString());
                            item.local_port = v.get("localPort").asInt(0);
                            item.pid = v.get("pid").asInt(0);
                            item.process_name =
                                    slint::SharedString(v.get("processName").asString());
                            item.exe_path = slint::SharedString(v.get("exePath").asString());
                            item.matched_action =
                                    slint::SharedString(v.get("matchedAction").asString());
                            item.matched_rule_name =
                                    slint::SharedString(v.get("matchedRuleName").asString());

                            if (!filterLower.empty()) {
                                const std::string hay = std::string(item.proto) + " "
                                        + std::string(item.local_address) + ":"
                                        + std::to_string(item.local_port) + " "
                                        + std::string(item.process_name) + " "
                                        + std::string(item.exe_path);
                                if (!containsIcase(hay, filterLower))
                                    continue;
                            }
                            list.push_back(std::move(item));
                        }
                        w->set_listening_ports(
                                std::make_shared<slint::VectorModel<ListeningPortItem>>(
                                        std::move(list)));
                    });
                });
    }

    void exportConfigBackup()
    {
        m_api.callAsync("config.export", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &err) {
                    slint::invoke_from_event_loop([this, ok, res, err] {
                        if (!ok) {
                            showToast(tr("导出配置失败: ", "Backup export failed: ") + err,
                                    "danger");
                            return;
                        }
                        const std::string jsonText = res.get("jsonText").asString();
                        const std::wstring path = browseSaveJsonBackup(m_zh);
                        if (path.empty())
                            return;
                        FILE *fp = nullptr;
                        _wfopen_s(&fp, path.c_str(), L"wb");
                        if (!fp) {
                            showToast(tr("无法写入备份文件", "Cannot write backup file"), "danger");
                            return;
                        }
                        std::fwrite(jsonText.data(), 1, jsonText.size(), fp);
                        std::fclose(fp);
                        showToast(tr("已导出 ZeroWall 配置备份（含 SHA-256 校验）",
                                          "ZeroWall configuration backup exported"),
                                "success");
                    });
                });
    }

    void importConfigBackup()
    {
        const std::wstring path = browseOpenJsonBackup(m_zh);
        if (path.empty())
            return;
        FILE *fp = nullptr;
        _wfopen_s(&fp, path.c_str(), L"rb");
        if (!fp) {
            showToast(tr("无法读取备份文件", "Cannot read backup file"), "danger");
            return;
        }
        std::string content;
        char buf[8192];
        size_t n = 0;
        while ((n = std::fread(buf, 1, sizeof(buf), fp)) > 0) {
            content.append(buf, n);
            if (content.size() > 8 * 1024 * 1024)
                break;
        }
        std::fclose(fp);

        minijson::Value p = minijson::Value::object();
        p.set("jsonText", content);
        p.set("dryRun", true);
        m_api.callAsync("config.import", p,
                [this, content](bool ok, const minijson::Value &res, const std::string &err) {
                    slint::invoke_from_event_loop([this, ok, content, res, err] {
                        if (!ok) {
                            showToast(tr("备份文件校验失败: ", "Invalid backup file: ") + err,
                                    "danger");
                            return;
                        }
                        m_pendingBackupJson = content;
                        const std::string ver = res.get("appVersion").asString("?");
                        const std::string exported = res.get("exportedAt").asString();
                        const int apps = res.get("appsCount").asInt(0);
                        const int doms = res.get("domainsCount").asInt(0);
                        const int ips = res.get("allowIpsCount").asInt(0);
                        const int ports = res.get("activePortRulesCount").asInt(0);
                        const int subs = res.get("trustedSubnetsCount").asInt(0);

                        if (auto *w = win()) {
                            w->set_confirm_action(slint::SharedString("import-config-backup"));
                            w->set_confirm_title(slint::SharedString(
                                    tr("确认导入 ZeroWall 配置备份", "Confirm Backup Restore")));
                            const std::string msg = m_zh
                                    ? ("SHA-256 完整性校验已通过（来源版本 v" + ver
                                            + (exported.empty() ? "" : (" · " + exported))
                                            + "）。\n包含：程序规则 " + std::to_string(apps)
                                            + " 条、域名规则 " + std::to_string(doms)
                                            + " 条、IP 例外 " + std::to_string(ips)
                                            + " 条、启用端口策略 " + std::to_string(ports)
                                            + " 条、信任子网 " + std::to_string(subs)
                                            + " 条。\n确认恢复并覆盖对应配置？")
                                    : ("SHA-256 verified (ZeroWall v" + ver
                                            + (exported.empty() ? "" : (" · " + exported))
                                            + ").\nContains: " + std::to_string(apps) + " apps, "
                                            + std::to_string(doms) + " domains, "
                                            + std::to_string(ips) + " allow IPs, "
                                            + std::to_string(ports) + " active port rules, "
                                            + std::to_string(subs)
                                            + " trusted subnets.\nProceed with restore?");
                            w->set_confirm_message(slint::SharedString(msg));
                            w->set_confirm_label(slint::SharedString(
                                    tr("立即恢复", "Restore Now")));
                            w->set_confirm_danger(false);
                            w->set_show_confirm(true);
                        }
                    });
                });
    }

    void executeConfirmedBackupImport()
    {
        if (m_pendingBackupJson.empty())
            return;
        const std::string content = std::move(m_pendingBackupJson);
        m_pendingBackupJson.clear();

        minijson::Value p = minijson::Value::object();
        p.set("jsonText", content);
        m_api.callAsync("config.import", p,
                [this](bool ok, const minijson::Value &res, const std::string &err) {
                    slint::invoke_from_event_loop([this, ok, res, err] {
                        if (ok) {
                            const int apps = res.get("importedApps").asInt(0);
                            const int doms = res.get("importedDomains").asInt(0);
                            refreshAllForActivePage();
                            refreshStatus();
                            showToast(m_zh
                                            ? ("备份已无损恢复（程序 " + std::to_string(apps)
                                                    + " 条，域名 " + std::to_string(doms) + " 条）")
                                            : ("Backup restored (" + std::to_string(apps)
                                                    + " apps, " + std::to_string(doms)
                                                    + " domains)"),
                                    "success");
                        } else {
                            showToast(tr("恢复备份失败: ", "Restore failed: ") + err, "danger");
                        }
                    });
                });
    }

    void refreshStats()
    {
        minijson::Value p = minijson::Value::object();
        p.set("period", m_statsPeriod);
        p.set("limit", 30);

        m_api.callAsync("stats.topApps", p,
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        auto *w = win();
                        if (!w)
                            return;
                        const int64_t grand = res.get("grandTotalBytes").asInt64(0);
                        w->set_stats_grand_total(slint::SharedString(formatBytesTotal(grand)));

                        const auto &arr = res.get("items").asArray();
                        int64_t maxApp = 1;
                        for (const auto &v : arr) {
                            maxApp = std::max(maxApp, v.get("totalBytes").asInt64(0));
                        }

                        std::vector<StatTopAppItem> list;
                        list.reserve(arr.size());
                        for (const auto &v : arr) {
                            StatTopAppItem s;
                            s.app_name = slint::SharedString(v.get("appName").asString());
                            s.path = slint::SharedString(v.get("path").asString());
                            const int64_t inB = v.get("inBytes").asInt64(0);
                            const int64_t outB = v.get("outBytes").asInt64(0);
                            const int64_t tot = v.get("totalBytes").asInt64(0);
                            s.in_text = slint::SharedString(formatBytesTotal(inB));
                            s.out_text = slint::SharedString(formatBytesTotal(outB));
                            s.total_text = slint::SharedString(formatBytesTotal(tot));
                            s.ratio = static_cast<float>(std::clamp(
                                    static_cast<double>(tot) / static_cast<double>(maxApp),
                                    0.02, 1.0));
                            s.in_ratio = tot > 0
                                    ? static_cast<float>(std::clamp(
                                            static_cast<double>(inB) / static_cast<double>(tot),
                                            0.0, 1.0))
                                    : 0.5f;
                            if (grand > 0) {
                                char pctBuf[16];
                                std::snprintf(pctBuf, sizeof(pctBuf), "%.1f%%",
                                        (static_cast<double>(tot) * 100.0)
                                                / static_cast<double>(grand));
                                s.pct_text = slint::SharedString(pctBuf);
                            }
                            list.push_back(std::move(s));
                        }
                        w->set_stats_top_apps(
                                std::make_shared<slint::VectorModel<StatTopAppItem>>(
                                        std::move(list)));
                    });
                });
    }

    void pushDomainsToWindow()
    {
        auto *w = win();
        if (!w)
            return;

        const std::string rq = toLowerAscii(m_domainRuleSearch);
        std::vector<DomainRuleItem> filteredRules;
        for (const auto &r : m_domainRulesCache) {
            if (m_domainRuleFilter == "allow" && r.blocked)
                continue;
            if (m_domainRuleFilter == "block" && (!r.blocked || r.audit_only))
                continue;
            if (m_domainRuleFilter == "audit" && (!r.blocked || !r.audit_only))
                continue;
            if (!containsIcase(std::string(r.domain), rq))
                continue;
            filteredRules.push_back(r);
        }
        w->set_domain_rules(
                std::make_shared<slint::VectorModel<DomainRuleItem>>(std::move(filteredRules)));

        const std::string dq = toLowerAscii(m_dnsStreamSearch);
        std::vector<RecentDnsItem> filteredDns;
        for (const auto &e : m_recentDnsCache) {
            if (!dq.empty()) {
                const bool hit = containsIcase(std::string(e.domain), dq)
                        || containsIcase(std::string(e.process_name), dq)
                        || containsIcase(std::string(e.ips_text), dq);
                if (!hit)
                    continue;
            }
            filteredDns.push_back(e);
        }
        w->set_recent_dns(
                std::make_shared<slint::VectorModel<RecentDnsItem>>(std::move(filteredDns)));
    }

    void applyDomains(const minijson::Value &res)
    {
        auto *w = win();
        if (!w)
            return;

        w->set_dns_etw_active(res.get("etwActive").asBool(false));

        m_domainRulesCache.clear();
        for (const auto &v : res.get("rules").asArray()) {
            DomainRuleItem r;
            r.domain = slint::SharedString(v.get("domain").asString());
            r.blocked = v.get("blocked").asBool(true);
            r.enabled = v.get("enabled").asBool(true);
            r.audit_only = v.get("auditOnly").asBool(false);
            r.hit_count = v.get("hitCount").asInt(0);
            r.resolved_count = v.get("resolvedCount").asInt(0);
            m_domainRulesCache.push_back(std::move(r));
        }

        if (!m_dnsStreamPaused) {
            m_recentDnsCache.clear();
            for (const auto &v : res.get("recentDns").asArray()) {
                RecentDnsItem e;
                e.time_text = slint::SharedString(v.get("timeText").asString());
                e.process_name = slint::SharedString(v.get("processName").asString());
                e.domain = slint::SharedString(v.get("domain").asString());
                e.ips_text = slint::SharedString(v.get("ipsText").asString());
                e.matched_action = slint::SharedString(v.get("matchedAction").asString());
                m_recentDnsCache.push_back(std::move(e));
            }
        }
        pushDomainsToWindow();
    }

    void refreshDomains()
    {
        m_api.callAsync("domains.list", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applyDomains(res); });
                    }
                });
    }

    void pushDomainPresetsToWindow()
    {
        if (auto *w = win()) {
            w->set_domain_presets(
                    std::make_shared<slint::VectorModel<DomainPresetItem>>(m_domainPresetsCache));
        }
    }

    void applyDomainPresets(const minijson::Value &res)
    {
        auto *w = win();
        if (!w)
            return;

        w->set_preset_version(res.get("presetVersion").asInt(1));
        w->set_preset_updated_at(slint::SharedString(res.get("updatedAt").asString()));
        w->set_preset_interval_days(res.get("intervalDays").asInt(7));
        w->set_preset_updating(res.get("updating").asBool(false));
        w->set_preset_last_update_text(slint::SharedString(res.get("lastUpdateText").asString()));

        m_domainPresetsCache.clear();
        for (const auto &v : res.get("categories").asArray()) {
            DomainPresetItem p;
            const std::string cid = v.get("id").asString();
            p.id = slint::SharedString(cid);
            std::string name = m_zh ? v.get("nameZh").asString() : v.get("name").asString();
            if (name.empty()) {
                name = v.get("name").asString();
            }
            std::string desc =
                    m_zh ? v.get("descriptionZh").asString() : v.get("description").asString();
            if (desc.empty()) {
                desc = v.get("description").asString();
            }
            p.name = slint::SharedString(name);
            p.description = slint::SharedString(desc);
            p.domains_preview = slint::SharedString(v.get("domainsPreview").asString());
            p.recommended_protect = v.get("recommendedProtect").asBool(false);
            p.domain_count = v.get("domainCount").asInt(0);
            p.applied_action = slint::SharedString(v.get("appliedAction").asString());
            p.expanded = m_expandedPresets.count(cid) > 0;
            m_domainPresetsCache.push_back(std::move(p));
        }
        pushDomainPresetsToWindow();
    }

    void refreshDomainPresets()
    {
        m_api.callAsync("domains.presets", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applyDomainPresets(res); });
                    }
                });
    }

    void applyUpdateStatus(const minijson::Value &res)
    {
        const std::string state = res.get("state").asString("idle");
        m_updateDownloading = (state == "downloading");

        auto *w = win();
        if (!w)
            return;

        w->set_update_latest_version(slint::SharedString(res.get("latestVersion").asString()));
        w->set_update_has_new(res.get("hasUpdate").asBool(false));
        w->set_update_state(slint::SharedString(state));
        w->set_update_progress(res.get("progressPercent").asInt(0));
        w->set_update_release_notes(slint::SharedString(res.get("releaseNotes").asString()));
        w->set_update_release_url(slint::SharedString(res.get("releaseUrl").asString()));
        w->set_update_sha256_verified(res.get("sha256Verified").asBool(false));
        w->set_update_error(slint::SharedString(res.get("error").asString()));
        w->set_update_interval_days(res.get("intervalDays").asInt(1));
        w->set_update_last_check(slint::SharedString(res.get("lastCheckText").asString()));
    }

    void refreshUpdateStatus()
    {
        m_api.callAsync("update.status", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applyUpdateStatus(res); });
                    }
                });
    }

    void refreshZones()
    {
        m_api.callAsync("zones.list", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        auto *w = win();
                        if (!w)
                            return;
                        std::set<std::string> subscribedCodes;
                        std::vector<ZoneConfiguredItem> configured;
                        for (const auto &v : res.get("configured").asArray()) {
                            ZoneConfiguredItem z;
                            z.zone_id = v.get("zoneId").asInt(0);
                            z.name = slint::SharedString(v.get("name").asString());
                            const std::string code = v.get("sourceCode").asString();
                            z.source_code = slint::SharedString(code);
                            z.enabled = v.get("enabled").asBool(true);
                            z.address_count = v.get("addressCount").asInt(0);
                            z.global_block = v.get("globalBlock").asBool(false);
                            subscribedCodes.insert(code);
                            configured.push_back(std::move(z));
                        }

                        std::vector<ZoneCatalogItem> catalog;
                        for (const auto &v : res.get("catalog").asArray()) {
                            ZoneCatalogItem c;
                            const std::string code = v.get("code").asString();
                            c.code = slint::SharedString(code);
                            c.title = slint::SharedString(v.get("title").asString());
                            c.zone_type = slint::SharedString(v.get("zoneType").asString());
                            c.risk_level = slint::SharedString(v.get("riskLevel").asString());
                            const std::string warn =
                                    m_zh ? v.get("warningZh").asString() : v.get("warning").asString();
                            c.warning = slint::SharedString(warn);
                            c.subscribed = subscribedCodes.count(code) > 0;
                            catalog.push_back(std::move(c));
                        }

                        w->set_zones_configured(
                                std::make_shared<slint::VectorModel<ZoneConfiguredItem>>(
                                        std::move(configured)));
                        w->set_zones_catalog(
                                std::make_shared<slint::VectorModel<ZoneCatalogItem>>(
                                        std::move(catalog)));
                    });
                });
    }

    void applyAllowIps(const minijson::Value &res)
    {
        auto *w = win();
        if (!w)
            return;
        std::vector<slint::SharedString> items;
        for (const auto &v : res.get("items").asArray()) {
            items.emplace_back(v.asString());
        }
        w->set_allow_ips(
                std::make_shared<slint::VectorModel<slint::SharedString>>(std::move(items)));
    }

    void refreshAllowIps()
    {
        m_api.callAsync("netguard.allowList", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applyAllowIps(res); });
                    }
                });
    }

    void addAllowIpInternal(const std::string &ipText, bool reRunDiag)
    {
        if (ipText.empty()) {
            return;
        }
        minijson::Value p = minijson::Value::object();
        p.set("ip", ipText);
        m_api.callAsync("netguard.addAllowIp", p,
                [this, reRunDiag](bool ok, const minijson::Value &res, const std::string &err) {
                    slint::invoke_from_event_loop([this, ok, reRunDiag, res, err] {
                        if (ok) {
                            applyAllowIps(res);
                            if (auto *cur = win()) {
                                cur->set_new_allow_ip(slint::SharedString(""));
                                if (reRunDiag) {
                                    cur->set_diag_can_whitelist(false);
                                }
                            }
                            showToast(tr("已加入全局放行例外并即时生效（优先于黑名单）",
                                    "Added to global IP allowlist (overrides blocklists)"));
                        } else {
                            showToast(tr("添加失败: ", "Failed to add IP: ") + err);
                        }
                    });
                });
    }

    void refreshSettings()
    {
        m_api.callAsync("settings.get", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applySettings(res); });
                    }
                });
    }

    void refreshSecurityStatus()
    {
        m_api.callAsync("security.status", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applySecurityStatus(res); });
                    }
                });
    }

    void applySecurityStatus(const minijson::Value &r)
    {
        auto *w = win();
        if (!w || !r.isObject())
            return;
        w->set_sec_process_hardened(r.get("processHardened").asBool(false));
        w->set_sec_ipc_auth(r.get("ipcMutualAuthActive").asBool(true));
        w->set_sec_ipc_blocked(r.get("ipcBlockedAttempts").asInt(0));
        w->set_sec_wfp_guard(r.get("wfpTamperGuardActive").asBool(false));
        w->set_sec_wfp_heals(r.get("wfpTamperHealCount").asInt(0));
        w->set_sec_tamper_enabled(r.get("tamperProtectionEnabled").asBool(true));
        w->set_sec_password_enabled(r.get("passwordEnabled").asBool(false));
        w->set_sec_unlocked(r.get("unlocked").asBool(true));
        w->set_sec_lock_timeout(r.get("lockTimeoutMinutes").asInt(15));
        w->set_sec_seal_valid(r.get("configSealValid").asBool(true));
        w->set_sec_seal_message(slint::SharedString(r.get("configSealMessage").asString()));
        w->set_sec_audit_valid(r.get("auditChainValid").asBool(true));
        w->set_sec_audit_count(r.get("auditEntryCount").asInt(0));
        w->set_vt_configured(r.get("vtConfigured").asBool(false));
        w->set_vt_masked_key(slint::SharedString(r.get("vtMaskedKey").asString()));
        w->set_vt_cached_count(r.get("vtCachedCount").asInt(0));
    }

    void refreshSecurityAudit(bool notifyToast = false)
    {
        minijson::Value p = minijson::Value::object();
        p.set("limit", 25);
        m_api.callAsync("security.auditList", p,
                [this, notifyToast](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res, notifyToast] {
                        auto *w = win();
                        if (!w || !res.isObject())
                            return;
                        const bool valid = res.get("chainValid").asBool(true);
                        const int total = res.get("totalCount").asInt(0);
                        w->set_sec_audit_valid(valid);
                        w->set_sec_audit_count(total);

                        std::vector<SecurityAuditItem> rows;
                        for (const auto &v : res.get("items").asArray()) {
                            SecurityAuditItem it;
                            it.seq = v.get("seq").asInt(0);
                            const time_t ts = static_cast<time_t>(v.get("timestamp").asInt64(0));
                            struct tm localTm = {};
                            char tbuf[32] = {};
                            if (ts > 0 && localtime_s(&localTm, &ts) == 0) {
                                std::strftime(tbuf, sizeof(tbuf), "%m-%d %H:%M:%S", &localTm);
                            }
                            it.time_text = slint::SharedString(tbuf);
                            it.severity = slint::SharedString(v.get("severity").asString("info"));
                            it.category = slint::SharedString(v.get("category").asString());
                            it.detail = slint::SharedString(v.get("detail").asString());
                            rows.push_back(std::move(it));
                        }
                        w->set_sec_audit_items(
                                std::make_shared<slint::VectorModel<SecurityAuditItem>>(
                                        std::move(rows)));

                        if (notifyToast) {
                            showToast(valid
                                    ? (m_zh ? ("审计哈希链校验通过（" + std::to_string(total)
                                                      + " 条完整无篡改）")
                                            : ("Audit hash chain verified ("
                                                      + std::to_string(total) + " intact entries)"))
                                    : tr("警告：检测到安全审计链损坏或被篡改！",
                                            "Warning: security audit hash chain integrity failed!"),
                                    valid ? "success" : "danger");
                        }
                    });
                });
    }

    void applyVtReport(const minijson::Value &r)
    {
        auto *w = win();
        if (!w || !r.isObject())
            return;
        w->set_vt_rep_type(slint::SharedString(r.get("targetType").asString("file")));
        w->set_vt_rep_target(slint::SharedString(r.get("target").asString()));
        w->set_vt_rep_sha256(slint::SharedString(r.get("sha256").asString()));
        w->set_vt_rep_url(slint::SharedString(r.get("webUrl").asString()));
        w->set_vt_rep_status(slint::SharedString(r.get("status").asString("error")));
        w->set_vt_rep_malicious(r.get("malicious").asInt(0));
        w->set_vt_rep_suspicious(r.get("suspicious").asInt(0));
        w->set_vt_rep_total(r.get("totalEngines").asInt(0));
        w->set_vt_rep_threat(slint::SharedString(r.get("threatLabel").asString()));
        w->set_vt_rep_name(slint::SharedString(r.get("meaningfulName").asString()));
        w->set_vt_rep_error(slint::SharedString(r.get("error").asString()));

        std::vector<slint::SharedString> engines;
        for (const auto &ev : r.get("flaggedEngines").asArray()) {
            engines.emplace_back(ev.asString());
        }
        w->set_vt_rep_engines(
                std::make_shared<slint::VectorModel<slint::SharedString>>(std::move(engines)));
        w->set_show_vt_dialog(true);
    }

    void lookupVtFileInternal(const std::string &path, const std::string &sha256)
    {
        if (auto *w = win()) {
            w->set_vt_rep_type("file");
            w->set_vt_rep_target(slint::SharedString(path.empty() ? sha256 : path));
            w->set_vt_rep_sha256(slint::SharedString(sha256));
            w->set_vt_rep_url("");
            w->set_vt_rep_status("loading");
            w->set_vt_rep_malicious(0);
            w->set_vt_rep_suspicious(0);
            w->set_vt_rep_total(0);
            w->set_vt_rep_threat("");
            w->set_vt_rep_name("");
            w->set_vt_rep_error("");
            w->set_vt_rep_engines(
                    std::make_shared<slint::VectorModel<slint::SharedString>>());
            w->set_show_vt_dialog(true);
        }

        minijson::Value p = minijson::Value::object();
        if (!path.empty())
            p.set("path", path);
        if (!sha256.empty())
            p.set("sha256", sha256);
        m_api.callAsync("vt.lookupFile", p,
                [this](bool ok, const minijson::Value &res, const std::string &err) {
                    slint::invoke_from_event_loop([this, ok, res, err] {
                        if (ok) {
                            applyVtReport(res);
                        } else if (auto *w = win()) {
                            w->set_vt_rep_status("error");
                            w->set_vt_rep_error(slint::SharedString(err));
                        }
                    });
                });
    }

    void lookupVtIpInternal(const std::string &ip)
    {
        if (auto *w = win()) {
            w->set_vt_rep_type("ip");
            w->set_vt_rep_target(slint::SharedString(ip));
            w->set_vt_rep_sha256("");
            w->set_vt_rep_url("");
            w->set_vt_rep_status("loading");
            w->set_vt_rep_malicious(0);
            w->set_vt_rep_suspicious(0);
            w->set_vt_rep_total(0);
            w->set_vt_rep_threat("");
            w->set_vt_rep_name("");
            w->set_vt_rep_error("");
            w->set_vt_rep_engines(
                    std::make_shared<slint::VectorModel<slint::SharedString>>());
            w->set_show_vt_dialog(true);
        }

        minijson::Value p = minijson::Value::object();
        p.set("ip", ip);
        m_api.callAsync("vt.lookupIp", p,
                [this](bool ok, const minijson::Value &res, const std::string &err) {
                    slint::invoke_from_event_loop([this, ok, res, err] {
                        if (ok) {
                            applyVtReport(res);
                        } else if (auto *w = win()) {
                            w->set_vt_rep_status("error");
                            w->set_vt_rep_error(slint::SharedString(err));
                        }
                    });
                });
    }

    void loadWhitelistPresets()
    {
        m_api.callAsync("whitelist.presets", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        m_presetsCache.clear();
                        for (const auto &v : res.get("categories").asArray()) {
                            PresetCategoryCache c;
                            c.id = v.get("id").asString();
                            c.name = v.get("name").asString();
                            c.description = v.get("description").asString();
                            c.selected = v.get("defaultSelected").asBool(false);
                            c.entries = v.get("entries").asArray();
                            m_presetsCache.push_back(std::move(c));
                        }
                        pushPresetsToWindow();
                    });
                });
    }

    void pushPresetsToWindow()
    {
        auto *w = win();
        if (!w)
            return;
        std::vector<PresetCategoryItem> items;
        items.reserve(m_presetsCache.size());
        for (const auto &c : m_presetsCache) {
            PresetCategoryItem item;
            item.id = slint::SharedString(c.id);
            item.name = slint::SharedString(c.name);
            item.description = slint::SharedString(c.description);
            item.entry_count = static_cast<int>(c.entries.size());
            item.selected = c.selected;
            items.push_back(std::move(item));
        }
        w->set_whitelist_presets(
                std::make_shared<slint::VectorModel<PresetCategoryItem>>(std::move(items)));
    }

    void pushScannedToWindow()
    {
        auto *w = win();
        if (!w)
            return;

        const std::string q = toLowerAscii(m_scanSearch);
        m_scannedVisibleIdx.clear();
        std::vector<ScanEntryItem> visible;
        int selectedCount = 0;
        for (size_t i = 0; i < m_scannedCache.size(); ++i) {
            const auto &item = m_scannedCache[i];
            if (item.selected) {
                ++selectedCount;
            }
            if (!q.empty()) {
                const bool hit = containsIcase(std::string(item.name), q)
                        || containsIcase(std::string(item.path), q)
                        || containsIcase(std::string(item.publisher), q);
                if (!hit)
                    continue;
            }
            m_scannedVisibleIdx.push_back(i);
            visible.push_back(item);
        }
        w->set_whitelist_scanned_selected(selectedCount);
        w->set_whitelist_scanned(
                std::make_shared<slint::VectorModel<ScanEntryItem>>(std::move(visible)));
    }

    void showToast(const std::string &msg, const std::string &kind = "info")
    {
        auto *w = win();
        if (!w)
            return;
        const int seq = ++m_toastSeq;
        w->set_toast_kind(slint::SharedString(kind));
        w->set_toast_message(slint::SharedString(msg));
        slint::Timer::single_shot(std::chrono::milliseconds(3500), [this, seq] {
            if (auto *cur = win(); cur && m_toastSeq == seq) {
                cur->set_toast_message(slint::SharedString(""));
            }
        });
    }

private:
    bool m_darkMode = true;
    bool m_zh = true;
    bool m_reducedMotion = false;
    bool m_connected = false;
    bool m_isPortable = false;
    bool m_isHeadless = false;
    bool m_filterEnabled = true;
    bool m_quitting = false;
    bool m_updateDownloading = false;
    bool m_activityPaused = false;
    bool m_dnsStreamPaused = false;
    int m_chartMode = 0;
    bool m_chartShowDownload = true;
    bool m_chartShowUpload = true;
    int64_t m_displayScaleMax = 1024;
    size_t m_validTrafficSamples = 0;
    int m_filterMode = 3;
    int m_alertedApps = 0;
    int m_blockTraffic = 0;
    int m_networkProfileInt = 0;
    std::string m_pendingBackupJson;
    int m_activePage = 0;
    int m_activityTickCounter = 0;
    int m_toastSeq = 0;
    int m_appSearchSeq = 0;
    int m_histSearchSeq = 0;
    int64_t m_sessionInBytes = 0;
    int64_t m_sessionOutBytes = 0;

    WindowGeometry m_winGeom;

    std::string m_appSearch;
    std::string m_appFilter = "all";
    std::string m_appSort = "alerts";
    std::string m_activitySearch;
    std::string m_activitySort = "speed";
    std::string m_historySearch;
    std::string m_historyFilter = "all";
    std::string m_statsPeriod = "today";
    std::string m_domainRuleSearch;
    std::string m_domainRuleFilter = "all";
    std::string m_dnsStreamSearch;
    std::string m_scanSearch;

    std::deque<RawTrafficSample> m_trafficRaw;
    std::shared_ptr<slint::VectorModel<TrafficSample>> m_trafficModel;
    std::shared_ptr<slint::VectorModel<TrafficSample>> m_trafficBarsModel;
    std::vector<AppItem> m_appsCache;
    std::vector<CachedActivityProc> m_activityCache;
    std::vector<ConnectionLogItem> m_connectionsCache;
    std::vector<DomainRuleItem> m_domainRulesCache;
    std::vector<RecentDnsItem> m_recentDnsCache;
    std::vector<DomainPresetItem> m_domainPresetsCache;
    std::set<std::string> m_expandedPresets;
    std::vector<PresetCategoryCache> m_presetsCache;
    std::vector<ScanEntryItem> m_scannedCache;
    std::vector<size_t> m_scannedVisibleIdx;
    std::vector<std::string> m_lastDiagIps;

    ApiClient m_api;
    TrayHost m_tray;
    std::optional<slint::ComponentHandle<AppWindow>> m_window;
};

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR cmdLine, int)
{
    // Apply DLL search path & Exploit Guard process mitigations first
    ZeroWallSecurity::applyProcessHardening(/*isServiceOrHeadless=*/false);

    debugLog("wWinMain: enter");
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\ZeroWallUI_SingleInstance");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        debugLog("wWinMain: already exists");
        if (HWND existing = FindWindowW(nullptr, L"ZeroWall — Smart Firewall")) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        if (mutex) {
            CloseHandle(mutex);
        }
        return 0;
    }

    // Use Slint's ultra-low-RAM software renderer unless overridden by SLINT_BACKEND.
    if (GetEnvironmentVariableW(L"SLINT_BACKEND", nullptr, 0) == 0) {
        debugLog("wWinMain: select_backend winit/software");
        slint::select_backend({ .backend = "winit", .renderer = "software" });
    }

    bool startMinimized = false;
    if (cmdLine) {
        std::wstring args(cmdLine);
        if (args.find(L"--tray") != std::wstring::npos
                || args.find(L"--minimized") != std::wstring::npos) {
            startMinimized = true;
        }
    }

    debugLog("wWinMain: controller.start");
    ZeroWallAppController controller;
    controller.start(startMinimized);

    debugLog("wWinMain: run_event_loop");
    slint::run_event_loop(slint::EventLoopMode::RunUntilQuit);
    debugLog("wWinMain: exit");

    if (mutex) {
        CloseHandle(mutex);
    }
    return 0;
}
