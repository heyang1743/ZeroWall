#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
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
#include "trayhost.h"

namespace {

constexpr size_t TrafficHistorySize = 40;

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

struct PresetCategoryCache
{
    std::string id;
    std::string name;
    std::string description;
    bool selected = false;
    minijson::Array entries;
};

struct RawTrafficSample
{
    int64_t inSpeed = 0;
    int64_t outSpeed = 0;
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
        if (!m_window) {
            createWindow();
        }
        if (auto *w = win()) {
            debugLog("showMainWindow: calling w->show()");
            w->show();
            debugLog("showMainWindow: after w->show()");
            syncWindowWithCachedState();
            TrayHost::styleTopLevelWindow(m_darkMode);
            refreshAllForActivePage();
            debugLog("showMainWindow: done");
        }
    }

    void releaseWindow()
    {
        if (auto *w = win()) {
            w->hide();
            m_window.reset();
            SetProcessWorkingSetSize(GetCurrentProcess(), static_cast<SIZE_T>(-1),
                    static_cast<SIZE_T>(-1));
        }
    }

private:
    AppWindow *win()
    {
        return m_window ? m_window->operator->() : nullptr;
    }

    void createWindow()
    {
        m_window.emplace(AppWindow::create());
        auto *w = win();

        w->global<Theme>().set_dark_mode(m_darkMode);

        // Close button hides to tray and destroys the Slint window to keep tray RAM < 5 MB
        w->window().on_close_requested([this]() {
            if (!m_quitting) {
                slint::invoke_from_event_loop([this] { releaseWindow(); });
            }
            return slint::CloseRequestResponse::HideWindow;
        });

        w->on_page_selected([this](int page) {
            m_activePage = page;
            refreshAllForActivePage();
        });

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
                                showToast("Filter mode updated");
                            } else {
                                showToast("Error: " + err);
                            }
                        });
                    });
        });

        w->on_refresh_apps([this](slint::SharedString search, slint::SharedString filter) {
            m_appSearch = std::string(search);
            m_appFilter = std::string(filter);
            refreshApps();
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
                                showToast("Program rule updated");
                            } else {
                                showToast("Error: " + err);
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
                                showToast("Program removed");
                            } else {
                                showToast("Error: " + err);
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
                                showToast("Alerts cleared");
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
                                showToast("Imported " + std::to_string(count)
                                        + " trusted preset rules");
                                refreshStatus();
                                refreshApps();
                            } else {
                                showToast("Import failed: " + err);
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

        w->on_toggle_scanned([this](int idx, bool val) {
            if (idx >= 0 && static_cast<size_t>(idx) < m_scannedCache.size()) {
                m_scannedCache[static_cast<size_t>(idx)].selected = val;
                pushScannedToWindow();
            }
        });

        w->on_select_all_valid_signed([this]() {
            for (auto &item : m_scannedCache) {
                item.selected = item.is_signature_valid;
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
                                showToast("Imported " + std::to_string(count) + " local programs");
                                refreshStatus();
                                refreshApps();
                            } else {
                                showToast("Import failed: " + err);
                            }
                        });
                    });
        });

        w->on_refresh_activity([this]() { refreshActivity(); });

        w->on_block_process_path([this](slint::SharedString path) {
            minijson::Value p = minijson::Value::object();
            p.set("path", std::string(path));
            p.set("action", "block");
            m_api.callAsync("apps.addPath", p,
                    [this](bool ok, const minijson::Value &, const std::string &err) {
                        slint::invoke_from_event_loop([this, ok, err] {
                            if (ok) {
                                showToast("Process blocked in WFP");
                                refreshStatus();
                            } else {
                                showToast("Block failed: " + err);
                            }
                        });
                    });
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
                                showToast("Subscribed & started downloading feed");
                                refreshZones();
                            } else {
                                showToast("Subscribe failed: " + err);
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
                                showToast("Feed removed");
                            });
                        }
                    });
        });

        w->on_update_all_zones([this]() {
            m_api.callAsync("zones.updateAll", minijson::Value::object(),
                    [this](bool ok, const minijson::Value &, const std::string &) {
                        slint::invoke_from_event_loop([this, ok] {
                            showToast(ok ? "Updating all threat intelligence feeds..."
                                         : "Failed to start feed updater");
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
                                showToast("Setting saved");
                            } else {
                                showToast("Failed: " + err);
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
                                showToast("Startup preference updated");
                            });
                        }
                    });
        });

        w->on_start_portable_engine([this]() {
            showToast("Starting temporary portable engine (no Windows Service registered)...");
            std::thread([this] {
                ApiClient::requestStartPortableBackend();
                slint::invoke_from_event_loop([this] { refreshServiceState(); });
            }).detach();
        });

        w->on_start_service([this]() {
            showToast("Requesting Administrator privileges to start ZeroWallSvc...");
            std::thread([this] {
                ApiClient::requestStartService();
                slint::invoke_from_event_loop([this] { refreshServiceState(); });
            }).detach();
        });

        w->on_stop_service([this]() {
            showToast("Requesting Administrator privileges to stop ZeroWallSvc...");
            std::thread([this] {
                ApiClient::requestStopService();
                slint::invoke_from_event_loop([this] {
                    refreshServiceState();
                    showToast("ZeroWallSvc stopped");
                });
            }).detach();
        });

        w->on_install_service([this]() {
            showToast("Requesting Administrator privileges to install ZeroWallSvc...");
            std::thread([this] {
                if (ApiClient::requestInstallService()) {
                    ApiClient::requestStartService();
                }
                slint::invoke_from_event_loop([this] { refreshServiceState(); });
            }).detach();
        });

        w->on_uninstall_service([this]() {
            showToast("Requesting Administrator privileges to uninstall ZeroWallSvc...");
            std::thread([this] {
                ApiClient::requestUninstallService();
                slint::invoke_from_event_loop([this] {
                    refreshServiceState();
                    showToast("ZeroWallSvc removed cleanly");
                });
            }).detach();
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
        pushTrafficHistoryToWindow();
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

            m_trafficRaw.pop_front();
            m_trafficRaw.push_back(RawTrafficSample { inSpd, outSpd });

            if (auto *w = win()) {
                w->set_in_speed_text(slint::SharedString(formatBytesRate(inSpd)));
                w->set_out_speed_text(slint::SharedString(formatBytesRate(outSpd)));
                w->set_active_flows(flows);
                w->set_active_procs(procs);
                pushTrafficHistoryToWindow();

                if (m_activePage == 2 && (++m_activityTickCounter % 2 == 0)) {
                    refreshActivity();
                }
            }
        } else if (event == "statusChanged") {
            applyStatus(data);
        } else if (event == "riskAlert") {
            const int appId = data.get("appId").asInt(0);
            const std::string name = data.get("name").asString();
            const std::string path = data.get("path").asString();
            const std::string notes = data.get("notes").asString();

            m_tray.showBalloon(L"ZeroWall Smart Risk Alert", utf8ToWide(name + ": " + notes));

            showMainWindow();
            if (auto *w = win()) {
                w->set_alert_app_id(appId);
                w->set_alert_app_name(slint::SharedString(name));
                w->set_alert_app_path(slint::SharedString(path));
                w->set_alert_app_notes(slint::SharedString(notes));
                w->set_show_risk_alert(true);
            }
            refreshStatus();
        }
    }

    void pushTrafficHistoryToWindow()
    {
        auto *w = win();
        if (!w)
            return;

        int64_t peak = 1024;
        for (const auto &s : m_trafficRaw) {
            peak = std::max(peak, std::max(s.inSpeed, s.outSpeed));
        }

        std::vector<TrafficSample> samples;
        samples.reserve(m_trafficRaw.size());
        for (const auto &s : m_trafficRaw) {
            TrafficSample ts;
            ts.in_ratio = static_cast<float>(std::min(1.0, static_cast<double>(s.inSpeed) / peak));
            ts.out_ratio =
                    static_cast<float>(std::min(1.0, static_cast<double>(s.outSpeed) / peak));
            samples.push_back(ts);
        }

        w->set_traffic_history(
                std::make_shared<slint::VectorModel<TrafficSample>>(std::move(samples)));
    }

    void applyStatus(const minijson::Value &r)
    {
        m_filterEnabled = r.get("filterEnabled").asBool(true);
        m_filterMode = r.get("filterMode").asInt(3);
        m_alertedApps = r.get("alertedApps").asInt(0);
        m_isHeadless = r.get("isHeadless").asBool(false);
        m_tray.updateStatus(m_connected, m_filterEnabled, m_filterMode, m_alertedApps);

        auto *w = win();
        if (!w)
            return;

        const std::string ver = r.get("version").asString();
        if (!ver.empty()) {
            w->set_app_version(slint::SharedString(ver));
        }
        w->set_is_headless(m_isHeadless);
        w->set_filter_enabled(m_filterEnabled);
        w->set_filter_mode(m_filterMode);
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
            refreshZones();
        } else if (m_activePage == 4) {
            refreshSettings();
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

    void refreshApps()
    {
        minijson::Value p = minijson::Value::object();
        p.set("search", m_appSearch);
        p.set("filter", m_appFilter);
        p.set("limit", 200);
        p.set("withSignatures", true);

        m_api.callAsync("apps.list", p,
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        auto *w = win();
                        if (!w)
                            return;
                        std::vector<AppItem> list;
                        for (const auto &v : res.get("items").asArray()) {
                            AppItem item;
                            item.app_id = v.get("appId").asInt(0);
                            item.name = slint::SharedString(v.get("name").asString());
                            item.path = slint::SharedString(v.get("originPath").asString());
                            item.notes = slint::SharedString(v.get("notes").asString());
                            item.blocked = v.get("blocked").asBool(false);
                            item.alerted = v.get("alerted").asBool(false);
                            item.is_wildcard = v.get("isWildcard").asBool(false);
                            item.is_signed = v.get("isSigned").asBool(false);
                            item.is_signature_valid = v.get("isSignatureValid").asBool(false);
                            item.publisher = slint::SharedString(v.get("publisher").asString());
                            list.push_back(std::move(item));
                        }
                        w->set_apps(std::make_shared<slint::VectorModel<AppItem>>(std::move(list)));
                    });
                });
    }

    void refreshActivity()
    {
        m_api.callAsync("activity.snapshot", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (!ok)
                        return;
                    slint::invoke_from_event_loop([this, res] {
                        auto *w = win();
                        if (!w)
                            return;
                        std::vector<ActivityProcItem> procs;
                        for (const auto &v : res.get("procs").asArray()) {
                            ActivityProcItem p;
                            p.pid = v.get("pid").asInt(0);
                            p.app_id = v.get("appId").asInt(0);
                            p.name = slint::SharedString(v.get("name").asString());
                            p.path = slint::SharedString(v.get("path").asString());
                            p.speed_in_text = slint::SharedString(
                                    formatBytesRate(v.get("inSpeed").asInt64(0)));
                            p.speed_out_text = slint::SharedString(
                                    formatBytesRate(v.get("outSpeed").asInt64(0)));
                            p.total_text = slint::SharedString(formatBytesTotal(
                                    v.get("inBytes").asInt64(0) + v.get("outBytes").asInt64(0)));
                            p.flow_count = v.get("flowCount").asInt(0);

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
                            procs.push_back(std::move(p));
                        }
                        w->set_activity_procs(
                                std::make_shared<slint::VectorModel<ActivityProcItem>>(
                                        std::move(procs)));
                    });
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

    void refreshSettings()
    {
        m_api.callAsync("settings.get", minijson::Value::object(),
                [this](bool ok, const minijson::Value &res, const std::string &) {
                    if (ok) {
                        slint::invoke_from_event_loop([this, res] { applySettings(res); });
                    }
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
        if (auto *w = win()) {
            w->set_whitelist_scanned(
                    std::make_shared<slint::VectorModel<ScanEntryItem>>(m_scannedCache));
        }
    }

    void showToast(const std::string &msg)
    {
        auto *w = win();
        if (!w)
            return;
        const int seq = ++m_toastSeq;
        w->set_toast_message(slint::SharedString(msg));
        slint::Timer::single_shot(std::chrono::milliseconds(3500), [this, seq] {
            if (auto *cur = win(); cur && m_toastSeq == seq) {
                cur->set_toast_message(slint::SharedString(""));
            }
        });
    }

private:
    bool m_darkMode = true;
    bool m_connected = false;
    bool m_isPortable = false;
    bool m_isHeadless = false;
    bool m_filterEnabled = true;
    bool m_quitting = false;
    int m_filterMode = 3;
    int m_alertedApps = 0;
    int m_activePage = 0;
    int m_activityTickCounter = 0;
    int m_toastSeq = 0;

    std::string m_appSearch;
    std::string m_appFilter = "all";

    std::deque<RawTrafficSample> m_trafficRaw;
    std::vector<PresetCategoryCache> m_presetsCache;
    std::vector<ScanEntryItem> m_scannedCache;

    ApiClient m_api;
    TrayHost m_tray;
    std::optional<slint::ComponentHandle<AppWindow>> m_window;
};

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR cmdLine, int)
{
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
