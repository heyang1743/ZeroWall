# ZeroWall

**English** | [简体中文](README.zh-CN.md)

**ZeroWall** is a pure user-mode, zero-kernel-driver smart firewall for **Windows 10 (1809+) and Windows 11 (x64 / ARM64)**.

Built entirely on Windows native security APIs — **Windows Filtering Platform (WFP)**, **ETW**, **Policy-based QoS**, **Authenticode**, and optional **Windows Defender Firewall (`INetFwPolicy2`)** — ZeroWall eliminates custom kernel driver BSOD risks while remaining 100% compatible with **HVCI (Memory Integrity)** and **Secure Boot**.

> Download the latest Installer or Portable build from **[Releases](https://github.com/heyang1743/ZeroWall/releases/latest)**.

---

## Key Features

- **Zero Custom Kernel Drivers**: No `.sys` files, no kernel callouts, no test-signing workarounds, zero BSOD risk.
- **Pure User-Mode WFP Engine (Default ON)**: Compiles application, service (`svchost.exe`), IP/CIDR, port, protocol, zone, and time-period rules into deterministic 64-bit weighted WFP static filters (`Fwpm*`).
- **Optional Windows Defender Firewall Sync (Default OFF)**: Manual opt-in synchronization with `wf.msc` (`INetFwPolicy2`), strictly isolated under the `"ZeroWall"` rule group and automatically cleaned up when disabled or uninstalled.
- **Smart Risk Guard (6-Dimension Behavioral Risk Engine)**:
  - Silently trusts validly CA-signed commercial software (offline Authenticode embedded + Windows catalog verification, zero alert fatigue).
  - Automatically scores and flags genuinely suspicious executables (tampered signatures, Windows system process spoofing outside `C:\Windows`, unsigned binaries in `Temp`/`Downloads`/`Public`, external LOLBins such as `mshta.exe`/`certutil.exe`/`wscript.exe`, high-risk C2 ports, and threat-intelligence hits).
- **Built-in Whitelist Presets & Local Machine Importer**:
  - Pre-configured categories for Windows Core Networking, Windows Update, Web Browsers, Communication/Office, Developer Tools, and Media/Gaming.
  - One-click scan & import from existing Windows Defender Firewall allow rules, active network processes, and installed applications (never overwrites user Block rules).
- **Built-in Threat Intelligence Zone Feeds**:
  - Supports Abuse.ch Feodo Tracker (Botnet C2), Spamhaus DROP, Tor Exit Nodes, HaGeZi Threat Intelligence & Multi PRO, FireHOL, WindowsSpyBlocker, OISD, and StevenBlack Hosts.
- **Zero-Driver Telemetry & Traffic Graphs**: Real-time per-process and per-flow monitoring via ETW (`Microsoft-Windows-Kernel-Network` / `Kernel-Process`), WFP NetEvents, and IP Helper snapshots.
- **Outbound Speed Limiting**: Built-in Policy-based QoS (`MSFT_NetQosPolicySettingData`) upload throttling per application.
- **Ultra-Lightweight Native Slint C++ UI (`ZeroWallUI.exe`)**:
  - Modern dark/light Fluent desktop interface compiled natively to C++20 (zero WebView2 / Chromium / Electron bloat).
  - Decoupled from the `ZeroWallSvc` backend via a local Named-Pipe JSON-RPC bridge (`\\.\pipe\ZeroWallApi`).
  - Crisp full-bleed High-DPI Win32 system tray icon; closing the window releases the UI framebuffer so tray-only RAM drops to single-digit megabytes.
- **Automatic Service Recovery**: UI client detects if `ZeroWallSvc` is stopped and automatically prompts UAC to start it.

---

## System Requirements

- **OS**: Windows 10 (version 1809+) or Windows 11 (x64 / ARM64)
- **Privileges**: Administrator privileges (or installed `ZeroWallSvc` Windows Service) to manage WFP, ETW, and QoS policies

---

## Building from Source

### Prerequisites
- Visual Studio 2022 (Desktop C++ workload / Build Tools)
- Qt 6.8+ (`msvc2022_64`, `qtbase` with `Core`, `Gui`, `Widgets`, `Network`)
- Optional for unit tests: GoogleTest checkout (`GOOGLETEST_DIR` environment variable)

### Build Steps (x64)
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
mkdir build\build-win10
cd build\build-win10
C:\Qt\6.8.3\msvc2022_64\bin\qmake.exe -r -o Makefile ..\..\src\ZeroWall.pro -spec win32-msvc "CONFIG-=qml_debug" "CONFIG+=tests"
jom
```

Deploy Qt runtime DLLs for standalone testing:
```bat
mkdir ..\dist-zerowall
copy ui_bin\ZeroWall.exe ..\dist-zerowall\
C:\Qt\6.8.3\msvc2022_64\bin\windeployqt.exe --release --no-translations ..\dist-zerowall\ZeroWall.exe
```

### Build Steps — Slint C++ UI (`ZeroWallUI.exe`)
Download the [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases) (e.g. `v1.19.1`) into `build\slint-sdk`, then run:
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cmake -S src\slint_ui -B build\build-slint-ui -G "Visual Studio 17 2022" -A x64 -DCMAKE_PREFIX_PATH=<path-to-slint-sdk>
cmake --build build\build-slint-ui --config Release --parallel
```
Output: `build\build-slint-ui\Release\ZeroWallUI.exe` + `slint_cpp.dll` (place alongside `ZeroWall.exe`).

---

## License & Upstream Attribution

**ZeroWall** is licensed under the **GNU General Public License v3.0 (GPLv3)** — see [LICENSE](LICENSE) for full terms.

ZeroWall is an independent, user-mode architectural fork based on **[Fort Firewall](https://github.com/tnodir/fort)** by **Nodir Temirkhodjaev** (licensed under GPLv3). Major architectural changes made in ZeroWall (2026) include:
- Complete removal of the custom kernel WFP driver (`fortfw.sys`), driver loader, IOCTL transport, and Windows 7 targets;
- New pure user-mode WFP rule compiler, optional Windows Defender Firewall backend, ETW/WFP/IPHelper telemetry layer, and Policy-based QoS rate limiter;
- New Smart Risk Guard behavioral scoring engine, offline Authenticode verification, whitelist presets/local importer, and additional threat-intelligence zone feeds.

UI action icons include assets from the FatCow / Silk icon collections retained from upstream.
