# ZeroWall

**English** | [简体中文](README.zh-CN.md)

**ZeroWall** is a pure user-mode, zero-kernel-driver smart firewall for **Windows 10 (1809+) and Windows 11 (x64 / ARM64)**.

Built entirely on Windows native security APIs — **Windows Filtering Platform (WFP)**, **ETW**, **Policy-based QoS**, **Authenticode**, **CNG**, and optional **Windows Defender Firewall (`INetFwPolicy2`)** — ZeroWall eliminates custom kernel driver BSOD risks while remaining 100% compatible with **HVCI (Memory Integrity)** and **Secure Boot**.

> Download the latest Installer (`setup.exe`) or zero-service Portable (`portable.zip`) build from **[Releases](https://github.com/heyang1743/ZeroWall/releases/latest)** — every GitHub Release ships with `SHA256SUMS.txt`, `VIRUSTOTAL_REPORT.md`, and **GitHub Build Provenance Attestation**.

---

## Key Features

- **Zero Custom Kernel Drivers**: No `.sys` files, no kernel callouts, no test-signing workarounds, zero BSOD risk.
- **Pure User-Mode WFP Engine (Default ON)**: Compiles application, service (`svchost.exe`), IP/CIDR, port, protocol, zone, domain, network-profile, and time-period rules into deterministic 64-bit weighted WFP static filters (`Fwpm*`).
- **Optional Windows Defender Firewall Sync (Default OFF)**: Manual opt-in synchronization with `wf.msc` (`INetFwPolicy2`), strictly isolated under the `"ZeroWall"` rule group and automatically cleaned up when disabled or uninstalled.
- **Adaptive Network Profiles (Home / Work / Public)**:
  - Auto-detects active Ethernet / Wi-Fi / VPN adapters, gateways, and subnets.
  - Switch profiles from the main UI or directly from the system tray; Public networks automatically enforce **Stealth Mode** and block unsolicited external inbound connections via WFP (restoring previous settings when returning to Home/Work).
  - Supports custom **Trusted LAN Subnets (CIDR)**.
- **Ports & System Services Control + Live Listening Ports**:
  - Curated 3-state controls (**Allow / LAN Only / Block**) for high-risk Windows services (SMB `445/137-139`, RDP `3389`, WinRM `5985-5986`, SSH `22`, SSDP/UPnP `1900/2869`, mDNS/LLMNR `5353/5355`, HTTP/HTTPS `80/443`, MSSQL/MySQL/Redis `1433/3306/6379`) plus custom TCP/UDP port ranges.
  - Real-time **Listening Ports** view with owning PID/process, active WFP rule badges, VirusTotal process lookup, and one-click port blocking.
- **Zero-NRPT Passive ETW Domain Filtering & Threat Intelligence**:
  - Passive domain rules (Block / Protect / Audit-Only) powered by `Microsoft-Windows-DNS-Client` ETW without altering system DNS or NRPT.
  - Built-in offline website presets with incremental updates (never overwrites user rules), risk-graded threat intelligence feeds (Spamhaus DROP, Abuse.ch Feodo, FireHOL, etc.), global IP exceptions, and one-click **"Why can't I open this site?"** diagnostics.
- **Smart Risk Guard & VirusTotal Integration**:
  - Offline Authenticode signature verification (embedded + Windows catalog), process lineage (`Parent → Child` + full command line), and 6-dimension behavioral risk scoring.
  - Privacy-first **VirusTotal** lookup by local file SHA-256 or remote IP (never uploads user files automatically), supporting both keyless web links and optional encrypted VT Public API Key with 24-hour local cache.
- **Zero-Trust & Post-Quantum (PQC / CNSA 2.0) Security Hardening**:
  - Process exploit mitigations (`SetDefaultDllDirectories`, `SetProcessMitigationPolicy`, `/guard:cf`, `/CETCOMPAT`, `/HIGHENTROPYVA`, `/NXCOMPAT`).
  - Mutual zero-trust & tamper-evident Named-Pipe IPC (`\\.\pipe\ZeroWallApi`) with SCM `ZeroWallSvc` PID verification, sibling binary SHA-256 verification, per-connection CNSA 2.0 CNG `HMAC-SHA384` challenge-response handshake, strict monotonic anti-replay MAC envelopes, and legacy control pipe disabled in service/headless mode.
  - **PQC & CNSA 2.0 Cryptographic Baseline**: Built-in offline **NIST FIPS 204 `ML-DSA-65` + `ECDSA-P384/SHA-384`** hybrid signature verification for auto-updates (resilient against WebPKI/TLS compromise); fail-closed TLS 1.2+/1.3 + anti-SSRF on all outbound downloads; Authenticode certificate algorithm strength audit in Smart Risk Guard (flagging P-256 / Ed25519 / SHA-1 per NSA PP-26-4956).
  - Live **WFP Tamper Guard** (`FwpmFilterSubscribeChanges0` + 15s integrity watchdog auto-heal), PBKDF2-HMAC-SHA256 (600,000 iterations) **per-connection bound Master Password Lock**, `HMAC-SHA384` **Config Integrity Seal**, and SHA-256 hash-chained **Security Audit Log**.
- **Lossless JSON Config Backup/Restore & Fail-Closed Auto-Updater**:
  - One-click `.json` export/import with SHA-256 integrity verification and dry-run summary preview before restoring.
  - Strict HTTPS GitHub updater with Anti-Rollback, mandatory `SHA256SUMS.txt` verification, and pre-install TOCTOU file lock.
- **Ultra-Lightweight Native Slint C++20 UI (`ZeroWallUI.exe`)**:
  - Bilingual (**English / 简体中文**), Dark & Light themes, frameless Golden-Ratio layout, Reduced Motion toggle, 60s anti-aliased traffic curves, CSV export, broadcast noise-port filtering, and native High-DPI Win32 tray with **Pause 15 min**, **Emergency Lockdown**, and **Network Profile** quick switches.
  - Zero WebView2 / Chromium / Electron dependencies (~9 MB private RAM open, ~3 MB tray-only).

---

## System Requirements

- **OS**: Windows 10 (version 1809+) or Windows 11 (x64 / ARM64)
- **Privileges**: Administrator privileges (or installed `ZeroWallSvc` Windows Service — recommended so daily UI use requires zero UAC elevation)

---

## Quick Start

### Option 1: Installer (Recommended)
1. Download `ZeroWall-*-windows-x64-setup.exe` from **[Releases](https://github.com/heyang1743/ZeroWall/releases/latest)**.
2. Run the setup wizard (English / 简体中文), which installs and starts `ZeroWallSvc`.
3. Launch **ZeroWall** from the Start Menu or system tray.

### Option 2: Zero-Service Portable Mode
1. Download and extract `ZeroWall-*-windows-x64-portable.zip`.
2. Run **`ZeroWallUI.exe`** and click **Start Portable Engine (UAC)**.
3. **Zero Windows Services and zero startup entries are registered.** All settings and rules live in `.\Data\`; exiting the tray cleans up WFP/ETW/QoS state cleanly.

---

## Building from Source

### Prerequisites
- Visual Studio 2022 (Desktop C++ workload / Build Tools)
- Qt 6.8+ (`msvc2022_64`, `qtbase` with `Core`, `Gui`, `Widgets`, `Network`)
- CMake 3.21+ and [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases) (e.g. `v1.19.1`)
- Optional for 7 GoogleTest suites: GoogleTest checkout (`GOOGLETEST_DIR` environment variable)

### 1. Build Backend (`ZeroWall.exe`) & 7 GoogleTest Suites
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
mkdir build\build-win10 && cd build\build-win10
C:\Qt\6.8.3\msvc2022_64\bin\qmake.exe -r -o Makefile ..\..\src\ZeroWall.pro -spec win32-msvc "CONFIG-=qml_debug" "CONFIG+=tests"
jom
```

Deploy Qt runtime DLLs:
```bat
mkdir ..\dist-zerowall
copy ui_bin\ZeroWall.exe ..\dist-zerowall\
C:\Qt\6.8.3\msvc2022_64\bin\windeployqt.exe --release --no-translations --no-opengl-sw ..\dist-zerowall\ZeroWall.exe
```

### 2. Build Native Slint C++20 UI (`ZeroWallUI.exe`)
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cmake -S src\slint_ui -B build\build-slint-ui -G "Visual Studio 17 2022" -A x64 -DCMAKE_PREFIX_PATH=<path-to-slint-sdk>
cmake --build build\build-slint-ui --config Release --parallel
```
Place `build\build-slint-ui\Release\ZeroWallUI.exe` and `slint_cpp.dll` alongside `ZeroWall.exe`.

---

## Security & Responsible Disclosure

See [SECURITY.md](SECURITY.md) for our threat model, PE mitigation guarantees, and vulnerability reporting process.

## License & Upstream Attribution

**ZeroWall** is licensed under the **GNU General Public License v3.0 (GPLv3)** — see [LICENSE](LICENSE) for full terms.

ZeroWall is an independent, user-mode architectural fork based on **[Fort Firewall](https://github.com/tnodir/fort)** by **Nodir Temirkhodjaev** (GPLv3). Major architectural changes in ZeroWall include complete removal of custom kernel drivers (`fortfw.sys`), pure user-mode WFP compilation, ETW/WFP/IPHelper telemetry, Policy-based QoS, Smart Risk Guard, passive ETW domain filtering, adaptive network profiles & port service controls, enterprise self-protection & VirusTotal reporting, and a native Slint C++20 UI.
