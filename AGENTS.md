# AGENTS.md

Guidance for coding agents working on **ZeroWall**.

## Project Overview

**ZeroWall** is a pure user-mode, zero-kernel-driver smart firewall for **Windows 10 (1809+) and Windows 11 (x64 / ARM64)** licensed under **GPLv3**.

- **Backend / Service (`src/ui/`, `src/ui_bin/`, `src/dns/`, `src/common/`)**: Qt 6 (C++20) headless Windows Service (`ZeroWallSvc`) and CLI binary (`ZeroWall.exe`), built with `qmake` + MSVC 2022 (`src/ZeroWall.pro`).
  - **Engine A (Default ON)**: Pure user-mode WFP Management API (`Fwpm*`) static filter compiler (`src/ui/engine/wfp/`).
  - **Engine B (Default OFF, opt-in)**: Windows Defender Firewall (`INetFwPolicy2`) sync under rule group `"ZeroWall"` (`src/ui/engine/winfw/`).
  - **Telemetry & QoS**: ETW + WFP NetEvent + IP Helper (`src/ui/engine/telemetry/`), Policy-based QoS (`src/ui/engine/qos/`).
  - **Smart Protection**: Smart Risk Guard (`src/ui/engine/risk/`), Offline Authenticode verifier (`src/ui/util/codesignutil.*`), Whitelist presets & local scanner (`src/ui/engine/whitelist/`).
  - **Platform Abstraction Layer (`src/ui/platform/`, `src/common/platform/`, `src/slint_ui/src/platform/`)**: Cross-platform PAL interfaces (`IFirewallEngine`, `ISecondaryFirewallSync`, `IQosPolicyEngine`, `ITelemetryProvider`, `ICodeSignVerifier`, `ZeroWallCrypto`, `IIpcClient`, `ITrayHost`, `PlatformFactory`) decoupling core firewall logic from Windows implementations.
  - **Local API**: Named-Pipe JSON-RPC server `\\.\pipe\ZeroWallApi` (`src/ui/rpc/zerowallapiserver.*`).
- **Desktop Frontend (`src/slint_ui/`)**: Native Slint C++20 UI (`ZeroWallUI.exe`, CMake + MSVC 2022) with zero Qt/WebView2 dependency and native Win32 DPI-aware system tray host (`src/slint_ui/src/trayhost.*`).

## Build & Test

### Unified Cross-Platform CMake (Backend + Slint UI + 8 GoogleTest Suites)
```bat
cmake -S . -B build\build-cmake -G "Visual Studio 17 2022" -A x64 -DCMAKE_PREFIX_PATH="C:\Qt\6.8.3\msvc2022_64;D:\fort\build\slint-sdk"
cmake --build build\build-cmake --config Release --parallel
ctest --test-dir build\build-cmake -C Release --output-on-failure
```

### Legacy qmake Backend + 8 GoogleTest Suites (`ZeroWall.exe`)
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
mkdir build\build-win10 && cd build\build-win10
qmake.exe -r -o Makefile ..\..\src\ZeroWall.pro -spec win32-msvc "CONFIG-=qml_debug" "CONFIG+=tests"
jom
```
Run `ActivityTest`, `ConfTest`, `DnsTest`, `LogBufferTest`, `PalTest`, `SecurityTest`, `StatTest`, and `UtilTest` from their respective build subdirectories (requires `GOOGLETEST_DIR`).

### Slint C++ Frontend (`ZeroWallUI.exe`)
```bat
cmake -S src\slint_ui -B build\build-slint-ui -G "Visual Studio 17 2022" -A x64 -DCMAKE_PREFIX_PATH=<path-to-slint-sdk>
cmake --build build\build-slint-ui --config Release --parallel
```

## Coding Conventions
- Format C++ with `src/_clang-format` (100 columns, WebKit-based Qt style).
- Keep the backend free of Qt SQL (use `SqliteDb`/`DbQuery`) and compatible with Qt 6.1+.
- Keep `src/slint_ui/` free of Qt and WebView2 dependencies so UI memory remains minimal (<10 MB private open, <5 MB tray-only).
- Never wait by wall-clock sleeps in unit tests; wait on signals/events.
- Never stop running firewall processes by image name; stop test processes strictly by PID.
