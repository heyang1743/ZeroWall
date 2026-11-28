# ZeroWall

[English](README.md) | **简体中文**

**ZeroWall** 是一款面向 **Windows 10 (1809+) 与 Windows 11 (x64 / ARM64)** 的**纯用户态、零内核驱动**智能防火墙。

完全基于 Windows 原生安全接口构建——**Windows 过滤平台（WFP）**、**ETW 事件追踪**、**基于策略的 QoS 限速**、**Authenticode 数字签名校验**以及可选的 **Windows Defender 防火墙（`INetFwPolicy2`）同步**。彻底消除自定义内核驱动带来的蓝屏（BSOD）风险，同时 100% 原生兼容 **HVCI（内存完整性保护）** 与 **Secure Boot（安全启动）**。

> 前往 **[Releases](https://github.com/heyang1743/ZeroWall/releases/latest)** 下载最新的安装版（`setup.exe`）或绿色便携版（`portable.zip`）。

---

## 核心特性

- **零自定义内核驱动**：无任何 `.sys` 驱动文件，无需关闭安全启动或开启测试签名，彻底告别驱动级蓝屏风险。
- **纯用户态 WFP 静态过滤引擎（默认开启）**：将应用程序、系统服务（`svchost.exe`）、IP/CIDR、端口、协议、区域（Zone）与时间段规则编译为确定性的 64 位权重 WFP 静态过滤规则（`Fwpm*`）。
- **可选 Windows Defender 防火墙同步（默认关闭）**：支持手动按需开启与系统 `wf.msc`（`INetFwPolicy2`）规则同步，严格隔离在 `"ZeroWall"` 规则分组下，关闭或卸载时自动清理干净，不污染系统原有规则。
- **Smart Risk Guard（六维行为风险防护引擎）**：
  - **有效 CA 签名静默放行**：离线校验 PE 内嵌签名与 Windows 系统目录（Catalog）签名，正规商业软件零打扰、拒绝弹窗疲劳。
  - **高危可疑行为精准拦截与告警**：综合评估签名篡改、非 `C:\Windows` 目录下的系统进程伪装、位于 `Temp`/`Downloads`/`Public` 目录的未签名程序、外联 LOLBins（如 `mshta.exe`/`certutil.exe`/`wscript.exe`）、高危 C2 端口以及威胁情报命中。
- **内置白名单预设与本机程序扫描导入**：
  - 内置 6 大常用分类预设（Windows 核心网络、Windows 更新与安全、浏览器、通讯办公、开发工具、影音游戏）。
  - 支持一键扫描本机已有 Windows 防火墙放行项、当前联网进程及已安装软件并按签名筛选导入（绝不覆盖用户手动设置的拦截规则）。
- **内置威胁情报黑名单源（Threat Intelligence Feeds）**：
  - 开箱即用支持 Abuse.ch Feodo Tracker（僵尸网络 C2）、Spamhaus DROP、Tor Exit Nodes、HaGeZi Threat Intelligence & Multi PRO、FireHOL、WindowsSpyBlocker、OISD 及 StevenBlack Hosts。
- **无驱动实时遥测与流量监控**：基于 ETW（`Microsoft-Windows-Kernel-Network` / `Kernel-Process`）、WFP NetEvent 与 IP Helper 快照实现按进程/连接维度的实时流量与速率监测。
- **应用级上行限速**：基于 Windows 原生 Policy-based QoS（`MSFT_NetQosPolicySettingData`）实现按应用上行带宽限制。
- **极简低内存原生 Slint C++ 界面（`ZeroWallUI.exe`）**：
  - 原生 C++20 编译的现代深/浅双主题界面，零 WebView2 / Chromium / Electron 体积与内存负担（窗口打开私有内存 ~9.4 MB，最小化到托盘后自动释放窗体缓冲，仅占 ~3.1 MB）。
  - 通过本地命名管道 JSON-RPC（`\\.\pipe\ZeroWallApi`）与后台服务 `ZeroWallSvc` 彻底解耦。
  - 原生高分满幅 Win32 系统托盘图标，并支持自动检测服务状态与一键 UAC 启动恢复。

---

## 系统要求

- **操作系统**：Windows 10（1809 及以上）或 Windows 11（x64 / ARM64）
- **运行权限**：管理 WFP、ETW 与 QoS 策略需要管理员权限，或安装并运行内置的 `ZeroWallSvc` Windows 服务（推荐，日常打开 UI 无需提权）

---

## 快速使用

### 方式 1：安装版（推荐）
1. 从 [Releases](https://github.com/heyang1743/ZeroWall/releases/latest) 下载 `ZeroWall-1.0.0-windows-x64-setup.exe`。
2. 运行安装向导（支持简体中文），自动安装并启动 `ZeroWallSvc` 后台服务。
3. 安装完成后自动打开 **ZeroWall** 主界面。

### 方式 2：便携版（零服务、零残留）
1. 下载并解压 `ZeroWall-1.0.0-windows-x64-portable.zip`。
2. 双击运行 **`ZeroWallUI.exe`**。
3. 点击顶部 **Start Portable Engine (UAC)** 启动临时无头保护引擎（**不会注册任何 Windows 服务或开机自启项**，退出托盘时自动清理 WFP 规则并退出，直接删除文件夹即可彻底卸载）。

---

## 从源码构建

### 构建环境
- Visual Studio 2022（C++ 桌面开发工作负载 / Build Tools）
- Qt 6.8+（`msvc2022_64`，需包含 `Core`、`Gui`、`Widgets`、`Network`）
- CMake 3.21+ 与 [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases)（如 `v1.19.1`）
- （可选，仅单元测试）GoogleTest（配置 `GOOGLETEST_DIR` 环境变量）

### 1. 构建后端服务（`ZeroWall.exe`）与单元测试
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
mkdir build\build-win10
cd build\build-win10
C:\Qt\6.8.3\msvc2022_64\bin\qmake.exe -r -o Makefile ..\..\src\ZeroWall.pro -spec win32-msvc "CONFIG-=qml_debug" "CONFIG+=tests"
jom
```

部署 Qt 运行时依赖：
```bat
mkdir ..\dist-zerowall
copy ui_bin\ZeroWall.exe ..\dist-zerowall\
C:\Qt\6.8.3\msvc2022_64\bin\windeployqt.exe --release --no-translations ..\dist-zerowall\ZeroWall.exe
```

### 2. 构建 Slint C++ 前端（`ZeroWallUI.exe`）
将 [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases) 解压至本地目录后执行：
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cmake -S src\slint_ui -B build\build-slint-ui -G "Visual Studio 17 2022" -A x64 -DCMAKE_PREFIX_PATH=<path-to-slint-sdk>
cmake --build build\build-slint-ui --config Release --parallel
```
产物位于 `build\build-slint-ui\Release\ZeroWallUI.exe` 与 `slint_cpp.dll`，将其与 `ZeroWall.exe` 放在同一目录即可运行。

---

## 开源协议与上游致谢

**ZeroWall** 基于 **GNU General Public License v3.0 (GPLv3)** 协议开源，完整条款请参见 [LICENSE](LICENSE)。

ZeroWall 是基于 **Nodir Temirkhodjaev** 开发的 **[Fort Firewall](https://github.com/tnodir/fort)**（GPLv3 协议）构建的独立纯用户态架构分支。ZeroWall（2026）的核心架构演进包括：
- 彻底移除自定义内核 WFP 驱动（`fortfw.sys`）、驱动加载器、IOCTL 通信及 Windows 7 目标；
- 全新实现纯用户态 WFP 规则编译器、可选 Windows Defender 防火墙同步引擎、ETW/WFP/IPHelper 遥测层与 Policy-based QoS 限速器；
- 新增 Smart Risk Guard 行为风险评分引擎、离线 Authenticode 签名验证、内置白名单预设/本机扫描导入及多套威胁情报黑名单源；
- 新增基于 Slint C++20 与 Named-Pipe JSON-RPC 架构的原生超低内存桌面界面 `ZeroWallUI.exe`。

部分界面功能图标沿用了上游包含的 FatCow / Silk 图标集素材。
