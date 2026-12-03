# ZeroWall

[English](README.md) | **简体中文**

**ZeroWall** 是一款面向 **Windows 10 (1809+) 与 Windows 11 (x64 / ARM64)** 的开源免费（GPLv3）、**纯用户态、零内核驱动**智能防火墙。

完全基于 Windows 原生安全接口构建——**Windows 过滤平台（WFP）**、**ETW 事件追踪**、**基于策略的 QoS 限速**、**Authenticode 离线签名校验**、**CNG 加密接口**以及可选的 **Windows Defender 防火墙（`INetFwPolicy2`）同步**。彻底消除自定义内核驱动带来的蓝屏（BSOD）风险，100% 原生兼容 **HVCI（内存完整性保护）** 与 **Secure Boot（安全启动）**。

> 前往 **[Releases](https://github.com/heyang1743/ZeroWall/releases/latest)** 下载最新的安装版（`setup.exe`）或零服务绿色便携版（`portable.zip`）——每个 GitHub Release 均自动附带 `SHA256SUMS.txt`、`VIRUSTOTAL_REPORT.md` 与 **GitHub Build Provenance 构建证明**。

---

## 核心特性

- **零自定义内核驱动**：不含任何 `.sys` 驱动文件，无需关闭安全启动或开启测试签名，彻底告别驱动级蓝屏风险。
- **纯用户态 WFP 静态过滤引擎（默认开启）**：将程序、系统服务（`svchost.exe`）、IP/CIDR、端口、协议、威胁情报区域（Zone）、域名、网络情景与时间段规则统一编译为确定性的 64 位权重 WFP 静态过滤规则（`Fwpm*`）。
- **可选 Windows Defender 防火墙同步（默认关闭）**：按需手动开启与 `wf.msc`（`INetFwPolicy2`）同步，严格隔离在 `"ZeroWall"` 分组下，关闭或卸载时无残留自动清理。
- **我的网络连接：家庭 / 工作 / 公共情景模式**：
  - 自动识别本机活跃以太网 / Wi-Fi / VPN 网卡、网关与子网 CIDR。
  - 支持在主界面或系统托盘 1 秒切换情景；进入 **公共网络** 时自动开启 **隐身模式（Stealth Mode）** 并通过 WFP 阻断所有外部未授权入站连接（切回家庭/工作网络自动恢复），支持自定义信任局域网子网。
- **端口与系统服务管控 & 本机活跃监听端口**：
  - 内置 SMB（`445, 137-139`）、RDP（`3389`）、WinRM（`5985-5986`）、SSH（`22`）、SSDP/UPnP（`1900, 2869`）、mDNS/LLMNR（`5353, 5355`）、Web（`80, 443`）、常见数据库（`1433, 3306, 6379`）等 8 类服务预设，支持 **放行 / 仅限信任局域网 / 全面阻止** 三态一键切换及自定义 TCP/UDP 端口范围。
  - 实时列出本机全部 TCP/UDP 监听端口、所属进程/PID 与 WFP 规则命中状态，支持 VirusTotal 进程查验、跳转程序规则与一键阻止端口。
- **零 NRPT 被动 ETW 域名过滤 & 威胁情报防护**：
  - 基于 `Microsoft-Windows-DNS-Client` ETW 实现被动域名拦截 / 保护 / 观察，不修改系统 DNS 与 NRPT。
  - 内置常用网站离线预设（支持增量更新，绝不覆盖用户自定义规则）、风险分级威胁情报源（Spamhaus DROP、Abuse.ch Feodo、FireHOL 等）、全局放行 IP 例外与 **「网站打不开？一键诊断」** 工具。
- **Smart Risk Guard 行为风险防护 & VirusTotal 报告**：
  - 离线校验 Authenticode 内嵌与系统目录签名、追踪 `父进程 → 子进程` 与完整命令行、六维行为风险评分精准拦截可疑外联，正规签名软件零打扰。
  - 隐私优先的 **VirusTotal** 查验：仅按本地文件 SHA-256 或远端 IP 查询（绝不自动上传用户文件），支持免 Key 网页直达及可选加密保存免费 API Key（带 24 小时本地缓存）。
- **零信任与后量子（PQC / CNSA 2.0）安全加固**：
  - 启用进程防注入与漏洞缓解（`SetDefaultDllDirectories`、`SetProcessMitigationPolicy`、`/guard:cf`、`/CETCOMPAT`、`/HIGHENTROPYVA`、`/NXCOMPAT`）。
  - 双向零信任与防篡改命名管道 IPC（`\\.\pipe\ZeroWallApi`）：SCM 权威核验 `ZeroWallSvc` 进程 PID、同目录二进制 SHA-256 校验、每连接 CNSA 2.0 CNG `HMAC-SHA384` 双向挑战-响应握手与严格单调递增序号防重放信封；服务与无头模式下彻底禁用历史遗留控制管道。
  - **后量子与 CNSA 2.0 密码基线**：自动更新器内置 **NIST FIPS 204 `ML-DSA-65` + `ECDSA-P384/SHA-384`** 离线双签验签（抗 WebPKI/TLS 失效）；所有外部下载强制 TLS 1.2+/1.3 严格证书验证与防 SSRF；Smart Risk Guard 新增 Authenticode 证书公钥算法强度审计（依 NSA PP-26-4956 标记 P-256 / Ed25519 / SHA-1 等弱/受警告签名）。
  - 支持 **WFP 规则实时防篡改自愈**（`FwpmFilterSubscribeChanges0` + 15 秒自检）、PBKDF2-HMAC-SHA256（60 万次迭代）**单连接绑定主密码锁**、`HMAC-SHA384` **配置防离线篡改封签**与 SHA-256 哈希链 **安全审计日志**。
- **无损配置备份恢复 & 强校验自动更新**：
  - 支持一键导出 / 导入 `.json` 配置备份（带 SHA-256 校验与导入前预览确认弹窗），完整无损还原程序细粒度规则、域名、端口与网络情景策略。
  - 内置 Fail-Closed 自动更新：强制 GitHub HTTPS 白名单、防版本降级、强制 `SHA256SUMS.txt` 校验与安装前文件锁复核。
- **极简低内存原生 Slint C++20 界面（`ZeroWallUI.exe`）**：
  - 简体中文 / English 双语、深浅双主题、无边框黄金比例布局、减弱动效开关、60 秒抗锯齿流量曲线、连接日志降噪过滤（可自定义忽略端口）与 CSV 导出。
  - 零 WebView2 / Chromium / Electron 依赖（打开约 ~9 MB 私有内存，最小化至托盘自动释放缓冲降至 ~3 MB）；原生 Win32 托盘右键支持 **暂停防护 15 分钟**、**紧急断网锁定** 与 **网络情景一键切换**。

---

## 系统要求

- **操作系统**：Windows 10（1809 及以上）或 Windows 11（x64 / ARM64）
- **运行权限**：管理 WFP、ETW 与 QoS 策略需要管理员权限，或安装内置的 `ZeroWallSvc` Windows 服务（推荐，日常打开 UI 无需提权）

---

## 快速使用

### 方式 1：安装版（推荐）
1. 从 **[Releases](https://github.com/heyang1743/ZeroWall/releases/latest)** 下载最新的 `ZeroWall-*-windows-x64-setup.exe`。
2. 运行安装向导（支持简体中文），自动安装并启动 `ZeroWallSvc` 后台服务。
3. 安装完成后自动打开 **ZeroWall** 主界面。

### 方式 2：绿色便携版（零服务、零残留）
1. 下载并解压最新的 `ZeroWall-*-windows-x64-portable.zip`。
2. 双击运行 **`ZeroWallUI.exe`**，点击顶部 **启动便携引擎 (UAC)**。
3. **不会注册任何 Windows 服务或开机自启项**，全部配置与规则保存于 `.\Data\`；退出托盘时自动清理 WFP/ETW/QoS 资源，删除文件夹即可彻底移除。

---

## 从源码构建

### 构建环境
- Visual Studio 2022（C++ 桌面开发工作负载 / Build Tools）
- Qt 6.8+（`msvc2022_64`，需包含 `Core`、`Gui`、`Widgets`、`Network`）
- CMake 3.21+ 与 [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases)（如 `v1.19.1`）
- （可选，仅 7 套单元测试）GoogleTest（配置 `GOOGLETEST_DIR` 环境变量）

### 1. 构建后端服务（`ZeroWall.exe`）与单元测试
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
mkdir build\build-win10 && cd build\build-win10
C:\Qt\6.8.3\msvc2022_64\bin\qmake.exe -r -o Makefile ..\..\src\ZeroWall.pro -spec win32-msvc "CONFIG-=qml_debug" "CONFIG+=tests"
jom
```

部署 Qt 运行时依赖：
```bat
mkdir ..\dist-zerowall
copy ui_bin\ZeroWall.exe ..\dist-zerowall\
C:\Qt\6.8.3\msvc2022_64\bin\windeployqt.exe --release --no-translations --no-opengl-sw ..\dist-zerowall\ZeroWall.exe
```

### 2. 构建 Slint C++20 前端（`ZeroWallUI.exe`）
```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cmake -S src\slint_ui -B build\build-slint-ui -G "Visual Studio 17 2022" -A x64 -DCMAKE_PREFIX_PATH=<path-to-slint-sdk>
cmake --build build\build-slint-ui --config Release --parallel
```
产物位于 `build\build-slint-ui\Release\ZeroWallUI.exe` 与 `slint_cpp.dll`，将其与 `ZeroWall.exe` 放在同一目录即可运行。

---

## 安全说明与开源协议

- 安全模型、PE 缓解校验与漏洞反馈流程请参阅 [SECURITY.md](SECURITY.md)。
- **ZeroWall** 基于 **GNU General Public License v3.0（GPLv3）** 协议开源，详见 [LICENSE](LICENSE)。
- ZeroWall 是基于 **Nodir Temirkhodjaev** 开发的 **[Fort Firewall](https://github.com/tnodir/fort)**（GPLv3）所做的独立纯用户态架构分支，彻底移除了内核驱动（`fortfw.sys`），并全新构建了纯用户态 WFP 规则编译器、ETW/WFP/IPHelper 遥测、Policy-based QoS 限速、Smart Risk Guard 风险引擎、被动 ETW 域名过滤、网络情景与端口服务管控、自身防篡改与 VirusTotal 报告以及原生 Slint C++20 前端。
