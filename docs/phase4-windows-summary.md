# Phase 4 工作总结与复现文档：Windows 原生桌面端（WinUI 3 NativeAOT）

## 1. 阶段交付概览

Phase 4 Windows 版本严格遵循 `AGENTS.md` 的 **「Rust 核心守护进程 + 本地 SDDL Named Pipe IPC + WinUI 3 NativeAOT 原生桌面壳层」** 架构，完整交付了 Rust 侧 Windows 安全加固、JSON Schema 单一事实来源同步、WinUI 3 原生应用（零 WebView / Electron、零独立 .NET 运行时依赖）及 WiX v4 `.msi` 标准安装包，100% 达成全部验收标准：

- **Named Pipe `<SID>` 端点与显式 SDDL 权限隔离（`sshtun-ipc` + `SSHTun.Core`）**：
  - Windows 默认 IPC 端点自动查询当前用户 Token SID（`GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW`），生成 `\\.\pipe\sshtun-<SID>`。
  - `IpcListener::bind` / `accept` 为每个命名管道实例绑定受保护 SDDL 安全描述符 `D:P(A;;GA;;;SY)(A;;GA;;;{user_sid})`，同时启用 `reject_remote_clients(true)`，仅允许 `SYSTEM` 与当前用户 SID 访问，杜绝其他本地用户（`WD`/`AU`/`BU`）及远程客户端访问；客户端支持 `ERROR_PIPE_BUSY` 自动重试，并提供内核态 `GetSecurityInfo` 实时 DACL 校验接口。
- **Windows Credential Manager 原生凭据存取（`sshtun-core` + `SSHTun.Core`）**：
  - 在 Rust `sshtun-core/src/credentials.rs` 与 C# `SSHTun.Core/Services/CredentialManagerService.cs` 双端封装原生 Win32 `advapi32.dll` (`CredWriteW` / `CredReadW` / `CredDeleteW` / `CredEnumerateW` / `CredFree`)。
  - 桌面端保存 SSH 密码、私钥口令与 SOCKS5 密码时，密文写入 Windows Credential Manager（`SSHTun:<key>`），纯文本 TOML 仅保存 `keyring://...` 引用占位符；连接建立时 `sshtun-core` 透明解析密文，删除主机/隧道时自动清理凭据。
- **系统休眠唤醒与网络接口切换即时重探（`sshtun-daemon` + `SSHTun.App`）**：
  - 在 `sshtun-ipc` / `sshtun-daemon` 暴露 `system.trigger_reconnect` RPC，调用 `TunnelManager::trigger_reconnect_all()` 立即唤醒所有运行/退避重连中的隧道并写入审计日志。
  - Windows 原生桌面端通过 Win32 `SetWindowSubclass` 拦截 `WM_POWERBROADCAST`（`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND` / `PBT_APMSUSPEND`），并结合 `NetworkChange.NetworkAddressChanged` / `NetworkAvailabilityChanged` 经防抖后即时调用 `system.trigger_reconnect`。
- **Schema 单一事实来源 & 零反射 NativeAOT 序列化**：
  - 通过 `sshtun schema --out apps/windows/Schema/ipc-schema.json` 自动导出完整 IPC JSON Schema。
  - `SSHTun.Core` 使用 `System.Text.Json` Source Generator（`IpcJsonContext`）实现 100% 零反射序列化，支持 `PublishAot=true` 编译为独立本机机器码。
- **WinUI 3 / Windows App SDK 原生桌面体验（`SSHTun.App`）**：
  - **Fluent Design**：启用原生 `MicaBackdrop` 云母材质、扩展标题栏、`NavigationView` 左侧分组导航（全部隧道 / `L-R` / `R-L` / `-D` / `-R` + SSH 主机清单）、中央实时隧道卡片列表（方向徽章、状态胶囊、每秒 TX/RX 速率、累计流量、活跃连接与重连计数）、底部可折叠实时日志抽屉与深浅色/跟随系统主题切换。
  - **原生系统托盘（`Shell_NotifyIconW`）与关闭窗口保活**：零 WinForms 依赖，支持动态右键菜单（在线隧道数、各隧道勾选启停、唤回窗口、立即重连、一键全部停止、仅退出界面保活隧道、彻底退出并停止 Daemon）；点击主窗口关闭按钮默认隐藏至托盘不中断隧道。
  - **Windows 原生 Toast 通知**：通过 Windows App SDK `AppNotificationManager` 发送隧道异常/恢复、TOFU 指纹与唤醒重探通知，并自动降级至托盘气球 `NIF_INFO`。
  - **完整原生弹窗工作流**：主机编辑器、四模式隧道编辑器（含 `system.probe_port` 本地端口冲突预检、`R-L` `GatewayPorts` 提示、`-R` CIDR 白名单校验）、TOFU 主机指纹确认弹窗（支持多端同步关闭 `auth.challenge_resolved`）、`~/.ssh/config` 导入向导与 Settings 面板（含 `HKCU\...\Run` 开机自启开关与 TOML 导出）。
- **标准 `.msi` 安装包与双架构支持（`packaging/windows/`）**：
  - 提供 WiX Toolset v4/v5 `SSHTun.wxs` 与可选 `Package.appxmanifest`，支持 `x64` 与 `arm64`，自动同目录部署 `SSHTun.App.exe` + `sshtun.exe`、注册系统 `PATH`、创建开始菜单快捷方式及可选开机自启。

---

## 2. 新增与修改仓库结构清单

```text
sshtun/
├── crates/
│   ├── sshtun-core/src/credentials.rs               # Windows Credential Manager (CredWriteW/ReadW/DeleteW) 与 keyring:// 解析
│   ├── sshtun-ipc/src/transport.rs                  # Windows <SID> Named Pipe、显式 SDDL 安全描述符与内核 DACL 检验
│   ├── sshtun-ipc/src/protocol.rs & client.rs       # 新增 system.trigger_reconnect RPC 与 Schema 定义
│   └── sshtun-daemon/src/rpc.rs                     # system.trigger_reconnect 唤醒重探实现与审计日志
├── apps/windows/
│   ├── SSHTun.Windows.sln & Directory.Build.props
│   ├── Schema/ipc-schema.json                       # `sshtun schema` 自动导出的 IPC JSON Schema
│   ├── SSHTun.Core/
│   │   ├── Models/IpcModels.cs & IpcJsonContext.cs  # System.Text.Json Source Generator 零反射 DTO
│   │   ├── Ipc/NamedPipeIpcClient.cs & WindowsUserSid.cs
│   │   └── Services/
│   │       ├── CredentialManagerService.cs          # Windows Credential Manager 原生 P/Invoke
│   │       ├── AutoStartService.cs                  # HKCU\...\Run 开机自启
│   │       ├── DaemonProcessManager.cs              # 同目录无窗口 sshtun.exe 守护进程托管
│   │       ├── PowerAndNetworkMonitor.cs            # 休眠唤醒与网络接口切换防抖重探
│   │       └── TunnelFormatter.cs                   # 四模式方向文案、速率格式化与 CIDR 校验
│   ├── SSHTun.App/
│   │   ├── SSHTun.App.csproj & app.manifest         # WinUI 3 + WindowsAppSDK 1.7 + NativeAOT 支持
│   │   ├── Assets/sshtun.ico                        # 多分辨率原生应用/托盘图标 (16/32/48/256)
│   │   ├── App.xaml(.cs) & MainWindow.xaml(.cs)     # Mica + NavigationView + 日志抽屉 + --smoke-test
│   │   ├── Services/
│   │   │   ├── NativeTrayIcon.cs                    # 纯 Win32 Shell_NotifyIconW 托盘与动态右键菜单
│   │   │   ├── ToastNotificationService.cs          # Windows App SDK AppNotificationManager + 气球降级
│   │   │   └── PowerBroadcastSubclass.cs            # Win32 SetWindowSubclass 拦截 WM_POWERBROADCAST
│   │   └── Dialogs/
│   │       ├── HostEditorDialog.cs
│   │       ├── TunnelEditorDialog.cs
│   │       ├── TofuChallengeDialog.cs
│   │       ├── SshConfigImportDialog.cs
│   │       └── SettingsDialog.cs
│   └── SSHTun.Tests/                                # xUnit 单元测试 + 真实 sshtun.exe Named Pipe 端到端测试
├── packaging/windows/
│   ├── SSHTun.wxs                                   # WiX v4/v5 .msi 安装包定义（PATH + 快捷方式 + 开机自启）
│   └── Package.appxmanifest                         # 可选 MSIX Manifest
└── scripts/
    ├── build_phase4_windows.ps1                     # 一键编译 Rust Release + 导出 Schema + NativeAOT 发布 + WiX MSI
    └── verify_phase4_windows.ps1                    # 全量自动化测试 + WinUI 3 NativeAOT 实测验收脚本
```

---

## 3. 环境与依赖版本

| 组件 / 依赖 | 实测版本 | 用途 |
| :--- | :--- | :--- |
| Rust / Cargo (`x86_64-pc-windows-msvc`) | `1.101.0` | 核心守护进程、CLI、TUI 与 `windows-sys` (`0.61.2`) |
| NASM | `3.02` | Windows MSVC 下 `aws-lc-sys` 汇编编译依赖 |
| Visual Studio / MSVC / Windows SDK | VS 2026 (`18.13.2`), SDK `10.0.28000` | C++/NativeAOT 链接器与 Windows 头文件 |
| .NET SDK | `9.0.321` (`net9.0-windows10.0.19041.0`) | C# NativeAOT 编译与 xUnit 测试 |
| `Microsoft.WindowsAppSDK` | `1.7.250401001` | WinUI 3、MicaBackdrop、`AppNotificationManager` |
| WiX Toolset CLI | `5.0.2`（WiX v4/v5 Schema） | `.msi` 安装包编译 |

---

## 4. 构建、打包与独立复现命令

```powershell
# 1. 编译 Rust sshtun.exe (release)、导出 IPC Schema、NativeAOT 发布 WinUI 3 应用并生成 .msi
powershell -ExecutionPolicy Bypass -File scripts\build_phase4_windows.ps1 -Arch x64 -Version 0.1.0

# （arm64 目标同理，在 windows-11-arm 或交叉环境下执行）
# powershell -ExecutionPolicy Bypass -File scripts\build_phase4_windows.ps1 -Arch arm64 -Version 0.1.0

# 2. 运行全量自动化验收（Rust 测试 + C# 测试 + NativeAOT WinUI 3 --smoke-test + MSI 校验）
powershell -ExecutionPolicy Bypass -File scripts\verify_phase4_windows.ps1 -Arch x64 -Version 0.1.0

# 3. 单独运行静态检查与单元测试
cargo clippy --workspace --exclude sshtun-gui-linux --all-targets -- -D warnings
cargo test --workspace --exclude sshtun-gui-linux
dotnet test apps\windows\SSHTun.Tests\SSHTun.Tests.csproj -c Release
```

---

## 5. 产物清单与自动化验收报告

### 5.1 交付产物（`dist/`）
- `dist/stage-windows-x64/SSHTun.App.exe`（6.86 MiB，C# NativeAOT 独立本机可执行文件，免独立 .NET 运行时）
- `dist/stage-windows-x64/sshtun.exe`（15.02 MiB，Rust Release 核心守护进程与 CLI/TUI）
- `dist/sshtun-0.1.0-windows-x64.msi`（23.85 MiB，WiX v4/v5 标准安装包，自动配置 `PATH`、开始菜单快捷方式与可选开机自启）

### 5.2 自动化校验与实测验收结果 — 100% 通过

| 验证项 | 执行命令 / 场景 | 关键实测结果 | 状态 |
| :--- | :--- | :--- | :--- |
| Rust 静态检查 | `cargo clippy --workspace --exclude sshtun-gui-linux --all-targets -- -D warnings` | 0 warnings, 0 errors | PASS |
| Rust 全量单元与集成测试 | `cargo test --workspace --exclude sshtun-gui-linux` | 24/24 通过（含 `<SID>` 端点、SDDL Named Pipe、Windows Credential Manager、`system.trigger_reconnect`） | PASS |
| C# 单元与实进程联调测试 | `dotnet test apps\windows\SSHTun.Tests\SSHTun.Tests.csproj -c Release` | 8/8 通过（0 warnings；Schema 对齐、Credential Manager 存取、开机自启注册表、防抖唤醒监听、真实 `sshtun.exe` 四模式 CRUD 与 SDDL 检验） | PASS |
| **Named Pipe SDDL 权限隔离** | 内核 `GetSecurityInfo` 读回校验 | 实测 `D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-21-...)`；仅含 `SYSTEM` 与当前用户 SID，不含 `WD`/`AU`/`BU` | PASS |
| **WinUI 3 NativeAOT 实测验收** | `SSHTun.App.exe --smoke-test --no-spawn-daemon` | `connected=true`, `mica_backdrop=true`, `tray_registered=true`, `notification_dispatched=true`, `hide_to_tray_ok=true`, `restore_from_tray_ok=true`, `tunnels_count=4` | PASS |
| **系统休眠唤醒自动重连** | 向 WinUI 3 HWND 发送真实 `WM_POWERBROADCAST` (`PBT_APMRESUMEAUTOMATIC`) | `power_subclass_installed=true`, `wakeup_reconnect_triggered=true` (`wm_powerbroadcast_resume_automatic`)，Daemon 日志成功记录唤醒重连审计事件 | PASS |
| **关闭 UI 后台隧道保活** | `--smoke-test` 退出 UI 后执行 `sshtun ping` | Daemon 持续在线（`OK: sshtun daemon v0.1.0`），隧道生命周期不受 UI 退出影响 | PASS |
| **WiX v4 `.msi` 打包校验** | `build_phase4_windows.ps1` + `verify_phase4_windows.ps1` | 产出完整 `.msi` 安装包并验证结构非空 | PASS |
