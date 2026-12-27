# Phase 4 工作总结与复现文档：macOS 原生桌面端（SwiftUI + AppKit Universal2）

## 1. 阶段交付概览

Phase 4 macOS 版本严格遵循 `AGENTS.md` 的 **「Rust 核心守护进程 + 本地 UDS (`0600` + `LOCAL_PEERCRED`) IPC + SwiftUI/AppKit 原生桌面壳层」** 架构，完整交付了 Rust 侧 macOS Keychain 凭据后端与 UDS 安全验证、JSON Schema 单一事实来源同步、Swift 6 原生 macOS 桌面应用（零 WebView / Electron），以及支持 `arm64 + x86_64` 的 **Universal2** `SSHTun.app`、`.dmg` 与 `.pkg` 标准安装包，100% 达成全部验收标准：

- **macOS Keychain 原生凭据存取（`sshtun-core` + `SSHTunCore`）**：
  - Rust 侧 `crates/sshtun-core/src/credentials.rs` 通过原生 `Security.framework` 与 `CoreFoundation.framework`（`SecItemAdd` / `SecItemCopyMatching` / `SecItemUpdate` / `SecItemDelete`）实现零额外 Crate 依赖的 macOS Keychain 后端，并同步完善 `TunnelManager::delete_tunnel` 自动清理 `-D`/`-R` SOCKS5 凭据。
  - Swift 侧 `SSHTunCore/Services/KeychainService.swift` 共享完全一致的 `kSecAttrService = "io.github.sshtun.SSHTun"`、账号前缀 `SSHTun:<key>` 与纯文本 TOML 引用占位符 `keyring://<key>`；SSH 密码、私钥口令与 SOCKS5 密码绝不明文落盘，连接建立时由 `sshtun-core` 透明解析。
- **macOS 本地 UDS 权限与 `LOCAL_PEERCRED` 隔离（`sshtun-ipc` + `SSHTunCore`）**：
  - 默认端点位于 `~/Library/Application Support/sshtun/sshtun.sock`，监听文件权限严格锁定 `0600`，并通过 `LOCAL_PEERCRED` 校验调用方 UID（仅允许当前用户及 `root`）。
  - `UnixSocketIpcClient.swift` 原生封装 POSIX `AF_UNIX` 套接字（启用 `SO_NOSIGPIPE`）、4 字节大端长度头 UTF-8 JSON-RPC 2.0 帧编解码与全双工 `AsyncStream<IpcEventDto>` 事件订阅。
- **Schema 单一事实来源与 Swift 6 零警告强类型模型**：
  - 构建阶段自动执行 `sshtun schema --out apps/macos/Schema/ipc-schema.json`，`SSHTunCore/Models/IpcModels.swift` 提供完全同步的 `Codable & Sendable` DTO，并由 XCTest 自动校验全量字段对齐。
- **原生 macOS SwiftUI + AppKit 体验（`SSHTunApp`）**：
  - **菜单栏常驻与关闭窗口保活**：基于 `NSStatusItem` 实现原生菜单栏图标（实时展示活跃隧道数、动态列出全部隧道并支持勾选一键启停、显示主窗口、全部重探、一键全部停止、仅退出界面保活隧道、彻底退出并停止 Daemon）；主窗口关闭（`windowShouldClose`）默认隐藏至菜单栏，绝不中断后台运行中的 SSH 隧道。
  - **原生 `NavigationSplitView` 与系统材质**：左侧分组导航（全部隧道、`L-R`/`R-L`/`-D`/`-R` 四模式筛选与 SSH 主机清单）、中央实时隧道卡片（四模式方向徽章、状态胶囊、每秒 TX/RX 速率、累计流量、活跃连接与重连计数）、底部可折叠实时日志抽屉，以及「跟随系统 / 浅色 / 深色」即时主题切换（`NSApp.appearance`）。
  - **完整原生弹窗与向导**：SSH 主机编辑器（含私钥 `NSOpenPanel` 选择与 Keychain 口令/密码托管、`ProxyJump` 防自循环）、四模式隧道编辑器（含 `system.probe_port` 本地端口冲突预检、非环回安全警告、`R-L` `GatewayPorts` 提示、`-R` CIDR 白名单校验与实时流向预览）、TOFU 主机指纹审批弹窗（响应 `auth.challenge_resolved` 多端自动关闭）、`~/.ssh/config` 一键扫描导入向导，以及 Settings 面板（含 TOML 热重载与 `NSSavePanel` 导出）。
  - **macOS 系统深度集成**：
    - **开机自启**：基于原生 `ServiceManagement.SMAppService.mainApp`（未打包开发/测试环境自动降级为 LaunchAgent plist）。
    - **CLI 一键软链**：`CliSymlinkService` 支持在 Settings 中一键将 App 内嵌的 Universal2 `sshtun` 软链至 `/usr/local/bin/sshtun`（必要时自动拉起管理员授权），同时 `.pkg` 安装脚本也会自动配置该软链。
    - **休眠唤醒与网络切换即时重探**：`PowerAndNetworkMonitor` 监听 `NSWorkspace.didWakeNotification` 与 `Network.NWPathMonitor`，防抖后立即调用 `system.trigger_reconnect` 唤醒重连并发送原生 `UNUserNotificationCenter` 通知。
- **Universal2 (`arm64` + `x86_64`) 打包交付（`packaging/macos/`）**：
  - 同时编译 `aarch64-apple-darwin` 与 `x86_64-apple-darwin` 的 Rust `sshtun` 核心与 SwiftUI `SSHTunApp`，经 `lipo` 合并为 Universal2 单包并内嵌至 `SSHTun.app`；不启用受限 Mac App Store Sandbox（`com.apple.security.app-sandbox = false`）以保证读取 `~/.ssh/` 与 `SSH_AUTH_SOCK`；同步生成多分辨率 `AppIcon.icns`、`.dmg`（桌面主推）与 `.pkg`（企业/CLI，含 `postinstall` 自动软链 CLI），并预留 `MACOS_SIGN_IDENTITY` / `MACOS_INSTALLER_IDENTITY` 对接 Developer ID 签名与 `notarytool` 公证。

---

## 2. 新增与修改仓库结构清单

```text
sshtun/
├── crates/
│   ├── sshtun-core/src/credentials.rs                     # 新增 macOS Security.framework 原生 Keychain 后端与测试
│   ├── sshtun-core/src/manager.rs                         # delete_tunnel 自动清理 Keychain SOCKS5 凭据
│   └── sshtun-ipc/src/transport.rs                        # macOS 默认端点与 UDS 0600 + LOCAL_PEERCRED 测试
├── apps/macos/
│   ├── Package.swift                                      # SwiftPM 6.0 (macOS 14+, SSHTunCore / SSHTunApp / SSHTunCoreTests)
│   ├── Schema/ipc-schema.json                             # `sshtun schema` 自动导出的 IPC JSON Schema
│   ├── Sources/SSHTunCore/
│   │   ├── Models/IpcModels.swift                         # Codable & Sendable 全量 IPC DTO
│   │   ├── IPC/UnixSocketIpcClient.swift                  # POSIX AF_UNIX + 4 字节大端帧 + 全双工事件流
│   │   └── Services/
│   │       ├── KeychainService.swift                      # macOS Security.framework Keychain 读写删与枚举
│   │       ├── DaemonProcessManager.swift                 # 内嵌 `sshtun` 守护进程定位、拉起与健康探测
│   │       ├── LaunchAtLoginService.swift                 # SMAppService.mainApp 开机自启（+ LaunchAgent 降级）
│   │       ├── CliSymlinkService.swift                    # 一键软链 `/usr/local/bin/sshtun`
│   │       ├── PowerAndNetworkMonitor.swift               # NSWorkspace.didWake + NWPathMonitor 防抖重探
│   │       └── TunnelFormatter.swift                      # 四模式方向文案、速率格式化、CIDR 校验与 0600 检查
│   ├── Sources/SSHTunApp/
│   │   ├── SSHTunAppMain.swift                            # AppKit @main + NSStatusItem 菜单栏 + 关闭保活 + --smoke-test
│   │   ├── AppStore.swift                                 # @MainActor @Observable 状态中心与 IPC 事件循环
│   │   ├── NotificationService.swift                      # UNUserNotificationCenter 原生通知封装
│   │   ├── MainWindowView.swift                           # NavigationSplitView + 四模式卡片 + 可折叠实时日志抽屉
│   │   └── Dialogs/
│   │       ├── HostEditorSheet.swift                      # 主机编辑器（Keychain 托管 + 私钥选择器 + ProxyJump）
│   │       ├── TunnelEditorSheet.swift                    # 四模式隧道编辑器（端口探测 + CIDR ACL + 流向预览）
│   │       ├── TofuChallengeSheet.swift                   # TOFU 主机指纹确认与多端自动关闭弹窗
│   │       ├── SshConfigImportSheet.swift                 # ~/.ssh/config 预览勾选与冲突策略导入向导
│   │       └── SettingsSheet.swift                        # SMAppService + CLI 软链 + 主题 + TOML 热重载/导出
│   └── Tests/SSHTunCoreTests/SSHTunCoreTests.swift        # XCTest 单元测试 + 真实 sshtun UDS 端到端测试
├── packaging/macos/
│   ├── Info.plist                                         # Bundle 元数据（无 MAS Sandbox）
│   ├── SSHTun.entitlements                                # Hardened Runtime 兼容权限配置
│   ├── generate_icns.swift                                # CoreGraphics/AppKit + iconutil 矢量图标生成器
│   └── pkg-scripts/postinstall                            # .pkg 安装后自动软链 /usr/local/bin/sshtun
└── scripts/
    ├── build_phase4_macos.sh                              # Universal2 (arm64+x86_64) Rust+Swift 编译、签名、DMG & PKG 打包
    └── verify_phase4_macos.sh                             # 全量自动化测试 + Universal2 SSHTun.app 实测验收脚本
```

---

## 3. 环境与依赖版本

| 组件 / 依赖 | 实测版本 | 用途 |
| :--- | :--- | :--- |
| macOS / Xcode | macOS `27.3.1` (`arm64`), Xcode `27.3` | 原生 SwiftUI/AppKit 编译、签名与打包 |
| Apple Swift | `6.4.4` (`swift-tools-version: 6.0`, min macOS 14.0) | `SSHTunCore` / `SSHTunApp` Universal2 (`arm64` + `x86_64`) |
| Rust / Cargo | `1.101.0` (`aarch64-apple-darwin` + `x86_64-apple-darwin`) | 核心守护进程、CLI、TUI 与原生 `Security.framework` FFI |
| 系统打包工具 | `lipo`, `codesign`, `iconutil`, `hdiutil`, `pkgbuild` | Universal2 合并、Bundle 签名、`.icns`、`.dmg` 与 `.pkg` |

---

## 4. 构建、打包与独立复现命令

```bash
# 1. 一键编译 Universal2 (arm64 + x86_64) Rust + SwiftUI App、导出 Schema、签名并生成 .dmg 与 .pkg
bash scripts/build_phase4_macos.sh 0.1.0

# （正式发布时传入 Developer ID 签名证书环境变量即可启用 Hardened Runtime 签名）
# MACOS_SIGN_IDENTITY="Developer ID Application: ..." \
# MACOS_INSTALLER_IDENTITY="Developer ID Installer: ..." \
# bash scripts/build_phase4_macos.sh 0.1.0

# 2. 执行全量自动化验收（Rust Clippy/测试 + Swift XCTest + Universal2 lipo/codesign + 真实 SSHTun.app --smoke-test + DMG/PKG 校验）
bash scripts/verify_phase4_macos.sh 0.1.0

# 3. 单独运行静态检查与单元测试
cargo clippy --workspace --exclude sshtun-gui-linux --all-targets -- -D warnings
cargo test --workspace --exclude sshtun-gui-linux
swift test --package-path apps/macos
```

---

## 5. 产物清单与自动化验收报告

### 5.1 交付产物（`dist/`）
- `dist/SSHTun.app`（`36 MiB`，Universal2 `x86_64 + arm64` 原生应用包，内嵌 `SSHTunApp` `6.2 MiB` 与 `sshtun` `29 MiB`）
- `dist/sshtun-0.1.0-macos-universal2.dmg`（`14 MiB`，桌面主推磁盘镜像，内置 `SSHTun.app` 与 `/Applications` 快捷入口）
- `dist/sshtun-0.1.0-macos-universal2.pkg`（`13 MiB`，企业/CLI 安装包，安装至 `/Applications/SSHTun.app` 并自动软链 `/usr/local/bin/sshtun`）

### 5.2 自动化校验与实测验收结果 — 100% 通过

| 验证项 | 执行命令 / 场景 | 关键实测结果 | 状态 |
| :--- | :--- | :--- | :--- |
| Rust 静态检查 | `cargo clippy --workspace --exclude sshtun-gui-linux --all-targets -- -D warnings` | 0 warnings, 0 errors | PASS |
| Rust 全量单元与集成测试 | `cargo test --workspace --exclude sshtun-gui-linux` | 25/25 通过（含 macOS Keychain 存取、Application Support 默认端点、UDS `0600` + `LOCAL_PEERCRED`、Daemon/CLI/TUI） | PASS |
| Swift XCTest 与实进程联调 | `swift test --package-path apps/macos` | 7/7 通过（0 warnings；Schema 对齐、Keychain 存取、CLI 软链、LaunchAtLogin、防抖唤醒监听、真实 `sshtun` 四模式 CRUD 与实时事件流） | PASS |
| **Universal2 双架构与签名验证** | `lipo -info` + `codesign --verify --deep --strict` + `plutil -lint` | `SSHTunApp` 与内嵌 `sshtun` 均为 `x86_64 arm64` Fat Mach-O；签名与 `Info.plist` 校验通过 | PASS |
| **原生 `SSHTun.app` 实测验收** | `SSHTun.app/Contents/MacOS/SSHTunApp --smoke-test --no-spawn-daemon` | `connected=true`, `socket_permissions_octal="0600"`, `menu_bar_registered=true`, `tunnels_count=4`, `hide_to_menubar_ok=true`, `restore_from_menubar_ok=true`, `appearance_switch_ok=true`, `keychain_roundtrip_ok=true`, `launch_at_login_backend="SMAppService"`, `notification_dispatched=true` | PASS |
| **系统休眠唤醒自动重连** | 触发 `macos_workspace_did_wake` 事件 | `wakeup_reconnect_triggered=true`，Daemon 日志成功记录唤醒重探事件 | PASS |
| **关闭 UI 后台隧道保活** | `--smoke-test` 退出 UI 后执行 `sshtun ping` | Daemon 持续在线（`OK: sshtun daemon v0.1.0`），隧道生命周期不受 UI 退出影响 | PASS |
| **`.dmg` 与 `.pkg` 安装包验证** | `hdiutil verify` + 挂载检查 + `pkgutil --payload-files` | `.dmg` 校验和 VALID 且含 `SSHTun.app` 与 `Applications` 软链；`.pkg` 包含完整 Universal2 双二进制载荷 | PASS |
