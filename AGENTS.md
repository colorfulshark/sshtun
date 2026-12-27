# 跨平台 SSH 隧道管理工具（SSHTun）技术方案设计

## 概述

本方案采用 **「Rust 核心守护进程（Core Daemon）+ 本地 IPC + 平台原生表现层（Native GUI / 交互式 CLI）」** 的分层解耦架构。核心隧道引擎、连接池、状态机与纯文本持久化完全由 Rust 统一实现；桌面端各平台仅编写极薄的原生 UI 壳层通过本地 IPC 驱动守护进程；Linux 无桌面服务器仅部署无 GUI 依赖的静态核心包，通过 `systemd` 与三态交互式 CLI（非交互命令 + 向导 + 全屏 TUI）完成全生命周期管理。

### 核心目标

1. **全平台覆盖**：支持 Windows、macOS、Linux 桌面端及 Linux 无桌面服务器。
2. **四种隧道模式**：完整支持 `L-R`（本地转发）、`R-L`（远程转发）、`-D`（本地动态 SOCKS5）、`-R`（远程动态 SOCKS5）。
3. **原生桌面体验**：桌面端采用对应操作系统的原生 GUI 框架开发，拒绝 WebView/Electron。
4. **服务器极致运维**：无桌面环境通过 `systemd` 后台常驻，CLI 支持脚本非交互、向导式交互配置与全屏 TUI 控制台。
5. **纯文本透明存储**：零数据库依赖，全部配置与数据以人类可读的纯文本文件（TOML / JSONL）保存，天然契合版本控制与运维自动化。
6. **标准打包与双架构**：打包为各平台标准安装包格式，全面支持 `x86_64` 与 `arm64` 架构。

---

## 一、总体架构与分层设计

采用 **Daemon + Thin Client（本地 CS 分离）** 架构，解决「多套原生 GUI 框架差异」与「Linux 服务器无桌面纯 CLI 运行」之间的矛盾：

| 层级 | 模块 / 形态 | 实现语言与技术栈 | 职责边界 |
| :--- | :--- | :--- | :--- |
| **核心引擎层** | `sshtun-core` | Rust (`russh`, `tokio`, `serde`, `toml`) | SSH 协议栈、4 种隧道数据面、连接复用、`ProxyJump`、自动重连、SOCKS5 引擎、纯文本配置引擎与指标统计 |
| **通信协议层** | `sshtun-ipc` | Rust (JSON-RPC 2.0 over Framed Stream) | 跨平台本地 IPC 传输（UDS / Named Pipe）、事件流订阅、鉴权、跨语言 Schema 导出 |
| **常驻服务层** | `sshtun daemon` | Rust (`sd-notify`, `windows-service`) | 加载纯文本配置、托管隧道生命周期、监听本地 IPC、对接 `systemd` / `launchd` / Windows 服务或用户态后台 |
| **命令行与交互层** | `sshtun` (CLI / Wizard / TUI) | Rust (`clap` v4, `inquire`, `ratatui`, `crossterm`) | 全平台通用管理 CLI，支持脚本非交互、向导式配置与全屏 TUI 控制台，统一经 IPC 控制 Daemon |
| **桌面原生层** | Windows / macOS / Linux GUI | WinUI 3 / SwiftUI+AppKit / GTK4+libadwaita | 纯展示与交互壳层（系统托盘、主窗口、表单校验、系统通知、指纹确认弹窗），零隧道业务逻辑 |

**架构核心收益：**

* **生命周期解耦**：关闭桌面窗口或退出 TUI 不会中断正在运行的 SSH 隧道；同一台机器可同时使用原生 GUI 和 CLI 协同管理。
* **零跨端逻辑漂移**：所有重连策略、加密逻辑、端口转发行为只在 Rust 中写一次，三端桌面与服务器行为 100% 一致。
* **服务器极简部署**：Linux 服务器安装时完全不引入 GTK/X11/Wayland 或数据库 C 库依赖。

---

## 二、SSH 核心引擎与四种隧道模式设计（`sshtun-core`）

底层采用纯 Rust 的 **`russh` + `russh-keys` + `tokio`**，不依赖系统 `openssh` 二进制或 `libssh2` C 库，确保跨架构静态编译无外部依赖，且能精确控制每个 TCP Channel 的流量计量与生命周期。

### 1. 四种隧道模式技术规范

| 模式标识 | 对应 SSH 语法 | 监听端 | 数据流向与核心实现 | 典型场景与安全约束 |
| :--- | :--- | :--- | :--- | :--- |
| **`L-R`**<br>本地端口转发 | `ssh -L [lbind:]lport:rhost:rport` | 本地 | 本地 `TcpListener` 接收连接 → 打开 SSH `direct-tcpip` channel → 远端 SSH Server 拨号至 `rhost:rport` 并双向透传 | 本地访问远端内网 DB / 后台管理端；默认 `lbind=127.0.0.1` |
| **`R-L`**<br>远程端口转发 | `ssh -R [rbind:]rport:lhost:lport` | 远端 | 发送全局请求 `tcpip-forward` → 远端监听并回调 `forwarded-tcpip` channel → 本地拨号至 `lhost:lport` 并双向透传 | 内网服务暴露至跳板机/公网；需在文档与报错中提示远端 `sshd_config` 的 `GatewayPorts` 限制 |
| **`-D`**<br>本地动态转发 | `ssh -D [lbind:]lport` | 本地 | 本地启动内置异步 **SOCKS5 Server**（支持 IPv4/IPv6/Domain 远程 DNS 解析防泄露，可选账密鉴权）→ 收到 `CONNECT` 后动态打开 `direct-tcpip` channel | 本地经跳板机访问远端整个内网网段，无需逐端口映射 |
| **`-R`**<br>远程动态转发 | `ssh -R [rbind:]rport`<br>*(OpenSSH 7.6+ 无目标地址)* | 远端 | 发送 `tcpip-forward` 在远端监听端口 → 远端流量作为 SOCKS5 请求经 `forwarded-tcpip` channel 发回本地 → **本地内置 SOCKS5 协议解析器解析目标地址并由本地网络发起出站 TCP 连接** | 让公网/跳板机通过反向隧道访问无公网 IP 的本地内网任意主机；**强制默认仅绑定远端 `127.0.0.1`，并在本地侧支持 CIDR 目标白名单 ACL**，防止远端滥用本地内网 |

### 2. 连接稳定性与安全机制

* **传输层连接复用（Multiplexing）**：归属同一 SSH Host 的多条隧道（例如同时开启 2 条 `L-R` 和 1 条 `-D`）共享单条 SSH Transport 连接，仅按需开启独立 Channel，降低握手延迟并避免触发远端 `MaxStartups` 限制。
* **多跳支持（`ProxyJump`）**：支持链式指定上级跳板 Host，通过上游 SSH 会话的 `direct-tcpip` 流直接承载下一跳 `russh::client::connect_stream`。
* **状态机与自愈重连**：
  * 每条隧道维护明确状态机：`Stopped` → `Connecting` → `Active` → `Reconnecting(attempt, next_retry_at)` / `Error(reason)`。
  * 开启协议层 Keepalive（`keepalive@openssh.com`），断链后采用 **指数退避 + 随机抖动（Exponential Backoff + Jitter）** 自动重建；桌面端监听 OS 休眠唤醒与网络接口切换事件，触发即时重探。
* **认证、主机密钥与凭据存储**：
  * 支持 Ed25519 / ECDSA / RSA 私钥（含 Passphrase）、密码认证、以及原生 SSH Agent 转发与接入（Unix `SSH_AUTH_SOCK`、Windows `\\.\pipe\openssh-ssh-agent`）。
  * 主机密钥校验采用 **TOFU（Trust On First Use）**，直接兼容读写标准纯文本 `known_hosts` 格式；首次遇到未知指纹时挂起握手并通过 IPC 通知 GUI 弹窗或 CLI/TUI 交互确认（服务器非交互模式支持 `strict` / `accept-new` 策略）。
  * 敏感凭据（密钥口令/密码）：绝不明文写入配置文件。桌面端通过 `keyring` 存入系统钥匙串（macOS Keychain / Windows Credential Manager / Linux Secret Service）；无桌面 Linux 服务器优先推荐使用无口令受限权限私钥（`0600`）或由 `systemd-creds` 加密托管。
* **纯文本数据与配置持久化**：
  * **单一事实来源（TOML）**：全面放弃关系型数据库，统一使用人类可读、支持 Git 版本控制的 **TOML** 纯文本保存全部配置与定义（如主配置 `config.toml`、`hosts.toml`、`tunnels.toml`，亦支持 `conf.d/*.toml` 分片加载）。
  * **单写者与原子落盘**：所有 GUI、CLI、TUI 均通过 IPC 交由唯一的 `sshtun daemon` 统一写入，结合跨平台文件锁防止外部并发冲突；每次落盘严格执行 **「写入同目录临时文件 → `fsync` 刷盘 → 原子 `rename` 覆盖」**，并自动滚动保留最近备份（`.bak`），杜绝断电或进程崩溃导致的配置损坏。
  * **人工编辑与热重载**：用户可直接使用 `vim`/编辑器修改 TOML 文件，通过 `systemctl reload sshtun`（`SIGHUP`）或 `sshtun config reload` 触发语法与逻辑预检，校验通过后平滑差量生效。
  * **审计与历史事件（JSONL）**：连接历史、状态变更与审计记录以 **JSON Lines (`.jsonl`)** 纯文本格式追加写入，内置按文件大小与保留天数的自动日志轮转，便于直接用 `jq`、`grep` 或日志采集器分析。

---

## 三、本地 IPC 通信协议设计（`sshtun-ipc`）

为了同时让 Rust（Linux GUI/CLI）、Swift（macOS）、C#/C++（Windows）以最低成本对接，采用 **Length-Prefixed JSON-RPC 2.0（4 字节大端长度头 + UTF-8 JSON 载荷）**，支持双向全双工请求与事件推送。

### 1. 传输通道与权限隔离

| 运行平台 | IPC 端点 | 安全校验机制 |
| :--- | :--- | :--- |
| **Linux Server** | `/run/sshtun/sshtun.sock` | Socket 权限 `0660`，归属 `sshtun` 用户组；结合 `SO_PEERCRED` 校验调用方 UID/GID（仅允许 `root` 与 `sshtun` 组成员） |
| **Linux Desktop** | `$XDG_RUNTIME_DIR/sshtun.sock` | 权限 `0600`，仅当前登录用户可读写 |
| **macOS** | `~/Library/Application Support/sshtun/sshtun.sock` | 权限 `0600` + `LOCAL_PEERCRED` UID 校验 |
| **Windows** | `\\.\pipe\sshtun-<SID>` | 创建 Named Pipe 时绑定显式 SDDL 安全描述符，仅允许当前用户 SID 与 `SYSTEM` 访问 |

### 2. 核心 RPC 接口与跨语言类型同步

* **核心方法族**：
  * `system.ping` / `system.version` / `system.shutdown` / `system.probe_port`（探测本地端口占用）
  * `host.list` / `host.upsert` / `host.delete` / `host.test`
  * `tunnel.list` / `tunnel.upsert` / `tunnel.delete` / `tunnel.start` / `tunnel.stop` / `tunnel.restart`
  * `config.preview_ssh_config` / `config.import_ssh_config` / `config.reload` / `config.apply_toml` / `config.export_toml`
  * `auth.respond_challenge`：统一响应 Daemon 推送的交互挑战（TOFU 指纹确认、临时私钥口令输入），多客户端在线时支持「一处审批、其余客户端自动关闭弹窗」。
  * `events.subscribe`：订阅实时推送事件（隧道状态变更、每秒带宽/活跃连接数快照、日志流、主机指纹 TOFU 确认请求 `auth.host_key_verify`）。
* **Schema 单一事实来源**：在 `sshtun-ipc` 中为所有请求/响应/事件结构体标注 `schemars::JsonSchema`，构建阶段自动生成 JSON Schema，用于校验或生成 Swift（`Codable`）与 C#（`System.Text.Json` Source Generator）的 DTO 定义，杜绝跨语言字段不一致。

---

## 四、桌面端平台原生 GUI 架构设计

桌面端坚持**完全使用操作系统原生 UI 框架**，拒绝 WebView/Electron，并在三端保持一致的信息架构（系统托盘常驻 + 左侧分组导航 + 中央隧道实时列表 + 右侧/表单编辑器 + 实时日志抽屉）。

### 1. 三端原生技术选型与集成方式

| 目标平台 | 原生 GUI 框架与语言 | 与 Rust Core 交互方式 | 系统集成关键点 |
| :--- | :--- | :--- | :--- |
| **macOS** | **SwiftUI + AppKit** (Swift) | App Bundle 内嵌 `sshtun` 二进制，由 App 启动/托管用户态 Daemon 并通过 UDS 通信 | `MenuBarExtra` / `NSStatusItem` 菜单栏常驻、原生 `NavigationSplitView`、深浅色与系统材质自适应、`SMAppService` 开机自启、应用内一键软链 CLI 至 `/usr/local/bin/sshtun` |
| **Windows** | **WinUI 3 / Windows App SDK** (C# NativeAOT 或 C++/WinRT) | 同目录部署 `sshtun.exe`，作为后台无窗口子进程或用户服务运行，通过 Named Pipe 通信 | Fluent Design（Mica/Acrylic 背景）、原生系统托盘（`Shell_NotifyIcon`）、Windows Toast 原生通知、开机自启（Task Scheduler / Run 注册表项）、C# NativeAOT 打包免独立 .NET 运行时 |
| **Linux Desktop** | **GTK 4 + libadwaita** (纯 Rust：`gtk4-rs` + `libadwaita-rs`) | 独立二进制 `sshtun-desktop`，通过 `$XDG_RUNTIME_DIR/sshtun.sock` 连接 `systemd --user` 托管的 `sshtun` | 原生 Wayland/X11 与 HiDPI、遵循 GNOME HIG（`AdwApplicationWindow`, `AdwNavigationSplitView`, `AdwPreferencesDialog`）、通过 `ksni` 实现 StatusNotifierItem/AppIndicator 托盘（同时兼容 KDE 与 GNOME） |

### 2. 桌面端交互细节

* **模式可视化表达**：在隧道列表中用清晰的方向徽章区分 4 种模式（例如 `L-R`：`本地 :5432 ──▶ 远端 10.0.1.5:5432`；`-R`：`远端 :1080 ◀── 本地 SOCKS5 代理`），降低配置方向填反的心智负担。
* **系统托盘闭环**：关闭主窗口仅隐藏至托盘，托盘菜单直接列出常用隧道开关与实时在线计数，支持「一键全部停止」与「彻底退出（同时停止用户态 Daemon）」。
* **一键导入现有配置**：调用 `config.preview_ssh_config` 扫描本地 `~/.ssh/config`，可视化勾选导入 `Host`、`ProxyJump` 与各类转发规则。

---

## 五、Linux 无桌面服务器：`systemd` 与三态交互式 CLI 方案

无桌面服务器场景下，**无需任何图形库或浏览器**，仅安装单一静态二进制 `sshtun`。

### 1. `systemd` 后台服务与安全加固

同时提供系统级服务 `sshtun.service`（默认，配置位于 `/etc/sshtun/`）与模板服务 `sshtun@.service`（按指定 Linux 用户运行，便于直接复用该用户的 `~/.ssh/` 密钥）。Daemon 集成 `sd-notify`，支持启动就绪通知与 Watchdog 死锁自愈。

```ini
# /usr/lib/systemd/system/sshtun.service
[Unit]
Description=SSHTun Cross-Platform SSH Tunnel Manager Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=sshtun
Group=sshtun
RuntimeDirectory=sshtun
RuntimeDirectoryMode=0750
StateDirectory=sshtun
ConfigurationDirectory=sshtun
ExecStart=/usr/bin/sshtun daemon --config /etc/sshtun/config.toml --socket /run/sshtun/sshtun.sock
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
WatchdogSec=30s

# 最小权限与沙箱加固
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictNamespaces=true
# 如需绑定 <1024 特权端口，可通过 systemd drop-in 取消下方注释：
# AmbientCapabilities=CAP_NET_BIND_SERVICE
# CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

### 2. CLI 三态交互体系

CLI 在同一二进制内融合三种互补形态，所有交互操作均通过 `sshtun-ipc` 与 Daemon 通信：

| 交互形态 | 触发方式 | 核心技术栈 | 适用场景与核心价值 |
| :--- | :--- | :--- | :--- |
| **非交互模式**<br>*(脚本/自动化)* | 传全参，或显式指定 `--non-interactive` / `--json` | `clap` v4 | Ansible、Shell 脚本、CI/CD、监控探针；零阻塞、结构化输出与明确退出码 |
| **向导模式**<br>*(Wizard 表单)* | 在 TTY 终端下省略必填参数（如 `sshtun tunnel add`）或加 `-i` | **`inquire`** | 一步步引导新增/编辑主机与隧道、导入 `~/.ssh/config`；实时表单校验与路径自动补全 |
| **全屏控制台**<br>*(TUI Dashboard)* | `sshtun tui`（或无参数启动默认进入） | **`ratatui`** + `crossterm` + `tui-input` | 无桌面服务器上的「桌面级」运维界面：实时流量监控、快捷启停、日志滚动、弹窗编辑与指纹审批 |

> **TTY 自动探测与安全降级**：仅当 `stdin` 与 `stdout` 均为 TTY 且未传入 `--non-interactive` 时进入交互模式；在管道、Cron 或无 TTY 环境下缺少必填参数直接以退出码 `2` 报错退出，绝不阻塞挂起。

#### 2.1 非交互命令行样例

```bash
# 1. 添加并测试 SSH 主机
sshtun host add prod-jump --addr 203.0.113.10:22 --user ops --key /etc/sshtun/keys/id_ed25519
sshtun host test prod-jump --strict-host-key=accept-new

# 2. 配置四种隧道模式
sshtun tunnel add db-prod --host prod-jump --mode l-r --local 127.0.0.1:15432 --remote 10.0.1.20:5432 --auto-start
sshtun tunnel add webhook --host prod-jump --mode r-l --remote 127.0.0.1:18080 --local 127.0.0.1:8080
sshtun tunnel add corp-socks --host prod-jump --mode d --local 127.0.0.1:1080
sshtun tunnel add lab-reverse-socks --host prod-jump --mode r-socks --remote 127.0.0.1:10808 --allow-cidr 192.168.50.0/24

# 3. 生命周期控制与运维可观测性
sshtun up db-prod                 # 启动单条隧道（支持 --all）
sshtun down webhook               # 停止隧道
sshtun status                     # 表格展示状态、模式、端点、实时速率、累计流量、重连次数
sshtun status --json              # 供 Prometheus / Zabbix / Shell 脚本采集
sshtun logs db-prod -f --lines 50 # 实时跟踪指定隧道日志
sshtun config reload              # 手动编辑纯文本 TOML 后校验并热重载
```

#### 2.2 向导式交互配置（`inquire`）

* **主机向导（`sshtun host add` / `edit`）**：自动补全 `:22` 端口与当前用户名；私钥路径支持自动补全扫描 `~/.ssh/` 与 `/etc/sshtun/keys/`；密码使用掩码输入不留 Shell 历史；`ProxyJump` 下拉搜索并阻止循环依赖；末尾即时测试连通性并支持终端高亮审批 TOFU 指纹。
* **隧道智能向导（`sshtun tunnel add` / `edit`）**：按所选模式动态分支：
  * `L-R`：调用 `system.probe_port` 预检本地端口冲突；监听 `0.0.0.0` 时弹出安全确认。
  * `R-L`：远端监听非环回地址时提示检查 `GatewayPorts`。
  * `-D`：可选 SOCKS5 账密鉴权；非环回且无鉴权时强制二次确认。
  * `-R`：强制引导配置本地出站 CIDR 白名单并校验合法性，防止远端任意穿透本地内网。
  * 收尾阶段渲染**数据流向预览卡片**，确认后保存并询问是否立即启动。
* **存量导入向导（`sshtun import`）**：调用 `config.preview_ssh_config` 渲染可模糊搜索的多选清单，提供同名冲突决策（跳过/覆盖/重命名）。

#### 2.3 全屏 TUI 控制台（`sshtun tui`，`ratatui`）

* **界面布局**：顶部状态栏（Daemon 端点、在线/异常数、聚合带宽）+ 左右主工作区（Host/模式分组导航 + 实时隧道列表与详情，窄终端自动折叠）+ 底部可折叠实时日志抽屉（按 `L` 切换）+ 模态弹窗层（新增/编辑表单、TOFU 指纹与口令审批弹窗）。
* **核心快捷键**：`↑/↓` 或 `j/k` 导航、`Space/Enter` 启停、`a/e/d` 增改删、`r` 强制重连、`t` 测试连通性、`/` 实时过滤、`L` 日志面板、`?` 帮助、`q` 退出界面（不中断后台隧道）。
* **终端健壮性**：使用 RAII Guard + `panic::set_hook` + 信号处理确保异常退出时绝对恢复终端 Raw Mode 与光标；遵循 `NO_COLOR`，在 `TERM=dumb` 或非 UTF-8 环境下自动降级为纯 ASCII 边框；全纯 Rust 无 `ncurses` 依赖，支持通过 Cargo Feature 按需裁剪 `tui`。

---

## 六、代码仓库结构规划（Monorepo）

```text
sshtun/
├── Cargo.toml                  # Rust Workspace 根配置
├── crates/
│   ├── sshtun-core/            # SSH 客户端、4 种隧道实现、SOCKS5 引擎、连接池、TOML 原子存储与 JSONL 审计
│   ├── sshtun-ipc/             # JSON-RPC 2.0 协议定义、UDS/Named Pipe 传输层、JSON Schema 生成器
│   ├── sshtun-daemon/          # 守护进程主循环、systemd sd-notify、信号热重载、安全权限校验
│   ├── sshtun-tui/             # ratatui 全屏控制台（状态机、IPC 事件桥接、组件与模态表单）
│   ├── sshtun-cli/             # 统一入口二进制 `sshtun`（daemon / 非交互命令 / inquire 向导 / TUI 入口）
│   └── sshtun-gui-linux/       # Linux 原生桌面应用 `sshtun-desktop`（GTK 4 + libadwaita + ksni）
├── apps/
│   ├── macos/                  # macOS 原生应用（SwiftUI + AppKit，Xcode / SwiftPM 工程）
│   └── windows/                # Windows 原生应用（WinUI 3 / C# NativeAOT 工程）
├── packaging/
│   ├── nfpm/                   # Linux server (`sshtun`) 与 desktop (`sshtun-desktop`) 的 nfpm.yaml 模板
│   ├── systemd/                # sshtun.service、sshtun@.service、默认 config.toml
│   ├── flatpak/                # Linux 桌面端 Flatpak manifest（io.github.xxx.SSHTun.yml）
│   ├── macos/                  # Info.plist、Entitlements、create-dmg 与 pkgbuild 脚本
│   └── windows/                # WiX v4 (.wxs) 安装包定义与 MSIX Manifest
└── .github/workflows/          # 跨平台 x86_64 + arm64 自动化编译、测试、签名与发布流水线
```

---

## 七、跨平台与双架构（x86_64 / arm64）构建与打包矩阵

针对 Linux 实施 **核心包与桌面包拆分策略**：`sshtun` 仅包含静态链接的核心二进制与 `systemd` 单元，适用于所有服务器与桌面；`sshtun-desktop` 仅包含 GTK4 界面并声明依赖 `sshtun`。

| 目标环境 | 架构支持 | 产物格式 | 打包工具与构建策略 | 关键交付与签名细节 |
| :--- | :--- | :--- | :--- | :--- |
| **Windows** | `x86_64`<br>`arm64` | **`.msi`**（主推）<br>`.msix`（可选） | GitHub Actions `windows-latest` + `windows-11-arm` 编译 Rust MSVC 目标与 WinUI 3 NativeAOT；使用 **WiX Toolset v4** 生成 `.msi` | 自动注册系统 PATH、创建开始菜单快捷方式、可选开机自启；Authenticode 代码签名消除 SmartScreen 拦截 |
| **macOS** | `x86_64`<br>`arm64`<br>*(Universal2)* | **`.dmg`**（桌面主推）<br>`.pkg`（企业/CLI） | 编译 `aarch64-apple-darwin` 与 `x86_64-apple-darwin`，用 `lipo` 合并 `sshtun` 核心与 SwiftUI App 为 **Universal2** 单包；`create-dmg` / `pkgbuild` 封装 | Developer ID 签名 + Apple `notarytool` 公证 + `stapler` 装订；不启用受限 Mac App Store Sandbox，确保正常读取 `~/.ssh/` 与 `SSH_AUTH_SOCK` |
| **Linux Server** | `x86_64`<br>`arm64` | **`.deb`**<br>**`.rpm`**<br>`.tar.gz` | 编译 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` 零依赖静态二进制；通过 **`nFPM`** 同步产出 `.deb` 与 `.rpm` | 内置 `postinstall` 自动创建 `sshtun` 系统用户/组并 `systemctl daemon-reload`；`preremove` 安全停止服务；彻底摆脱 `glibc` 与数据库 C 库冲突 |
| **Linux Desktop** | `x86_64`<br>`arm64` | **`.deb`**<br>**`.rpm`**<br>**Flatpak** | 在 `ubuntu-24.04` 与 `ubuntu-24.04-arm` 原生 Runner 编译 `sshtun-gui-linux`；`nFPM` 生成 `sshtun-desktop`（`Depends: sshtun, libgtk-4-1, libadwaita-1-0`） | 附带 `.desktop` 启动器、SVG 图标与 `systemd --user` 单元；同步提供 **Flatpak** 解决不同发行版 GTK4/libadwaita 版本碎片化 |

---

## 八、分阶段实施路线与验收标准

每个阶段结束均应沉淀完整的**阶段工作总结与复现文档**（包含环境依赖版本、构建命令、配置文件样例与自动化测试报告），确保第三方可独立复现该阶段全部产出。

1. **Phase 1：核心引擎与四种隧道模式闭环（`sshtun-core`）**
   * 完成 `russh` 连接复用、`ProxyJump`、Keepalive 指数退避重连、TOML 纯文本原子存储及 `L-R`、`R-L`、`-D`、`-R` 四种模式实现（含 `-R` 的本地 SOCKS5 解析器与 CIDR ACL）。
   * **验收标准**：基于 Docker 搭建多容器集成测试网络（模拟本地局域网 + 跳板机 + 远端内网），四种模式自动化端到端吞吐、断网重连恢复及 ACL 拦截测试 100% 通过。
2. **Phase 2：守护进程、IPC 与 Linux Server 完整交付（`sshtun-ipc` / `sshtun-daemon` / `sshtun-cli` / `sshtun-tui`）**
   * 完成 UDS/Named Pipe IPC 协议、TOML 纯文本配置热重载与 JSONL 审计日志、`systemd` 单元与 `sd-notify` 集成，以及三态 CLI（非交互命令、`inquire` 向导与 `ratatui` TUI）。
   * **验收标准**：通过 `nFPM` 产出 `x86_64` 与 `arm64` 的 `.deb`/`.rpm`，在 Debian/Ubuntu 与 RHEL/Rocky 洁净容器中完成安装、`systemctl enable --now sshtun`；验证向导式创建四种隧道、手工编辑 TOML 热重载、TUI 实时监控与异常退出终端恢复、以及 `--non-interactive` 管道防阻塞。
3. **Phase 3：Linux 原生桌面端交付（`sshtun-gui-linux`）**
   * 基于 `gtk4-rs` + `libadwaita-rs` + `ksni` 实现主界面、托盘常驻、实时流量监控、TOFU 指纹弹窗与 `~/.ssh/config` 导入向导。
   * **验收标准**：在 Wayland 与 X11（GNOME/KDE）环境下验证窗口关闭保活、托盘启停、深浅色切换及 `sshtun-desktop` 安装包 / Flatpak 正常安装运行。
4. **Phase 4：macOS 与 Windows 原生桌面端交付**
   * 并行开发 macOS（SwiftUI + AppKit）与 Windows（WinUI 3 NativeAOT）原生前端，基于 `sshtun-ipc` 自动导出的 Schema 联调所有接口。
   * **验收标准**：macOS 验证 Universal2 菜单栏交互、Keychain 凭据存取与开机自启；Windows 验证 Named Pipe SDDL 权限隔离、Credential Manager 存取、托盘通知与系统休眠唤醒自动重连。
5. **Phase 5：全平台 CI/CD 流水线、签名公证与发布验收**
   * 打通 GitHub Actions Tag 触发矩阵：自动执行全量单元测试、跨平台构建、代码签名/Apple 公证、生成 SHA-256 校验清单并发布 Release 资产。
   * **验收标准**：在 4 类目标环境 × 2 种架构（`x86_64` / `arm64`）上完成全新裸机安装、升级覆盖与完全卸载回归验证。