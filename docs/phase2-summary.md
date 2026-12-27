# Phase 2 工作总结与复现文档：守护进程、本地 IPC、三态 CLI 与 Linux Server 双架构交付

## 1. 阶段交付概览

Phase 2 完整交付了 SSHTun 的本地通信协议层、常驻守护进程、全屏 TUI、三态 CLI、`systemd` 服务单元及基于 `nFPM` 的 `x86_64` / `arm64` 零依赖静态安装包，全面达成 `AGENTS.md` 中 Phase 2 的全部目标与验收标准：

- **本地 IPC 通信协议层（`sshtun-ipc`）**：
  - 实现 4 字节大端长度头 + UTF-8 JSON-RPC 2.0 全双工帧协议（支持并发请求/响应关联与服务端实时事件推送 `events.push`）。
  - 实现跨平台传输与权限隔离：Linux 系统模式 `/run/sshtun/sshtun.sock`（`0660`, `sshtun` 组 + `SO_PEERCRED` UID/GID 与附加组校验）、用户模式 `$XDG_RUNTIME_DIR/sshtun.sock`（`0600`）、macOS UDS 路径及 Windows Named Pipe 抽象。
  - 实现完整 RPC 方法族：`system.{ping,version,shutdown,probe_port,trigger_reconnect}`、`host.{list,upsert,delete,test}`、`tunnel.{list,upsert,delete,start,stop,restart}`、`config.{preview_ssh_config,import_ssh_config,reload,apply_toml,export_toml}`、`auth.respond_challenge`、`events.subscribe`、`logs.tail`。
  - 基于 `schemars` 实现单一事实来源 JSON Schema 导出（`sshtun schema` / `crates/sshtun-ipc/schema/ipc-schema.json`），供 Phase 4 Swift / C# 客户端 DTO 对齐。
- **常驻守护进程（`sshtun-daemon`）**：
  - 集成纯文本 TOML 原子持久化（支持 `conf.d/*.toml`、`SIGHUP` 与 `sshtun config reload` 校验后平滑差量热重载）与 JSONL 审计日志（`/var/lib/sshtun/audit.jsonl`）、`auto_start` 自动拉起、1 秒级实时指标广播与有界日志环形缓冲。
  - 实现 `ChallengeBroker` 跨客户端 TOFU 指纹交互仲裁：向所有在线订阅客户端广播 `auth.host_key_verify`，任一客户端审批后广播 `auth.challenge_resolved` 令其余客户端自动关闭弹窗。
  - 集成 `sd-notify`（`READY=1`、`WATCHDOG=1` 心跳、`RELOADING=1`、`STOPPING=1`），完整适配 `systemd` `Type=notify` 与 `WatchdogSec=30s`。
- **全屏 TUI 控制台（`sshtun-tui`，`ratatui` + `crossterm`）**：
  - 顶部状态栏（端点、在线/重连/错误计数、聚合速率）+ 窄屏自动折叠分组侧边栏 + 实时隧道监控表 + 可折叠实时日志抽屉（`L`）+ 模态弹窗（增改表单 `a`/`e`、删除确认 `d`、TOFU 指纹审批、帮助 `?`）。
  - 终端健壮性：RAII `TerminalGuard` + `panic::set_hook` + `SIGTERM`/`SIGINT` 信号捕获，确保正常或异常退出时绝对恢复终端 Raw Mode（`ICANON`/`ECHO`）、退出备用屏并显示光标；遵循 `NO_COLOR`，在 `TERM=dumb` 或非 UTF-8 环境下自动降级为纯 ASCII 边框；支持通过 Cargo Feature `--no-default-features` 裁剪 `tui`。
- **三态统一 CLI（`sshtun-cli`，统一二进制 `sshtun`）**：
  - **非交互模式**：完整支持 `daemon`、`host`、`tunnel`、`up`/`down`/`restart`、`status [--json]`、`logs [-f --lines]`、`config apply/export`、`import`、`ping`、`schema`。
  - **TTY 自动探测与管道防阻塞**：无 TTY 或指定 `--non-interactive` 时缺失必填参数直接以退出码 **`2`** 立即退出，绝不挂起。
  - **向导模式（`inquire`）**：主机向导（私钥扫描自动补全、掩码口令、防环 `ProxyJump` 选择、即时连通性测试与 TOFU 交互审批）、四种隧道动态分支向导（`L-R` 端口占用预检与 `0.0.0.0` 安全确认、`R-L` `GatewayPorts` 提示、`-D` 鉴权确认、`-R` 强制 CIDR 白名单校验 + 数据流向预览卡片）、以及 `~/.ssh/config` 模糊多选导入向导。
- **`systemd` 单元与双架构静态打包（`x86_64` + `arm64`）**：
  - 提供加固系统服务 `packaging/systemd/sshtun.service`、按用户模板服务 `packaging/systemd/sshtun@.service` 与默认 `/etc/sshtun/config.toml`。
  - 通过 `zig cc` + `rust-lld` 交叉编译 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` 零依赖静态二进制，使用 `nFPM` 产出 `.deb`、`.rpm`、`.tar.gz` 与 `SHA256SUMS`。

---

## 2. 新增仓库结构清单

```text
sshtun/
├── crates/
│   ├── sshtun-ipc/
│   │   ├── schema/ipc-schema.json            # 导出的统一 JSON Schema（单一事实来源）
│   │   ├── src/{lib,error,framing,protocol,schema,transport,client}.rs
│   │   └── tests/ipc_protocol.rs
│   ├── sshtun-daemon/
│   │   ├── src/{lib,challenge,logs,rpc}.rs
│   │   └── tests/daemon_ipc.rs
│   ├── sshtun-tui/
│   │   ├── src/{lib,state,terminal,ui}.rs
│   │   └── tests/tui_render.rs
│   └── sshtun-cli/
│       ├── src/{main,output,wizards}.rs
│       └── tests/cli_integration.rs
├── packaging/
│   ├── docker/Dockerfile.musl-builder        # Fedora 43 + Zig 0.16.0 静态 musl 双架构交叉构建镜像
│   ├── systemd/{sshtun.service,sshtun@.service,config.toml}
│   └── nfpm/
│       ├── sshtun.yaml                       # 参数化 nFPM 包定义（零 GUI 依赖）
│       └── scripts/{postinstall,preremove,postremove}.sh
├── tests/
│   ├── phase2_pty_test.py                    # 真实 Linux PTY 交互向导（4模式）+ TUI SIGTERM 恢复测试
│   └── docker/{Dockerfile.systemd-debian,Dockerfile.systemd-rocky}
└── scripts/
    ├── build_phase2_packages.sh              # 双架构 musl 编译 + nFPM 打包 + SHA256SUMS
    └── verify_phase2_systemd_containers.sh   # Debian 13 & Rocky Linux 9 洁净 systemd 容器验收脚本
```

---

## 3. 环境与新增依赖版本

| 组件 / 依赖 | 版本 | 用途 |
| :--- | :--- | :--- |
| `rustc` / `cargo` | `1.100.1` (`x86_64/aarch64-unknown-linux-musl`) | 静态双架构构建 |
| `zig` (容器内) | `0.16.0` | `x86_64-linux-musl` & `aarch64-linux-musl` C 交叉编译（`aws-lc-sys`） |
| `nfpm` | `2.49.2` | 同步产出 `.deb` 与 `.rpm` |
| `schemars` | `1.2.3` (`chrono04`, `uuid1`) | IPC JSON Schema 生成 |
| `clap` | `4.6.10` (`derive`, `env`) | CLI 命令解析 |
| `inquire` | `0.9.5` | TTY 交互式向导 |
| `ratatui` / `crossterm` | `0.30.2` / `0.29.0` | 全屏 TUI 与终端控制 |
| `sd-notify` | `0.5.1` | `systemd` `READY` / `WATCHDOG` / `RELOADING` / `STOPPING` |
| `nix` | `0.31.4` | Unix 用户/组与 Socket 权限控制 |

---

## 4. 构建、打包与独立复现命令

```bash
# 1. 全 Workspace 静态检查与无 TUI 裁剪编译验证
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p sshtun-cli --no-default-features

# 2. 运行全 Workspace 单元与集成测试（Core + IPC + Daemon + TUI + CLI）
cargo test --workspace

# 3. 运行本机真实 PTY 向导与 TUI 异常退出终端恢复测试
cargo build -p sshtun-cli
python3 tests/phase2_pty_test.py ./target/debug/sshtun

# 4. 构建 x86_64 & arm64 静态 musl 二进制并通过 nFPM 产出 .deb / .rpm / .tar.gz
bash scripts/build_phase2_packages.sh

# 5. 在 Debian 13 与 Rocky Linux 9 洁净 systemd 容器中完成端到端安装与验收
bash scripts/verify_phase2_systemd_containers.sh
```

---

## 5. 双架构产物清单（`dist/`）

实测构建产物及静态链接校验结果：

- `x86_64` 二进制：`ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, stripped`
- `arm64` 二进制：`ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped`

| 产物文件 | 大小 | 架构 | 格式 |
| :--- | :--- | :--- | :--- |
| `dist/sshtun_0.1.0_amd64.deb` | 5.8 MiB | `x86_64` (`amd64`) | Debian / Ubuntu `.deb` |
| `dist/sshtun_0.1.0_arm64.deb` | 5.5 MiB | `arm64` | Debian / Ubuntu `.deb` |
| `dist/sshtun-0.1.0-1.x86_64.rpm` | 6.0 MiB | `x86_64` | RHEL / Rocky / Fedora `.rpm` |
| `dist/sshtun-0.1.0-1.aarch64.rpm` | 5.6 MiB | `aarch64` | RHEL / Rocky / Fedora `.rpm` |
| `dist/sshtun-0.1.0-x86_64-unknown-linux-musl.tar.gz` | 5.7 MiB | `x86_64` | 零依赖静态压缩包 |
| `dist/sshtun-0.1.0-aarch64-unknown-linux-musl.tar.gz` | 5.3 MiB | `aarch64` | 零依赖静态压缩包 |

---

## 6. 自动化测试与洁净容器验收报告

### 6.1 Cargo Workspace 测试 — 20 / 20 通过（0 警告）
- `sshtun-core`（`unit_core`）：**8 / 8 PASS**
- `sshtun-ipc`（`ipc_protocol`）：**3 / 3 PASS**（帧编解码、JSON Schema 完整性、UDS `0600` + `SO_PEERCRED`）
- `sshtun-daemon`（`daemon_ipc`）：**3 / 3 PASS**（全 RPC 生命周期 + TOML/SSH config 导入冲突策略、多客户端 `ChallengeBroker` 广播与自动消窗、事件流推送）
- `sshtun-tui`（`tui_render`）：**3 / 3 PASS**（宽/窄屏自适应布局、日志抽屉与全部模态弹窗、`NO_COLOR`/纯 ASCII 降级、4 模式表单构建）
- `sshtun-cli`（`cli_integration`）：**3 / 3 PASS**（无 TTY / `--non-interactive` 管道防阻塞退出码 `2`、`schema` 导出、全量 CRUD 与 TOML 导出）

### 6.2 洁净 `systemd` 容器验收（Debian 13 `.deb` & Rocky Linux 9 `.rpm`）— 100% 通过

| 验证项 | Debian 13 (`.deb`) | Rocky Linux 9 (`.rpm`) |
| :--- | :--- | :--- |
| 洁净包安装 + `arm64`/`aarch64` 元数据校验 | PASS (`dpkg -i` / `dpkg-deb -I`) | PASS (`rpm -ivh` / `rpm -qip`) |
| `postinstall` 创建 `sshtun` 系统用户/组与目录权限 | PASS (`uid=997(sshtun)`) | PASS (`uid=998(sshtun)`) |
| 静态二进制零 glibc 依赖校验 (`ldd`) | PASS | PASS |
| `systemctl enable --now sshtun`（`Type=notify` `READY=1`） | PASS (`enabled` / `active`) | PASS (`enabled` / `active`) |
| `/run/sshtun/sshtun.sock` (`0660 sshtun:sshtun`) + `sshtun --json ping` | PASS | PASS |
| `--non-interactive` 与 `< /dev/null` 管道防阻塞（退出码 `2`） | PASS | PASS |
| `systemctl reload sshtun` (`SIGHUP`) + `sshtun config reload` + `conf.d/*.toml` + `audit.jsonl` | PASS (`MainPID` 不变) | PASS (`MainPID` 不变) |
| 真实 PTY 向导创建 Host + 四种隧道（`L-R`, `R-L`, `-D`, `-R`） | PASS | PASS |
| 真实 PTY `sshtun tui` 实时监控 + `SIGTERM` 异常退出终端 `ICANON`/`ECHO`/光标恢复 + Daemon 保活 | PASS | PASS |
| 洁净卸载（`dpkg -r` / `rpm -e`）安全停止服务 | PASS | PASS |
