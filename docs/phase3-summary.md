# Phase 3 工作总结与复现文档：Linux 原生桌面端（`sshtun-gui-linux`）

## 1. 阶段交付概览

Phase 3 完整交付了基于 **GTK 4 + libadwaita + StatusNotifierItem (`ksni`)** 的纯 Rust Linux 原生桌面应用 `sshtun-desktop`、配套桌面集成元数据、`systemd --user` 用户级服务、`nFPM` 安装包（`.deb`/`.rpm`）与 Flatpak Manifest，达成 `AGENTS.md` 中 Phase 3 的全部目标与验收标准：

- **原生 GNOME HIG 桌面界面（零 WebView / Electron）**：
  - 采用 `AdwApplicationWindow` + `AdwNavigationSplitView` + `AdwToastOverlay` + `AdwPreferencesDialog`。
  - **左侧分组导航**：支持「全部隧道」、四种模式筛选（`L-R`、`R-L`、`-D`、`-R`）以及 SSH 主机清单（支持主机新增/编辑/删减与一键连通性测试）。
  - **中央实时隧道监控表**：以清晰方向徽章表达 4 种模式（例如 `Local 127.0.0.1:5432 ──▶ Remote 10.0.1.5:5432`、`Remote 127.0.0.1:10808 ◀── Local SOCKS5 (ACL: 192.168.50.0/24)`），实时展示状态徽章、每秒 TX/RX 速率、累计流量、活跃连接数与重连次数，提供启停/重启/编辑/删除按钮。
  - **底部可折叠实时日志抽屉**：基于 `gtk::Revealer` + `gtk::TextView` 订阅 Daemon 实时日志流。
- **系统托盘常驻与关闭窗口保活（`ksni`）**：
  - 实现 Freedesktop / KDE `StatusNotifierItem`（兼容 KDE Plasma 与 GNOME AppIndicator），在托盘标题/提示中实时展示活跃隧道数。
  - 托盘菜单动态列出全部隧道并支持勾选一键启停、「显示主窗口」、「一键全部停止」与「彻底退出（同时停止用户态 Daemon）」。
  - 点击主窗口关闭按钮（`close-request`）仅隐藏至托盘（`Propagation::Stop` + `ApplicationHoldGuard`），绝不中断后台运行中的 SSH 隧道。
- **完整原生弹窗与工作流**：
  - **主机与四模式隧道编辑器**：按 `L-R`/`R-L`/`-D`/`-R` 动态切换表单项，支持 `L-R`/`-D` 本地端口占用实时探测（`system.probe_port`）、`R-L` `GatewayPorts` 提示、`-R` CIDR 白名单即时校验。
  - **TOFU 主机指纹审批弹窗（`AdwAlertDialog`）**：监听 `auth.host_key_verify` 事件弹出（附带系统通知 `gio::Notification`），支持「拒绝 / 仅本次接受 / 接受并保存」；若其他客户端先行审批则响应 `auth.challenge_resolved` 自动关闭弹窗。
  - **`~/.ssh/config` 一键导入向导**：调用 `config.preview_ssh_config` 展示可勾选的主机与转发规则清单及冲突策略（跳过/覆盖/重命名）。
  - **深浅色主题切换**：通过 `AdwStyleManager` 支持「跟随系统 / 浅色 / 深色」即时切换（顶栏快捷按钮 + Preferences 面板）。
- **核心包与桌面包彻底解耦**：
  - 根 `Cargo.toml` 通过 `default-members` 将 `sshtun-gui-linux` 与无桌面服务器 crate 隔离，服务器编译/安装仍零 GTK/X11/Wayland 依赖。
  - `sshtun-desktop` 包通过 `nFPM` 声明依赖 `sshtun`、`libgtk-4-1`/`gtk4`、`libadwaita-1-0`/`libadwaita`，并附带 `.desktop` 启动器、SVG 图标、AppStream MetaInfo 与 `systemd --user` 单元。

---

## 2. 新增仓库结构清单

```text
sshtun/
├── crates/sshtun-gui-linux/
│   ├── Cargo.toml                            # gtk4 0.11 (v4_14) + libadwaita 0.9 (v1_5) + ksni 0.4
│   └── src/
│       ├── main.rs                           # Application 初始化、CSS、事件轮询与 --smoke-test 自动化自检
│       ├── backend.rs                        # 独立 Tokio 线程：IPC 自动重连、事件订阅与 ksni 托盘同步
│       ├── tray.rs                           # StatusNotifierItem 托盘（在线计数、动态隧道开关、退出控制）
│       ├── window.rs                         # AdwNavigationSplitView 主界面、流量监控、关闭隐藏保活与日志抽屉
│       ├── dialogs.rs                        # 主机/四模式隧道编辑器、TOFU 弹窗、SSH Config 导入与 Preferences
│       └── format.rs                         # 四模式方向文案、状态徽章与字节速率格式化（含单元测试）
├── packaging/
│   ├── docker/Dockerfile.gtk4-builder        # Debian 13 + GTK4 4.18 + libadwaita 1.7 + Xvfb + Weston + D-Bus
│   ├── linux-desktop/
│   │   ├── io.github.sshtun.SSHTun.desktop   # FreeDesktop 启动器（已通过 desktop-file-validate）
│   │   ├── io.github.sshtun.SSHTun.svg       # 矢量应用图标
│   │   └── io.github.sshtun.SSHTun.metainfo.xml # AppStream 元数据（已通过 appstreamcli validate）
│   ├── systemd/sshtun-user.service           # systemd --user 守护进程服务单元
│   ├── nfpm/sshtun-desktop.yaml              # sshtun-desktop .deb / .rpm 包定义
│   └── flatpak/io.github.sshtun.SSHTun.yml   # GNOME 47 Flatpak Manifest
└── scripts/
    ├── build_phase3_desktop.sh               # 编译、校验元数据并产出 sshtun-desktop .deb / .rpm
    └── verify_phase3_desktop.sh              # 洁净容器安装 + X11(Xvfb) & Wayland(Weston) + D-Bus 托盘验收
```

---

## 3. 环境与新增依赖版本

| 组件 / 依赖 | 版本 | 用途 |
| :--- | :--- | :--- |
| GTK 4 / libadwaita（容器内） | `4.18.6` / `1.7.6` | 原生 Linux Wayland/X11 GUI 运行与编译环境 |
| Xvfb / Weston / D-Bus（容器内） | `21.1.16` / `14.0.2` / `1.16.6` | 无头 X11 与 Wayland + StatusNotifierItem 实测验证 |
| `gtk4` (`gtk4-rs`) | `0.11.5` (`v4_14`) | GTK 4 Rust 绑定 |
| `libadwaita` (`libadwaita-rs`) | `0.9.2` (`v1_5`) | GNOME HIG Adwaita 组件与 `AdwStyleManager` |
| `ksni` | `0.4.0` (`tokio`) | StatusNotifierItem / AppIndicator 系统托盘 |

---

## 4. 构建、打包与独立复现命令

```bash
# 1. 构建 GTK4 + libadwaita + Xvfb + Weston 容器环境（宿主无需安装 GTK4 开发包）
docker build -f packaging/docker/Dockerfile.gtk4-builder -t sshtun-gtk4-builder:latest packaging/docker

# 2. 编译、Clippy 零告警检查、单元测试、元数据校验并产出 sshtun-desktop .deb / .rpm
bash scripts/build_phase3_desktop.sh

# 3. 洁净容器安装 sshtun + sshtun-desktop，并在 X11(Xvfb) 与 Wayland(Weston) 下执行全量实测验收
bash scripts/verify_phase3_desktop.sh

# 4. 验证无桌面服务器默认构建不受 GTK 依赖影响
cargo test
```

---

## 5. 产物清单与自动化验收报告

### 5.1 桌面端安装包产物（`dist/`）
- `dist/sshtun-desktop_0.1.0_amd64.deb`（2.9 MiB，`Depends: sshtun, libgtk-4-1, libadwaita-1-0`）
- `dist/sshtun-desktop-0.1.0-1.x86_64.rpm`（3.0 MiB，`Requires: sshtun, gtk4, libadwaita`）
- Flatpak Manifest：`packaging/flatpak/io.github.sshtun.SSHTun.yml`（`org.gnome.Platform//47`）

### 5.2 自动化校验与实测验收结果 — 100% 通过

| 验证项 | 执行环境 / 命令 | 关键实测结果 | 状态 |
| :--- | :--- | :--- | :--- |
| 静态检查与单元测试 | `cargo clippy -p sshtun-gui-linux --all-targets -- -D warnings` + `cargo test -p sshtun-gui-linux` | 0 warnings, 2/2 单元测试通过 | PASS |
| 无桌面服务器构建隔离 | 宿主机 `cargo test`（无 `libgtk-4-dev`） | 20/20 服务器/核心测试全部通过，零 GTK 依赖 | PASS |
| 桌面元数据规范校验 | `desktop-file-validate` + `appstreamcli validate --no-net` | 零错误通过 | PASS |
| 洁净容器 `.deb` 联动安装 | `dpkg -i sshtun_0.1.0_amd64.deb sshtun-desktop_0.1.0_amd64.deb` | 依赖满足，二进制、图标、`.desktop`、`systemd --user` 单元全部就位 | PASS |
| **X11 桌面环境验证** | `Xvfb :99` + `GDK_BACKEND=x11` + `dbus-run-session` + `--smoke-test` | `backend=GdkX11Display connected=true tray=true tunnels=4`；关闭窗口隐藏至托盘、托盘唤回与切换、深浅色主题切换、GUI 退出后 Daemon 仍保活 | PASS |
| **Wayland 桌面环境验证** | `weston --backend=headless` + `GDK_BACKEND=wayland` + `dbus-run-session` + `--smoke-test` | `backend=GdkWaylandDisplay connected=true tray=true tunnels=4`；关闭窗口隐藏至托盘、托盘唤回与切换、深浅色主题切换、GUI 退出后 Daemon 仍保活 | PASS |
| Flatpak Manifest 校验 | `packaging/flatpak/io.github.sshtun.SSHTun.yml` | Wayland/X11/StatusNotifierWatcher/IPC 权限与构建命令完整 | PASS |
