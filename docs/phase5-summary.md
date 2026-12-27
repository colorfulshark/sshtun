# Phase 5 工作总结与复现文档：全平台 CI/CD 流水线、签名公证与发布验收

## 1. 阶段交付概览

Phase 5 严格遵循 [AGENTS.md](../AGENTS.md) 第七、八章要求，打通了面向 **4 类目标环境 × 2 种架构（`x86_64` / `arm64`）** 的 GitHub Actions 自动化 CI/CD 与 Tag 发布流水线，完善了代码签名 / Apple 公证装订、确定性 `SHA256SUMS.txt` 与 Release Notes 生成、以及「全新裸机安装 → 升级覆盖 → 完全卸载」全生命周期回归验收体系：

- **GitHub Actions CI 与 Tag 发布流水线（`.github/workflows/`）**：
  - [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)：面向 `push` / `pull_request` / `workflow_dispatch`，自动执行 **3 端 IPC JSON Schema 一致性校验**（Rust / Windows / macOS 字节级比对）、打包配置静态校验、Rust 严格 `clippy -D warnings` + 单元测试 + 真实 PTY 交互测试 + Phase 1 多容器 Docker E2E、Linux Desktop 双架构（`ubuntu-24.04` & `ubuntu-24.04-arm`）GTK4 构建与 X11 冒烟、macOS Universal2（`macos-15`）全量验证、以及 Windows NativeAOT 双架构（`windows-latest` & `windows-11-arm`）验证。
  - [`.github/workflows/release.yml`](../.github/workflows/release.yml)：面向 **`v*.*.*` Tag 推送**与 `workflow_dispatch`（支持 `dry_run`、`require_signing`、`build_flatpak`、`build_msix`），自动执行版本语义与 `Cargo.toml` 对齐校验、4×2 全矩阵构建与签名公证、各平台全新安装/升级覆盖/完全卸载回归、`SHA256SUMS.txt`（可选 GPG 签名 `SHA256SUMS.txt.asc`）与结构化 `RELEASE_NOTES.md` 生成，并通过 `softprops/action-gh-release@v2` 自动发布 GitHub Release 资产。
- **跨平台打包、签名公证与平滑升级加固**：
  - **Linux Server（`x86_64` / `arm64`）**：`packaging/nfpm/scripts/postinstall.sh` 增强升级体验——检测到 `sshtun.service` 运行中时自动执行 `systemctl try-restart sshtun.service` 平滑切换到新版本，同时凭借 `config|noreplace` 保留 `/etc/sshtun/config.toml` 与 `/etc/sshtun/conf.d/*.toml`；`postremove.sh` 在 `dpkg -P`（purge）时清理 `/var/lib/sshtun` 与 `/run/sshtun`。`scripts/build_phase2_packages.sh` 支持 Docker 静态 musl 与原生 Runner 双模式及自定义版本号。
  - **Linux Desktop（`x86_64` / `arm64`）**：`scripts/build_phase3_desktop.sh` 与 `scripts/verify_phase3_desktop.sh` 解除 `amd64`/`0.1.0` 硬编码，自动识别 `x86_64`/`aarch64` 并支持原生 CI Runner；新增 `packaging/nfpm/scripts/desktop-postinstall.sh` / `desktop-postremove.sh` 刷新桌面菜单与图标缓存；新增 `scripts/build_flatpak_bundle.sh` 通过 `cargo vendor` 离线打包并导出单文件 `.flatpak`（支持 `x86_64` 与 `aarch64`）。
  - **macOS Universal2（`arm64` + `x86_64`）**：`scripts/build_phase4_macos.sh` 升级支持 Developer ID Application / Installer 正式签名（含 Hardened Runtime `--options runtime --timestamp` 及 `.dmg` 签名）、Apple `xcrun notarytool submit --wait`（支持 App Store Connect API Key 与 Apple ID 两种凭据）+ `xcrun stapler staple/validate` 公证装订、`REQUIRE_SIGNING=1` 严格拦截，并同步导出独立 Universal2 CLI 压缩包 `sshtun-<ver>-universal-apple-darwin.tar.gz`。
  - **Windows NativeAOT（`x64` / `arm64`）**：`scripts/build_phase4_windows.ps1` 升级支持 Authenticode 代码签名（`signtool.exe /fd SHA256 /tr http://timestamp.digicert.com /td SHA256` 签名 `sshtun.exe`、`SSHTun.App.exe`、`.msi` 与可选 `.msix`，并用 `Get-AuthenticodeSignature` 校签）、`-RequireSigning` 严格拦截、`-BuildMsix` 可选打包、以及便携版 CLI 压缩包 `sshtun-<ver>-windows-<arch>.zip`。
  - **三端 Schema 与跨平台 Clippy 同步修复**：将 `apps/windows/Schema/ipc-schema.json` 同步至最新单一事实来源（补齐 `config.reload` / `ReloadSummary`，三端 SHA-256 完全一致）；修复 `crates/sshtun-ipc/src/transport.rs` 在 Linux 下 `clippy --all-targets -- -D warnings` 的 `unused_imports` 告警。
- **4×2 全生命周期回归与流水线校验套件**：
  - `scripts/verify_phase5_lifecycle_linux.sh`：覆盖 Debian 13（`.deb`）与 Rocky Linux 9（`.rpm`）洁净 `systemd` 容器的 **V1 安装 → 运行中升级 V2（校验 `MainPID` 切换与配置保留）→ 卸载/彻底清除**，`arm64` 静态 ELF/包元数据检查，以及 Linux Desktop `.deb`/`.rpm` 的 **V1 安装 → V2 升级 → X11 & Wayland 实时冒烟 → 彻底卸载**。
  - `scripts/verify_phase5_lifecycle_macos.sh`：覆盖 macOS Universal2 `.pkg` 的 **V1 安装 → Universal2 `arm64`/`x86_64` 双架构校验 → V2 升级与用户配置保留 → 完全卸载与 Receipt 清理**。
  - `scripts/verify_phase5_lifecycle_windows.ps1`：覆盖 Windows `x64`/`arm64` WiX v4 `.msi` 的 **静默安装（`msiexec /i`）→ `<MajorUpgrade>` 升级 V2（单 ARP 记录 + 用户配置保留）→ 静默卸载（`msiexec /x`）与 PATH / 开始菜单 / 注册表零残留校验**。
  - `scripts/verify_phase5_release_pipeline.py` & `scripts/generate_release_notes.py`：静态校验全部工作流 YAML、打包清单、三端 Schema 一致性，并对 21 个 4×2 模拟发布产物执行端到端 `SHA256SUMS.txt` 与 `RELEASE_NOTES.md` 生成/校验。

---

## 2. 新增与修改文件清单

```text
sshtun/
├── .github/workflows/
│   ├── ci.yml                                   # Push / PR 全平台 CI 流水线（Schema、Rust、Docker E2E、GTK4、macOS、Windows）
│   └── release.yml                              # Tag (v*.*.*) & 手动触发的 4x2 构建、签名公证、生命周期回归与 Release 发布流水线
├── apps/windows/Schema/ipc-schema.json          # 与 crates/sshtun-ipc/schema/ipc-schema.json 三端同步
├── crates/sshtun-ipc/src/transport.rs           # 修复 Linux 下 cfg(target_os = "macos") 测试引入的 unused_imports 告警
├── packaging/nfpm/
│   ├── sshtun-desktop.yaml                      # 挂接桌面菜单/图标缓存刷新脚本
│   └── scripts/
│       ├── postinstall.sh                       # 升级时对运行中的 sshtun.service 执行 systemctl try-restart
│       ├── postremove.sh                        # Debian purge 时清理 /var/lib/sshtun 与 /run/sshtun
│       ├── desktop-postinstall.sh               # update-desktop-database / gtk-update-icon-cache
│       └── desktop-postremove.sh                # 卸载后刷新桌面菜单与图标缓存
├── scripts/
│   ├── build_phase2_packages.sh                 # 支持 Docker/Native 双模式、自定义版本与输出目录
│   ├── build_phase3_desktop.sh                  # 支持 x86_64/arm64 自动检测与原生 CI Runner
│   ├── build_flatpak_bundle.sh                  # cargo vendor 离线构建并导出单文件 .flatpak（x86_64/aarch64）
│   ├── build_phase4_macos.sh                    # 新增 DMG 签名、Apple notarytool 公证 + stapler 装订与 CLI tarball
│   ├── build_phase4_windows.ps1                 # 新增 Authenticode signtool 签名、可选 MSIX 打包与 CLI zip
│   ├── verify_phase3_desktop.sh                 # 解除 0.1.0 / amd64 硬编码
│   ├── generate_release_notes.py                # 生成确定性 SHA256SUMS.txt 与 4x2 下载矩阵 RELEASE_NOTES.md
│   ├── verify_phase5_lifecycle_linux.sh         # Linux Server (deb/rpm/arm64) + Desktop (deb/rpm/X11/Wayland) 全生命周期回归
│   ├── verify_phase5_lifecycle_macos.sh         # macOS Universal2 (.pkg) 全生命周期回归
│   ├── verify_phase5_lifecycle_windows.ps1      # Windows (x64/arm64 .msi) 全生命周期回归
│   └── verify_phase5_release_pipeline.py        # 工作流 YAML、三端 Schema、打包清单与 21 产物校验器
└── docs/phase5-summary.md                       # 本阶段总结与复现文档
```

---

## 3. 4 类目标环境 × 2 种架构发布产物矩阵

| 目标环境 | 架构 | CI Runner | 发布产物 | 签名与公证机制 |
| :--- | :--- | :--- | :--- | :--- |
| **Linux Server** | `x86_64`<br>`arm64` | `ubuntu-24.04`（静态 musl 交叉编译） | `sshtun_<ver>_amd64.deb`<br>`sshtun_<ver>_arm64.deb`<br>`sshtun-<ver>-1.x86_64.rpm`<br>`sshtun-<ver>-1.aarch64.rpm`<br>`sshtun-<ver>-x86_64-unknown-linux-musl.tar.gz`<br>`sshtun-<ver>-aarch64-unknown-linux-musl.tar.gz` | `SHA256SUMS.txt` + 可选 GPG 离线签名（`SHA256SUMS.txt.asc`） |
| **Linux Desktop** | `x86_64`<br>`arm64` | `ubuntu-24.04`<br>`ubuntu-24.04-arm` | `sshtun-desktop_<ver>_amd64.deb`<br>`sshtun-desktop_<ver>_arm64.deb`<br>`sshtun-desktop-<ver>-1.x86_64.rpm`<br>`sshtun-desktop-<ver>-1.aarch64.rpm`<br>`sshtun-desktop-<ver>-x86_64.flatpak`<br>`sshtun-desktop-<ver>-aarch64.flatpak` | `SHA256SUMS.txt` + 可选 GPG 签名 |
| **macOS** | `x86_64` + `arm64`<br>*(Universal2)* | `macos-15` | `sshtun-<ver>-macos-universal2.dmg`<br>`sshtun-<ver>-macos-universal2.pkg`<br>`sshtun-<ver>-universal-apple-darwin.tar.gz` | Developer ID Application / Installer + Hardened Runtime + Apple `notarytool` 公证 + `stapler` 装订 |
| **Windows** | `x86_64` (`x64`)<br>`arm64` | `windows-latest`<br>`windows-11-arm` | `sshtun-<ver>-windows-x64.msi`<br>`sshtun-<ver>-windows-arm64.msi`<br>`sshtun-<ver>-windows-x64.msix` *(可选)*<br>`sshtun-<ver>-windows-arm64.msix` *(可选)*<br>`sshtun-<ver>-windows-x64.zip`<br>`sshtun-<ver>-windows-arm64.zip` | Authenticode SHA-256 + RFC 3161 时间戳（`signtool.exe`） |

---

## 4. GitHub Actions Secrets 签名与公证配置指南

在 GitHub 仓库 `Settings -> Secrets and variables -> Actions` 中按需配置以下 Secrets（未配置时默认以 Ad-hoc / 未签名模式完成构建与测试；若传入 `require_signing=true` 或设置 `REQUIRE_SIGNING=1`，缺少凭据将主动失败阻断发布）：

| 平台 | Secret 名称 | 说明 |
| :--- | :--- | :--- |
| **macOS** | `MACOS_APP_CERT_P12_BASE64` / `MACOS_APP_CERT_PASSWORD` | Base64 编码的 Developer ID Application `.p12` 证书及导出密码 |
| **macOS** | `MACOS_INSTALLER_CERT_P12_BASE64` / `MACOS_INSTALLER_CERT_PASSWORD` | Base64 编码的 Developer ID Installer `.p12` 证书及导出密码 |
| **macOS** | `MACOS_SIGN_IDENTITY` / `MACOS_INSTALLER_IDENTITY` | 证书通用名称（如 `Developer ID Application: ... (TEAMID)`） |
| **macOS** | `APPLE_API_KEY_P8_BASE64` / `APPLE_API_KEY_ID` / `APPLE_API_ISSUER_ID` | App Store Connect API Key（推荐用于 `notarytool`）；或改配 `APPLE_ID` / `APPLE_APP_SPECIFIC_PASSWORD` / `APPLE_TEAM_ID` |
| **Windows** | `WINDOWS_SIGN_PFX_BASE64` / `WINDOWS_SIGN_PFX_PASSWORD` | Base64 编码的 Authenticode 代码签名 `.pfx` 证书及密码 |
| **通用校验** | `GPG_PRIVATE_KEY` / `GPG_PASSPHRASE` | 可选，用于生成 `SHA256SUMS.txt.asc` 分离签名 |

---

## 5. 环境依赖与独立复现命令

### 5.1 本机实测环境（Linux `x86_64` 宿主机）

| 工具 / 组件 | 版本 | 用途 |
| :--- | :--- | :--- |
| OS / Arch | Linux `x86_64` | 宿主机构建、Docker 容器验证 |
| Rust / Cargo | `1.100.1` (Edition 2024) | 核心编译、Clippy、单元与集成测试 |
| Docker | `29.10.2` (BuildKit `v0.35.2`) | `musl` 交叉编译、Debian 13 / Rocky 9 `systemd` 容器与 GTK4 X11/Wayland 容器 |
| nFPM | `/usr/bin/nfpm` | `.deb` / `.rpm` 双架构打包 |
| Python / PyYAML | Python `3.13` + `PyYAML` | 流水线校验、Release Notes 与 SHA-256 生成、PTY 测试 |

### 5.2 本地复现与发布命令

```bash
# 1. 静态与功能校验：工作流 YAML、3 端 Schema 一致性、全部打包清单、21 产物模拟 SHA256SUMS
python3 scripts/verify_phase5_release_pipeline.py

# 2. Rust 全量静态检查与单测
cargo clippy --all-targets -- -D warnings
cargo test --locked

# 3. 构建 Linux Server (x86_64 + arm64) 与 Linux Desktop (x86_64) 标准安装包
bash scripts/build_phase2_packages.sh
bash scripts/build_phase3_desktop.sh

# 4. 执行 Linux 全生命周期回归（Debian 13 deb + Rocky 9 rpm + arm64 检查 + Desktop X11/Wayland）
bash scripts/verify_phase5_lifecycle_linux.sh --all

# 5. 生成统一 SHA256SUMS.txt 与 RELEASE_NOTES.md 并逐一校验
python3 scripts/generate_release_notes.py --version 0.1.0 --assets-dir dist
(cd dist && sha256sum -c SHA256SUMS.txt)

# 6. 触发 GitHub Actions 正式全平台 Tag 发布（同步推送 tag 即可触发 release.yml）
# git tag -s v0.1.0 -m "Release v0.1.0"
# git push origin v0.1.0
```

在 macOS (`macos-15`) 与 Windows (`windows-latest` / `windows-11-arm`) 原生环境或对应 CI Runner 上复现生命周期验收：

```bash
# macOS Universal2 构建 + 冒烟 + 安装/升级/卸载全生命周期回归
bash scripts/build_phase4_macos.sh 0.1.0
bash scripts/verify_phase4_macos.sh 0.1.0
bash scripts/verify_phase5_lifecycle_macos.sh 0.1.0 0.1.1
```

```powershell
# Windows (x64 或 arm64) 构建 + 测试 + MSI 安装/升级/卸载全生命周期回归
pwsh -File scripts/build_phase4_windows.ps1 -Arch x64 -Version 0.1.0 -BuildMsix
pwsh -File scripts/verify_phase4_windows.ps1 -Arch x64 -Version 0.1.0
pwsh -File scripts/verify_phase5_lifecycle_windows.ps1 -Arch x64 -Version 0.1.0 -UpgradeVersion 0.1.1
```

---

## 6. 自动化测试与全生命周期验收报告

### 6.1 本次实测通过项（Linux `x86_64` 宿主机 + 洁净 Docker 容器）

| 验证项 | 覆盖范围与实测现象 | 状态 |
| :--- | :--- | :--- |
| CI/CD 流水线与打包清单校验 | `verify_phase5_release_pipeline.py`：`ci.yml`/`release.yml` 4×2 矩阵校验、3 端 IPC JSON Schema 一致（`sha256=7954e0ca5181b78e...`）、nFPM/Flatpak/WiX/MSIX/plist/systemd 清单校验、21 产物模拟 `SHA256SUMS.txt` 与 `RELEASE_NOTES.md` 生成 | **PASS** |
| Rust 严格静态检查与单测 | `cargo clippy --all-targets -- -D warnings`（0 warnings）+ `cargo test --locked`（23/23 通过，含 `sshtun-core`/`sshtun-ipc`/`sshtun-daemon`/`sshtun-tui`/`sshtun-cli`） | **PASS** |
| **Linux Server `.deb`（Debian 13 `systemd`）** | 洁净安装 `0.1.0`（`MainPID=165`，静态零 glibc 依赖，导入自定义 `config.toml` 与 `conf.d/20-lifecycle.toml`）→ 运行中升级 `0.1.1`（`MainPID 165 -> 285` 平滑重启，自定义 Host/Tunnel 完整保留）→ `dpkg -r` + `dpkg -P` 完全卸载零残留 | **PASS** |
| **Linux Server `.rpm`（Rocky Linux 9 `systemd`）** | 洁净安装 `0.1.0`（`MainPID=119`，加载 `config.toml` + `conf.d`）→ `rpm -Uvh` 升级 `0.1.1`（`MainPID 119 -> 204` 平滑重启，用户配置保留）→ `rpm -e` 停止服务并彻底卸载 | **PASS** |
| **Linux Server `arm64` / `aarch64`** | 校验 `sshtun_0.1.0_arm64.deb`、`sshtun-0.1.0-1.aarch64.rpm`、`sshtun-0.1.0-aarch64-unknown-linux-musl.tar.gz` 及 V2 升级包：提取的二进制为 `ELF 64-bit ARM aarch64, statically linked` 且与 `.tar.gz` 字节完全一致 | **PASS** |
| **Linux Desktop `.deb` & `.rpm`（GTK4 + X11/Wayland）** | 洁净安装 `0.1.0`（`sshtun` + `sshtun-desktop`）→ 升级覆盖 `0.1.1` → 实测 X11（`Xvfb` / `GdkX11Display`）与 Wayland（`Weston` / `GdkWaylandDisplay`）双后端 + D-Bus `ksni` 托盘冒烟全部通过、关闭窗口后台 Daemon 保活 → `dpkg -P` 彻底卸载零残留；同步校验 `.rpm` 元数据与文件清单 | **PASS** |
| 本地产物校验清单 | `dist/SHA256SUMS.txt` 与 `dist/RELEASE_NOTES.md` 生成并经 `sha256sum -c` 8/8 `OK` | **PASS** |

### 6.2 本地 `dist/SHA256SUMS.txt` 实测校验清单（`v0.1.0`）

```text
bf9d9e39d5f0b7b61d735fa3050b793e39515d6c10024f761ba58cdde3f069ff  sshtun-0.1.0-1.aarch64.rpm
d5ead45ca2da9175bc68a956e8b5c81f9a4f5d07c7aca65eb9a309a5ec6cdb7b  sshtun-0.1.0-1.x86_64.rpm
8b81ce7c3826aada78aeca0c9ea6f49b681325537627c6a044e28f2e6a934b60  sshtun-0.1.0-aarch64-unknown-linux-musl.tar.gz
3e3cf0b07178d950063f86ce75b04178b871e63c01ebdc8335037a706636211e  sshtun-0.1.0-x86_64-unknown-linux-musl.tar.gz
fc5487578e534b7ada64d34fc8e5320d6172558fcd34f98fa64c441685d4590a  sshtun-desktop-0.1.0-1.x86_64.rpm
a99f856f9144e49d432b7b747dacbb774ee66c9d999093bfea7d8e3b7c3dfb36  sshtun-desktop_0.1.0_amd64.deb
14ed4558b10e3ce3526322b2fdac7f11db09b0dbf7ef1a841a4eadfaebe7c6d1  sshtun_0.1.0_amd64.deb
6aa25c8e179e7b7b7df3ae97b07c45e61b299f26c19df6a47013f5952862ea84  sshtun_0.1.0_arm64.deb
```

### 6.3 跨宿主原生 Runner 执行说明

当前本地开发机为 Linux `x86_64`，因此 **Linux Desktop `arm64`**（含 `aarch64` Flatpak）、**macOS Universal2（`arm64` + `x86_64`）** 与 **Windows NativeAOT（`x64` + `arm64`）** 的原生编译、签名公证与生命周期脚本（`verify_phase5_lifecycle_macos.sh`、`verify_phase5_lifecycle_windows.ps1`、`verify_phase5_lifecycle_linux.sh --desktop-native`）已完整接入 `.github/workflows/release.yml` 对应原生 Runner（`ubuntu-24.04-arm`、`macos-15`、`windows-latest`、`windows-11-arm`），推送 `v0.1.0` Tag 或在 GitHub Actions 中运行 `Release` 工作流（`dry_run=true`）即可在真实原生环境完成全矩阵端到端执行与产物发布。
