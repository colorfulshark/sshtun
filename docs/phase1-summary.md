# Phase 1 工作总结与复现文档：`sshtun-core` 核心引擎与四种隧道模式闭环

## 1. 阶段交付概览

Phase 1 已完整交付纯 Rust SSH 隧道核心引擎 crate `sshtun-core` 及基于 Docker 多容器网络拓扑的自动化端到端验证体系，达成 `AGENTS.md` 中 Phase 1 的全部功能目标与验收标准：

- **四种隧道模式完整闭环**：
  - `L-R`（`LocalForward`）：本地监听 TCP → SSH `direct-tcpip` 通道 → 远端目标双向透传（默认绑定 `127.0.0.1`）。
  - `R-L`（`RemoteForward`）：发送 `tcpip-forward` 全局请求 → 路由远端回调 `forwarded-tcpip` 通道 → 本地拨号双向透传（非环回地址失败时附带 `GatewayPorts` 诊断提示）。
  - `-D`（`LocalDynamic`）：内置异步 RFC 1928 / RFC 1929 SOCKS5 服务端（支持 IPv4 / IPv6 / 域名远端 DNS 解析防泄露、可选账密鉴权）→ 动态开启 `direct-tcpip` 通道。
  - `-R`（`RemoteDynamic`）：发送 `tcpip-forward`（默认绑定远端 `127.0.0.1`）→ 远端流量经 `forwarded-tcpip` 回传至本地内置 SOCKS5 解析器 → 执行本地侧 **CIDR 白名单 ACL**（默认 fail-closed，兼容 IPv4 / IPv6 / IPv4-mapped IPv6 及域名本地解析后直连已授权 IP 防 DNS Rebinding）→ 本地出站 TCP 转发，违规目标返回标准 RFC 1928 `0x02 (ConnectionNotAllowed)`。
- **连接复用、多跳与自愈重连**：
  - `SshSessionPool` 实现同 Host 单传输连接复用（含并发连接单飞锁 single-flight）与多跳 `ProxyJump`（含 DFS 环路检测，基于上游 `direct-tcpip` 流直连 `russh::client::connect_stream`）。
  - 协议层 Keepalive（`keepalive@openssh.com`）+ 明确隧道状态机（`Stopped` / `Connecting` / `Active` / `Reconnecting(attempt, next_retry_at)` / `Error(reason)`）+ 指数退避随机抖动重连 + OS 休眠唤醒/切网即时重连触发接口（`trigger_reconnect_all`）。
- **认证、TOFU 主机校验与双轨持久化**：
  - 支持 Ed25519 / ECDSA / RSA 私钥（含 Passphrase 与 `best_supported_rsa_hash` 协商）、密码认证、以及跨平台 SSH Agent（Unix `SSH_AUTH_SOCK` / Windows Named Pipe）。
  - 兼容标准 `~/.ssh/known_hosts` 的 TOFU 主机密钥校验（`Strict` / `AcceptNew` / `Interactive` 回调 / `InsecureAcceptAll`），检测密钥变更并阻断潜在 MITM 攻击。
  - 纯文本透明存储：单一事实来源 TOML 原子落盘（跨平台文件锁 + 同目录临时文件 + `fsync` + 滚动 `.bak` 备份 + 原子 `rename`，支持 `hosts.toml`/`tunnels.toml`/`conf.d/*.toml` 分片与热重载）+ JSON Lines (`.jsonl`) 审计日志自动轮转，零数据库及 C 库依赖，并内置 `~/.ssh/config` 导入解析器（兼容四种转发指令）。
  - 全链路实时流量字节与活跃连接数原子计量（`TunnelMetrics`）及事件广播（`CoreEvent`）。

---

## 2. 仓库与核心模块清单

```text
sshtun/
├── Cargo.toml                                # Rust Workspace（Edition 2024, resolver 3）
├── crates/sshtun-core/
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs                            # 公共 API 导出
│   │   ├── error.rs                          # CoreError 统一错误定义
│   │   ├── models.rs                         # Host/Tunnel/State/Metrics/Event 数据模型
│   │   ├── acl.rs                            # -R 本地侧 CIDR 白名单 ACL 与防 DNS Rebinding 校验
│   │   ├── socks5.rs                         # 内置异步 SOCKS5 引擎（RFC 1928 + RFC 1929）
│   │   ├── host_key.rs                       # TOFU known_hosts 与交互式挑战回调
│   │   ├── storage.rs                        # 纯文本 TOML 原子存储（含 conf.d/、.bak）与 JSONL 审计轮转
│   │   ├── manager.rs                        # TunnelManager 状态机、指数退避重连与指标广播
│   │   ├── config/
│   │   │   ├── mod.rs
│   │   │   ├── toml_io.rs                    # DeclarativeConfig TOML 读写与校验
│   │   │   └── ssh_config.rs                 # OpenSSH ~/.ssh/config 解析器
│   │   ├── ssh/
│   │   │   ├── mod.rs
│   │   │   ├── auth.rs                       # 私钥/口令/密码/SSH Agent 认证
│   │   │   ├── handler.rs                    # russh::client::Handler 与 forwarded-tcpip 路由表
│   │   │   └── pool.rs                       # 传输复用连接池、ProxyJump 链与断链驱逐
│   │   └── tunnel/
│   │       ├── mod.rs                        # MeteredStream 双向转发与原子指标
│   │       ├── local_forward.rs              # L-R 本地端口转发
│   │       ├── remote_forward.rs             # R-L 远程端口转发
│   │       ├── local_dynamic.rs              # -D 本地动态 SOCKS5
│   │       └── remote_dynamic.rs             # -R 远程反向动态 SOCKS5
│   └── tests/
│       ├── unit_core.rs                      # 单元测试套件（8 项）
│       └── docker_e2e.rs                     # Docker 多容器端到端集成测试（7 项）
├── examples/sshtun.phase1.toml               # 四种模式 + ProxyJump + CIDR ACL 声明式配置样例
├── tests/docker/                             # 多容器网络拓扑（OpenSSH + 隔离内网 + 本地双网段）
│   ├── docker-compose.yml
│   ├── Dockerfile.sshd
│   ├── Dockerfile.backend
│   ├── sshd_entrypoint.sh
│   ├── setup_keys.sh
│   ├── echo_server.py
│   └── probe_client.py
└── scripts/run_phase1_e2e.sh                 # 一键端到端构建与验收脚本
```

---

## 3. 环境与核心依赖版本

验证环境与锁定的关键依赖版本如下：

| 组件 / 依赖 | 版本 | 说明 |
| :--- | :--- | :--- |
| OS / Arch | Linux (`x86_64`) | 原生运行环境 |
| `rustc` / `cargo` | `1.100.1` (Rust Edition 2024) | 静态编译工具链 |
| Docker / Compose | Docker `29.10.2`, Compose `v5.8.1` | 多容器集成测试网络 |
| 测试容器镜像 | `alpine:latest` + OpenSSH `10.3_p1` + Python `3.14` | 真实 OpenSSH 服务端验证 |
| `russh` | `0.67.1` | 纯 Rust 异步 SSH 协议栈与密钥/Agent 模块 |
| `tokio` | `1.55.0` | 异步运行时与网络 IO |
| `ipnet` | `2.12.3` | IPv4/IPv6 CIDR 匹配 |
| `toml` | `1.2.3+spec-1.1.0` | 纯文本 TOML 原子配置引擎 |

---

## 4. 配置文件样例

完整可校验的声明式 TOML 配置位于 [`examples/sshtun.phase1.toml`](../examples/sshtun.phase1.toml)，覆盖 `L-R`、`R-L`、`-D`、`-R` 四种模式、`ProxyJump` 多跳主机与 `-R` CIDR 白名单配置。该样例文件已被纳入单元测试 `declarative_toml_roundtrip_and_cycle_detection` 自动校验。

---

## 5. Docker 多容器集成测试网络拓扑

`tests/docker/docker-compose.yml` 构建了 4 个隔离网段与 6 个容器，完整还原「本地局域网 + 跳板机 + 隔离远端内网」场景：

```text
[测试宿主机 (运行 sshtun-core)]
   ├── 直达本地允许网段 local_allowed_net (172.30.30.0/24)
   │     └── sshtun-local-allowed (172.30.30.10:9000)   ← -R CIDR 白名单放行目标 / R-L 本地服务
   ├── 直达本地拦截网段 local_blocked_net (172.30.31.0/24)
   │     └── sshtun-local-blocked (172.30.31.10:9000)   ← -R CIDR 白名单拦截目标
   └── 直达跳板机端口映射 127.0.0.1:2222 -> sshtun-bastion (dmz_net: 172.30.10.10:22)
         ├── sshtun-dmz-backend (dmz_net: 172.30.10.30:9000)
         └── sshtun-remote-ssh (dmz_net: 172.30.10.20:22 / remote_net: 172.30.20.20:22) [无宿主机端口，仅可 ProxyJump]
               └── sshtun-remote-backend (remote_net [internal:true]: 172.30.20.30:9000) [完全隔离内网]
```

---

## 6. 独立复现步骤

在安装了 Rust 工具链与 Docker 的 Linux 环境中执行以下命令即可完整复现构建、静态检查、单元测试与 Docker 端到端集成测试：

```bash
# 1. 代码静态检查（零告警）
cargo clippy --all-targets -- -D warnings

# 2. 运行纯单元测试（无需 Docker）
cargo test --test unit_core

# 3. 一键拉起多容器拓扑、运行全量单元测试与 Docker 端到端测试，并在退出时自动清理容器
bash scripts/run_phase1_e2e.sh
```

---

## 7. 自动化测试报告

### 7.1 静态检查
- `cargo clippy --all-targets -- -D warnings`：**0 warnings, 0 errors**。

### 7.2 单元测试（`cargo test --test unit_core`）— 8 / 8 通过

| 测试用例 | 覆盖范围 | 结果 |
| :--- | :--- | :--- |
| `cidr_acl_allows_and_denies_properly` | 空列表 fail-closed、IPv4/IPv6 CIDR、IPv4-mapped IPv6 防绕过、非法 CIDR 报错 | PASS |
| `declarative_toml_roundtrip_and_cycle_detection` | TOML 序列化/反序列化、`ProxyJump` 环路检测、`examples/sshtun.phase1.toml` 校验 | PASS |
| `pure_text_toml_atomic_store_conf_d_backups_and_jsonl_rotation` | 纯文本 TOML 原子落盘、滚动 `.bak`、`conf.d/*.toml` 合并、非法 TOML 拦截与 JSONL 大小轮转 | PASS |
| `ssh_config_parser_extracts_all_four_modes` | `~/.ssh/config` 解析 `ProxyJump` 与全部 4 种转发模式 | PASS |
| `forward_registry_normalizes_addresses` | OpenSSH `forwarded-tcpip` 地址归一化（`localhost`/`127.0.0.1`/`::1`/`0.0.0.0`） | PASS |
| `backoff_delay_respects_exponential_bounds` | 指数退避增长与上限封顶 | PASS |
| `host_key_tofu_policies_work` | `Strict`、`AcceptNew`、`Interactive` 拒绝及密钥变更 MITM 检测 | PASS |
| `socks5_engine_auth_echo_and_acl_reply_codes` | RFC 1928/1929 鉴权、域名转发、计量统计与 ACL 拦截返回码 `0x02` | PASS |

### 7.3 Docker 多容器端到端集成测试（`scripts/run_phase1_e2e.sh`）— 7 / 7 通过

| 测试用例 | 验证场景 | 实测指标 / 关键断言 | 结果 |
| :--- | :--- | :--- | :--- |
| `e2e_l_r_local_forward_throughput_and_metrics` | `L-R` 转发至 `dmz-backend:9000` | 4 MiB 双向精确回环吞吐 **34.60 MiB/s**，指标计数与连接归零准确 | PASS |
| `e2e_r_l_remote_forward_throughput_and_metrics` | `R-L` 暴露本地 `172.30.30.10:9000` 至 `bastion:18080` | 2 MiB 双向 SHA-256 校验 **62.23 ms (~32.14 MiB/s)** | PASS |
| `e2e_d_local_dynamic_socks5_auth_remote_dns_and_throughput` | `-D` 鉴权 SOCKS5 + 远端 DNS 解析 `dmz-backend` | 错误密码拦截 (`-2`)；2 MiB 吞吐 **36.09 MiB/s** | PASS |
| `e2e_r_reverse_socks5_and_cidr_acl` | `-R` 反向 SOCKS5 (`bastion:10808`) + CIDR ACL (`172.30.30.0/24`) | 允许网段 2 MiB **58.27 ms (~34.32 MiB/s)**；拦截 `172.30.31.10` 与 `127.0.0.1` 返回 `0x02`；错误密码拦截 | PASS |
| `e2e_proxyjump_and_transport_multiplexing` | `ProxyJump` 两跳直达隔离 `remote_net` + 双隧道复用单条 SSH 传输 | `L-R` **7.92 MiB/s** 与 `-D`（远端 DNS `remote-backend`）**10.93 MiB/s** 并发完成，共享同一 `session_id`（`active_session_count == 2`） | PASS |
| `e2e_disconnect_and_exponential_backoff_reconnect` | `docker restart sshtun-bastion` 模拟断网宕机 | 捕获 `Reconnecting` 事件，自动重建新 SSH 传输并恢复 `L-R` 与 `R-L` 业务流量（`reconnect_count >= 1`） | PASS |
| `e2e_auth_methods_and_tofu_known_hosts` | 真实 OpenSSH TOFU + 加密私钥 + 密码认证 | `Strict` 首次拒绝 → `AcceptNew` 学习 → `Strict` 通过；口令加密 Ed25519 与密码认证均通过 | PASS |
