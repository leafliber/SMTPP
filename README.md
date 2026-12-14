# SMTPP — Slow Mail Transport Proxy Protocol

通过**单一共享邮箱草稿箱（IMAP Drafts）**定时轮询与合并加密写入，实现跨网隔离环境下的**多发多收慢通信消息总线代理协议**，包含完整协议规范、Rust 服务端工程及 Python 有状态客户端 SDK/CLI。

---

## 目录结构

```text
SMTPP/
├── docs/
│   └── PROTOCOL.md                  # SMTPP v1.0 协议规范（内部 IMBP/1.0 + 外部 EWSP/1.0）
├── config/
│   ├── server_a.toml                # Rust 服务端 A 生产配置示例（IMAPS 60s 周期 + 静态代号路由表）
│   ├── server_b.toml                # Rust 服务端 B 生产配置示例（IMAPS 60s 周期 + 静态代号路由表）
│   ├── server_a_local_demo.toml     # 单机无邮箱快速联调配置（本地共享目录模拟草稿箱）
│   └── server_b_local_demo.toml     # 单机无邮箱快速联调配置
├── smtpp-server/                    # Rust 服务端实现
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                  # 入口、日志与优雅停机
│       ├── config.rs                # TOML 配置与静态代号-IP 路由表校验
│       ├── protocol.rs              # IMBP/1.0 与 EWSP/1.0 协议帧定义
│       ├── crypto.rs                # HMAC 盲化标题路由标签 + ChaCha20-Poly1305 + 纯文本 Base64 封装
│       ├── storage.rs               # 真实 IMAPS 草稿箱驱动 (UID EXPUNGE) + 本地共享目录驱动
│       ├── router.rs                # 定时合并打包、大包分片重组、ARQ 捎带确认、去重窗口、离线暂存
│       ├── mail_worker.rs           # 60s (+随机抖动) 定时草稿同步与超期僵尸草稿 TTL 清理
│       └── ws_server.rs             # 有状态 WSS/WS 服务端（Token + 静态源 IP + 代号绑定校验）
├── smtpp-client/                    # Python 有状态客户端 SDK 与 CLI
│   ├── requirements.txt             # 可选依赖说明（内置标准库 RFC 6455 实现，零依赖可直接运行）
│   ├── smtpp_client.py              # 客户端异步 SDK + interactive / send / listen 命令行工具
│   └── demo_multi_client.py         # 4 客户端跨服务端多发多收合并传输演示脚本
└── tests/
    └── test_protocol_e2e.py         # 密码学互通性与端到端有状态多客户端联调自动化测试
```

---

## 核心特性一览

1. **客户端消息总线与静态代号-IP 路由表**：
   - 两端服务端各自维护一致的 `[[routes]]` 静态表（`codename` ↔ `owner_node` + `client_ip`）。
   - 客户端连入 WebSocket 时同时校验 `auth_token` 与客户端真实源 `IP`，跨网草稿链路及路由查询接口仅暴露逻辑代号，彻底隐藏对端内网 IP 拓扑。
2. **60 秒合并打包（Coalescing）与大包分片（Fragmentation）**：
   - 初次及默认同步周期设为 `60s`（叠加随机抖动防单邮箱并发冲突）。
   - 同一周期内多个客户端发往同一对端服务端的所有消息、分片与回执自动合并打包为**单封草稿**，大幅降低 IMAP `APPEND` 频次以规避商用邮箱风控。
3. **纯文本 Base64 + PSK 认证加密 + 盲化标题过滤**：
   - 主密钥派生独立加密密钥与路由密钥，正文使用 `ChaCha20-Poly1305` 加密并封装为 76 列标准纯文本 Base64（带 ASCII Armor 边界，免疫邮件服务商剥离 Header 或改写换行）。
   - 邮件 `Subject` 采用随机盐 `HMAC-SHA256` 盲化标签并作为 AEAD 的 `AAD` 绑定：服务端仅拉取新增 `UID` 邮件头即可 `O(1)` 识别发给本节点的草稿，且**绝不误删邮箱内真实人工草稿**。
4. **慢通信全状态回执与断线暂存**：
   - 外部有状态 WebSocket 实时推送消息阶段：`QUEUED` → `APPENDED` → `PEER_ACKED` → `DELIVERED`（或 `QUEUED_OFFLINE` / `FAILED`）。
   - 目标客户端离线时由对端服务端安全暂存，重连鉴权后立即按序补推，收到客户端 `DELIVER_ACK` 后方才出队并捎带回传端到端送达回执。

---

## 快速使用指南

### 1. 运行端到端协议与客户端自测

仅需系统 Python 3.9+（及 `cryptography`）：

```bash
python3 tests/test_protocol_e2e.py
```

### 2. 编译并启动两个 Rust 服务端

#### 方式 A：真实 IMAPS 共享邮箱部署
编辑 `config/server_a.toml` 与 `config/server_b.toml`，填入同一个邮箱的 IMAPS 地址、账号应用专用密码、相同的 64 位十六进制 `psk_hex` 以及静态 `[[routes]]` 路由表：

```bash
cd smtpp-server
cargo build --release

# 节点 A 机器启动
./target/release/smtpp-server --config ../config/server_a.toml --sync-on-start

# 节点 B 机器启动
./target/release/smtpp-server --config ../config/server_b.toml --sync-on-start
```

*(如需开启 `wss://` TLS 加密，取消配置文件中 `tls_cert_path` 与 `tls_key_path` 的注释并指向 PEM 证书与私钥即可。)*

#### 方式 B：单机无邮箱本地联调（共享目录驱动）

```bash
# 终端 1：启动 Server A (:9001)
cargo run --manifest-path smtpp-server/Cargo.toml -- --config config/server_a_local_demo.toml

# 终端 2：启动 Server B (:9002)
cargo run --manifest-path smtpp-server/Cargo.toml -- --config config/server_b_local_demo.toml
```

### 3. 使用 Python 客户端收发消息

#### 交互式双工控制台（推荐）
```bash
# 终端 3：以 BRAVO_CORE 身份接入 Server B
python3 smtpp-client/smtpp_client.py --url ws://127.0.0.1:9002 --token local-dev-token-b --codename BRAVO_CORE interactive

# 终端 4：以 ALPHA_OPS 身份接入 Server A，输入 /routes 或 /send BRAVO_CORE Hello!
python3 smtpp-client/smtpp_client.py --url ws://127.0.0.1:9001 --token local-dev-token-a --codename ALPHA_OPS interactive
```

#### 命令行单次发送并等待指定慢通信回执阶段
```bash
python3 smtpp-client/smtpp_client.py \
  --url ws://127.0.0.1:9001 \
  --token local-dev-token-a \
  --codename ALPHA_OPS \
  send --to BRAVO_CORE --message " Cross-zone slow mail payload " --wait-stage PEER_ACKED
```

#### 四客户端多发多收合并传输演示
```bash
python3 smtpp-client/demo_multi_client.py
```
