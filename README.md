# SMTPP — Slow Mail Transport Proxy Protocol

通过**单一共享邮箱草稿箱（IMAP Drafts）**定时轮询与合并加密写入，实现跨网隔离环境下的**多发多收慢通信消息总线代理协议**，包含完整协议规范、Rust 服务端工程及 Python 有状态客户端 SDK/CLI。

---

## 目录结构

```text
SMTPP/
├── docs/
│   └── PROTOCOL.md                  # SMTPP v1.0 协议规范（内部 IMBP/1.0 + 外部 EWSP/1.0）
├── web/
│   └── index.html                   # 交互式同图多视角叠加架构可视化页面（支持直接浏览器打开）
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
│       ├── protocol.rs              # IMBP/2.0 (二进制附件清单) 与 EWSP/1.0 协议帧定义
│       ├── crypto.rs                # HMAC 盲化标题路由标签 + ChaCha20-Poly1305 + MIME 文件附件封装
│       ├── storage.rs               # 真实 IMAPS 草稿箱驱动 (UID EXPUNGE) + 本地共享目录驱动
│       ├── router.rs                # 定时合并打包、大包分片重组、ARQ 捎带确认、去重窗口、离线暂存
│       ├── mail_worker.rs           # 60s (+随机抖动) 定时草稿同步与超期僵尸草稿 TTL 清理
│       └── ws_server.rs             # 有状态 WSS/WS 服务端（Token + 静态源 IP + 代号绑定校验）
├── smtpp-client/                    # Python 有状态客户端 SDK 与 CLI
│   ├── requirements.txt             # 可选依赖说明（内置标准库 RFC 6455 实现，零依赖可直接运行）
│   ├── smtpp_client.py              # 客户端异步 SDK + interactive / send / listen 命令行工具
│   └── demo_multi_client.py         # 4 客户端跨服务端多发多收合并传输演示脚本
├── Dockerfile                       # 多架构 (linux/arm64 & linux/amd64) 原生交叉编译镜像构建文件
├── Dockerfile.windows               # Windows 10+ x64 单文件交叉编译文件
├── Dockerfile.win7                  # Windows 7 / Server 2008 / 2008 R2 (NT 6.0/6.1) x64 专用交叉编译文件
├── docker-compose.yml               # Docker Compose 部署编排模板
├── scripts/
│   ├── package_docker.sh            # 一键生成 arm64 / amd64 离线 Docker 部署包脚本
│   ├── build_windows_x64.sh         # 一键编译 Windows 10+ x64 单文件 smtpp-server-windows-x64.exe
│   └── build_win7_x64.sh            # 一键编译 Win7 / Server 2008 x64 单文件 smtpp-server-win7-2008-x64.exe
└── tests/
    └── test_protocol_e2e.py         # 密码学互通性与端到端有状态多客户端联调自动化测试
```

---

## 核心特性一览

1. **客户端消息总线与静态代号-主机/端口安全路由表**：
   - 两端服务端各自维护一致的 `[[routes]]` 静态表（`codename` ↔ `owner_node` + `client_ip` + 可选 `ports`）。
   - `client_ip` 支持指定具体 IPv4/IPv6 或 `"localhost"`（服务端本机地址）；可选 `ports = [51001, ...]` 限定仅列出的端口可访问（不写该字段表明不限制端口）。
   - 内置 TCP 握手前一级防火墙预拦截 + `auth_token` 常量时间比对 + 防爆破延迟，跨网链路仅暴露逻辑代号，彻底隐藏真实 IP 与端口拓扑。
2. **60 秒合并打包（Coalescing）与 45MB 二进制文件附件直传（IMBP/2.0）**：
   - 初次及默认同步周期设为 `60s`（叠加随机抖动防单邮箱并发冲突）。
   - 采用标准 RFC 5322 `multipart/mixed` **文件附件（`max_attachment_bytes` 默认限制 `45 MiB`）** 承载内部紧凑二进制包 `SM2\0`（`[4B 清单长度] + [JSON 元数据清单] + [原始文件字节流]`），**彻底消除双重 Base64 膨胀**。`44 MiB` 以内图片/文件单封附件直达，超 `45 MiB` 超大文件自动跨多封附件切片并在对端无损重组。
3. **PSK 认证加密 + 盲化标题过滤**：
   - 主密钥派生独立加密密钥与路由密钥，附件二进制整体经 `ChaCha20-Poly1305` 认证加密后做单次标准 MIME Base64 编码。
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

#### 方式 C：Docker / 离线跨架构部署包（`linux/arm64` & `linux/amd64`）

```bash
# 在线直接构建并后台启动：
docker compose up -d --build

# 一键打包生成 arm64 与 amd64 两个架构的完整离线部署包 (输出至 dist/)：
./scripts/package_docker.sh
```

生成的 `dist/smtpp-server-docker-arm64.tar.gz` 与 `dist/smtpp-server-docker-amd64.tar.gz` 内置离线镜像、配置模板、`docker-compose.yml` 与一键部署脚本 `deploy.sh`，拷贝至无外网或无编译环境的目标服务器解压后执行 `./deploy.sh up` 即可启动。

#### 方式 D：Windows 单文件独立运行版（支持 Win7 / Server 2008 / 2008 R2 / Win10+ x64）

```bash
# 编译 Windows 10 / 11 / Server 2016+ x64 版本：
./scripts/build_windows_x64.sh

# 编译 Windows 7 / Windows Server 2008 / 2008 R2 (NT 6.0/6.1) x64 兼容版本：
./scripts/build_win7_x64.sh
```

两个版本均为**零外部 DLL 依赖的单文件程序**，且内置纯 Rust `rustls` (TLS 1.2/1.3) 与最新 Mozilla 根证书库（解决 Win7 / Server 2008 原生 SChannel 不支持现代 TLS 密码套件及系统根证书过期导致无法连接公网 IMAPS 邮箱的问题）：
```powershell
# 首次直接运行（或指定 --init-config server.toml）自动在同目录生成 server.toml 配置模板
.\smtpp-server-win7-2008-x64.exe --init-config server.toml

# 编辑 server.toml 后启动服务端
.\smtpp-server-win7-2008-x64.exe --config server.toml --sync-on-start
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
