# SMTPP — Slow Mail Transport Proxy Protocol

通过**单一共享邮箱草稿箱（IMAP Drafts）**定时轮询与 45MB 加密二进制文件附件写入，实现跨隔离域环境下的**出站 TCP/HTTP 慢通信代理协议**（无接收端客户端，只存在发送端客户端，访问请求由出口 Rust 服务端直接向目标主机端口代理发出），包含完整协议规范、Rust 服务端工程及零依赖 Python 发送端客户端 SDK/CLI。

---

## 目录结构

```text
SMTPP/
├── docs/
│   └── PROTOCOL.md                  # SMTPP v2.2 协议规范（内部 IMBP/2.0 + 外部 EWSP/1.0 出站代理）
├── web/
│   └── index.html                   # 交互式同图多视角叠加架构可视化页面（支持直接浏览器打开）
├── config/
│   ├── server.template.toml         # 完整带注释配置模板（首次运行也可由 --init-config 自动释放）
│   ├── server_a.toml                # Rust 服务端 A 生产配置示例（IMAPS 60s 周期 + 目标端口与独立来源控制）
│   ├── server_b.toml                # Rust 服务端 B 生产配置示例
│   ├── server_a_local_demo.toml     # 单机无邮箱快速联调配置（本地共享目录模拟草稿箱）
│   └── server_b_local_demo.toml     # 单机无邮箱快速联调配置
├── smtpp-server/                    # Rust 服务端实现（入口 WS 接入 + 60s 附件总线 + 出口 TCP 直连代理）
│   ├── Cargo.toml
│   ├── build.rs                     # Windows Server 2008 / Win7 (NT 6.0/6.1) 兼容垫片构建脚本
│   ├── compat/nt60_compat.c         # NT 6.0 SRWLock 动态解析垫片
│   └── src/
│       ├── main.rs                  # 入口、配置模板自动释放与优雅停机
│       ├── config.rs                # TOML 配置、目标 ports 白名单与独立可选来源限制校验
│       ├── protocol.rs              # IMBP/2.0 (SM2\0 二进制附件) 与 EWSP/1.0 (PROXY_OPEN/DATA/CLOSE)
│       ├── crypto.rs                # HMAC 盲化标题路由标签 + ChaCha20-Poly1305 + MIME 文件附件封装
│       ├── storage.rs               # 真实 IMAPS 草稿箱驱动 (UID EXPUNGE) + 本地共享目录驱动
│       ├── router.rs                # 出站 TCP 代理拨号、同周期快速响应采集、大包切片与 ARQ 重传
│       ├── mail_worker.rs           # 60s (+随机抖动) 定时草稿同步与超期僵尸草稿 TTL 清理
│       └── ws_server.rs             # 有状态 WSS/WS 入口服务端（Token 鉴权 + 可选接入源限制）
├── smtpp-client/                    # Python 发送端代理客户端 SDK 与 CLI（无接收客户端）
│   ├── requirements.txt             # 零强制外部依赖（内置标准库 RFC 6455 实现，直接运行）
│   ├── smtpp_client.py              # 发送端 SDK + forward (-L 端口映射) / http / tcp / routes 工具
│   └── demo_multi_client.py         # 并发出站 HTTP/TCP 代理与目标端口白名单演示脚本
├── Dockerfile                       # 多架构 (linux/arm64 & linux/amd64) 原生交叉编译镜像构建文件
├── Dockerfile.windows               # Windows 10+ x64 单文件交叉编译文件
├── Dockerfile.win7                  # Windows 7 / Server 2008 / 2008 R2 (NT 6.0/6.1) x64 专用交叉编译文件
├── docker-compose.yml               # Docker Compose 部署编排模板
├── scripts/
│   ├── package_docker.sh            # 一键生成 arm64 / amd64 离线 Docker 部署包脚本
│   ├── build_windows_x64.sh         # 一键编译 Windows 10+ x64 单文件 smtpp-server-windows-x64.exe
│   └── build_win7_x64.sh            # 一键编译 Win7 / Server 2008 x64 单文件 smtpp-server-win7-2008-x64.exe
└── tests/
    └── test_protocol_e2e.py         # IMBP/2.0 附件加密、出站代理、目标端口与独立来源限制自动化测试
```

---

## 核心特性一览

1. **无接收客户端的出站代理架构（目标端口与来源限制彻底解耦）**：
   - **只存在发送端客户端**：发送端连接入口 Rust 服务端并发起 `PROXY_OPEN(dst_codename, dst_port)`；跨网同步至对端后，由出口 Rust 服务端直接向目标 `client_ip:dst_port` 发起真实 TCP 连接并将目标服务响应原路带回。
   - **`ports` 只限制连接的目标端口**：在 `[[routes]]` 中配置 `ports = [3000, 3001]` 时，仅允许代理连接该目标主机的 `3000`、`3001` 端口；不写 `ports` 字段表明不限制目标端口，**绝不限制客户端来源端口**。
   - **来源限制单独列字段，默认都不限制（不配置）**：
     - 全局入口限制（可选）：`[ws]` 下可按需配置 `source_ips`（支持 `"localhost"`、单 IP、CIDR）与 `source_ports`；默认不配置即允许任意携带合法 `auth_token` 的发送客户端接入。
     - 单路由调用来源限制（可选）：`[[routes]]` 下可按需单独配置 `source_ips`、`source_ports`、`allowed_sources`；默认不配置即不限制调用来源。
   - **Docker 容器宿主机服务透明互通**：支持 `[node] localhost_alias = "host.docker.internal"`，让容器内的出口服务端无需改动与对端一致的 `client_ip = "localhost"` 路由表即可直接代理访问宿主机上开放的端口服务。
2. **60 秒合并打包（Coalescing）与 45MB 二进制文件附件直传（IMBP/2.0）**：
   - 初次及默认同步周期设为 `60s`（叠加随机抖动防单邮箱并发冲突）。
   - 采用标准 RFC 5322 `multipart/mixed` **文件附件（`max_attachment_bytes` 默认限制 `45 MiB`）** 承载紧凑二进制包 `SM2\0`（`[4B 清单长度] + [JSON 元数据清单] + [原始字节流]`），**彻底消除双重 Base64 膨胀**。出口服务端连接目标后具备**同周期快速响应采集窗口**，短连接 HTTP/API 响应在当轮轮询立即写回草稿箱，长连接 TCP 会话后台持续按序流式转发。
3. **PSK 认证加密 + 盲化标题过滤**：
   - 主密钥派生独立加密密钥与路由密钥，附件二进制整体经 `ChaCha20-Poly1305` 认证加密后做单次标准 MIME Base64 编码。
   - 邮件 `Subject` 采用随机盐 `HMAC-SHA256` 盲化标签并作为 AEAD 的 `AAD` 绑定：服务端仅拉取新增 `UID` 邮件头即可 `O(1)` 识别发给本节点的草稿，且**绝不误删邮箱内真实人工草稿**。

---

## 快速使用指南

### 1. 运行端到端协议与出站代理自测

```bash
python3 tests/test_protocol_e2e.py
```

### 2. 部署与启动 Rust 服务端

#### 方式 A：Docker 离线跨架构部署包（`linux/arm64` & `linux/amd64`）
```bash
# 一键生成 arm64 与 amd64 两个架构的完整离线部署包 (输出至 dist/)：
./scripts/package_docker.sh
```
解压目标架构包后编辑 `config/server.toml`（若容器需要代理访问宿主机开放的本地端口服务，启用 `localhost_alias = "host.docker.internal"`），执行 `./deploy.sh up` 即可启动。

#### 方式 B：Windows 单文件独立运行版（支持 Win7 / Server 2008 / 2008 R2 / Win10+ x64）
```powershell
# 首次运行可自动生成完整带注释的 server.toml 配置模板
.\smtpp-server-win7-2008-x64.exe --init-config server.toml

# 编辑 server.toml 后启动服务端
.\smtpp-server-win7-2008-x64.exe --config server.toml --sync-on-start
```

### 3. 使用 Python 发送端客户端发起代理访问

```bash
# 1. 查看服务端开放的静态目标代号与允许的目标端口（不暴露目标真实 IP）
python3 smtpp-client/smtpp_client.py --url ws://127.0.0.1:36001 --token YOUR_TOKEN routes

# 2. 通过慢通信代号代理发起单次 HTTP 请求（由对端出口 Server 直连 B_SERVER:3000）
python3 smtpp-client/smtpp_client.py \
  --url ws://127.0.0.1:36001 --token YOUR_TOKEN \
  http --to B_SERVER --port 3000 --method GET --path /api/health

# 3. 开启本地 TCP 端口映射隧道（访问本机 127.0.0.1:13000 即通过 SMTPP 代理至对端 B_SERVER:3000）
python3 smtpp-client/smtpp_client.py \
  --url ws://127.0.0.1:36001 --token YOUR_TOKEN \
  forward -L 13000:B_SERVER:3000 -L 13001:B_SERVER:3001
```
