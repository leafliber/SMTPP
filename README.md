# SMTPP v3.0 — Slow Mail Transport Proxy Protocol

通过**单一共享邮箱草稿箱（IMAP Drafts）**定时轮询与 45MB 加密二进制文件附件写入，实现跨隔离域环境下的**出站 TCP/HTTP 慢通信代理协议**（无接收端客户端，只存在发送端客户端，访问请求由出口 Rust 服务端直接向目标主机端口代理发出），服务端内置 **Web 可视化管理控制台** 与 **SQLite 单文件持久化引擎**。

---

## 目录结构

```text
SMTPP/
├── docs/
│   └── PROTOCOL.md                  # SMTPP v3.0 协议与架构规范（IMBP/2.0 + EWSP/1.0 + Web/SQLite）
├── web/
│   └── index.html                   # 交互式同图多视角叠加架构可视化页面
├── config/
│   ├── server.template.toml         # v3.0 极简引导配置模板（仅配置 Web 静态登录密码与 SQLite 路径）
│   ├── server_a.toml                # 可在 Web 管理端直接导入的 Server A 运行时配置模板
│   ├── server_b.toml                # 可在 Web 管理端直接导入的 Server B 运行时配置模板
│   ├── server_a_local_demo.toml     # 单机无邮箱联调 Web 导入配置模板 A
│   └── server_b_local_demo.toml     # 单机无邮箱联调 Web 导入配置模板 B
├── smtpp-server/                    # Rust 服务端（内置 Web 管理控制台 + SQLite 持久化 + 热重载引擎）
│   ├── Cargo.toml
│   ├── build.rs                     # Windows Server 2008 / Win7 (NT 6.0/6.1) 兼容垫片构建脚本
│   ├── compat/nt60_compat.c         # NT 6.0 SRWLock 动态解析垫片
│   └── src/
│       ├── main.rs                  # 入口、引导模板释放、可选配置导入与优雅停机
│       ├── config.rs                # 引导配置 (server.toml) + Web 运行时配置模型及 TOML/JSON 导入导出
│       ├── db.rs                    # SQLite (WAL 模式) 全量配置、路由表、同步游标、在途 ARQ 与监控统计库
│       ├── runtime.rs               # 零停机路由热更新与工作线程动态热重载控制器
│       ├── web_admin.rs             # Web 管理端 HTTP/HTTPS 服务端（静态密码鉴权、防爆破与 REST API）
│       ├── web_ui.html              # 内嵌零外部依赖 Web 管理端单页应用（监控仪表盘/配置/路由/导入导出）
│       ├── protocol.rs              # IMBP/2.0 (SM2\0 二进制附件) 与 EWSP/1.0 代理协议定义
│       ├── crypto.rs                # HMAC 盲化标题路由标签 + ChaCha20-Poly1305 + MIME 附件封装
│       ├── storage.rs               # IMAPS 草稿箱驱动 (含在线连通性测试) + 本地目录驱动
│       ├── router.rs                # 出站 TCP 代理拨号、同周期快速响应采集、ARQ 重传与实时状态计量
│       ├── mail_worker.rs           # 60s 定时草稿同步（支持 Web 一键立即同步）与 TTL 清理
│       └── ws_server.rs             # 有状态 WSS/WS 入口服务端
├── smtpp-client/                    # Python 发送端代理客户端 SDK 与 CLI（无接收客户端）
│   ├── requirements.txt             # 零强制外部依赖（标准库 RFC 6455 实现）
│   ├── smtpp_client.py              # 发送端 SDK + forward (-L 端口映射) / http / tcp / routes 工具
│   └── demo_multi_client.py         # 并发出站 HTTP/TCP 代理与目标端口白名单演示脚本
├── Dockerfile                       # 多架构 (linux/arm64 & linux/amd64) 原生交叉编译镜像构建文件
├── Dockerfile.windows               # Windows 10+ x64 单文件交叉编译文件（内嵌 SQLite 与 Web 界面）
├── Dockerfile.win7                  # Windows 7 / Server 2008 / 2008 R2 x64 单文件交叉编译文件
├── docker-compose.yml               # Docker Compose 部署编排模板（暴露 36080 Web 端与 36001 WS 端）
├── scripts/
│   ├── package_docker.sh            # 一键生成 arm64 / amd64 离线 Docker 部署包
│   ├── build_windows_x64.sh         # 一键编译 Windows 10+ x64 单文件 .exe
│   └── build_win7_x64.sh            # 一键编译 Win7 / Server 2008 x64 单文件 .exe
└── tests/
    └── test_protocol_e2e.py         # IMBP/2.0 附件、出站代理、SQLite 状态及配置导入导出自动化测试
```

---

## v3.0 核心特性一览

1. **内置 Web 管理端与静态密码鉴权**：
   - `server.toml` 精简为纯引导配置：仅需配置 `[web]` 监听地址（默认 `0.0.0.0:36080`）、**静态管理登录密码**，以及 `[database]` SQLite 文件路径（默认 `./data/smtpp.db`）。
   - Web 登录采用 SHA-256 常量时间比对、失败延迟与基于来源 IP 的防暴力破解限流，会话以 `HttpOnly` Cookie 安全持久化于 SQLite。
2. **全量业务配置迁移至 Web 端 + 配置导入/导出 + 热重载生效**：
   - 节点拓扑（`[node]`）、外部 WebSocket 接入（`[ws]`）、共享邮箱草稿箱与 256-bit 主密钥（`[mail]`）、静态目标路由表（`[[routes]]`）**全部在 Web 管理端可视化编辑**，支持在线测试邮箱连通性与一键生成随机密钥。
   - 支持一键导出/导入 **TOML** 或 **JSON** 配置文件，并提供 **「一键导出对端节点镜像配置」**（自动互换 `node_id` 与 `peer_nodes`，共享密钥、邮箱与路由表），修改路由或鉴权参数零停机热生效。
3. **SQLite 单文件持久化与实时数据监控面板**：
   - 所有运行时配置、目标路由表、历史版本记录、IMAP `UIDVALIDITY`/`last_seen_uid` 同步游标、幂等去重窗口、在途 ARQ 重传附件包、代理数据流明细、1 分钟粒度流量时序统计及安全审计日志均保存在单一 SQLite 文件（WAL 模式）中。
   - Web 管理端实时展示在线客户端、活跃代理流、累计上下行流量、近 60 分钟吞吐趋势图、各路由流量分布、邮件附件收发账本及一键 `VACUUM` 压缩维护。
4. **无接收客户端的出站代理（目标端口与来源限制彻底解耦）**：
   - `[[routes]]` 中 `ports` **只限制出口服务端连接的目标端口**（不填表示不限制目标端口）；来源限制（`source_ips`、`source_ports`、`allowed_sources`）独立选配，默认均不限制。

---

## 快速使用指南

### 1. 运行自动化测试套件

```bash
python3 tests/test_protocol_e2e.py
```

### 2. 部署与启动 Rust 服务端

#### 方式 A：Docker 离线跨架构部署包（`linux/arm64` & `linux/amd64`）
```bash
./scripts/package_docker.sh
```
解压目标架构部署包后：
1. 编辑 `config/server.toml` 修改 `[web]` 下的 `password` 静态管理密码；
2. 执行 `./deploy.sh up` 启动容器；
3. 浏览器打开 `http://<服务器IP>:36080` 登录 Web 管理端，填写配置或直接导入 `config/web-import-server_a.example.toml` 即可热启动服务。

#### 方式 B：Windows 单文件独立运行版（支持 Win7 / Server 2008 / Win10+ x64）
```powershell
# 首次运行自动生成精简版 server.toml（内嵌 SQLite 引擎与 Web 管理端界面，无需任何外部 DLL 或静态资源文件）
.\smtpp-server-win7-2008-x64.exe --init-config server.toml

# 修改 server.toml 中的静态登录密码后启动，浏览器访问 http://127.0.0.1:36080 管理配置与监控状态
.\smtpp-server-win7-2008-x64.exe --config server.toml --sync-on-start
```

### 3. 使用 Python 发送端客户端发起代理访问

```bash
# 1. 查看服务端开放的目标路由代号与允许的目标端口
python3 smtpp-client/smtpp_client.py --url ws://127.0.0.1:36001 --token YOUR_WS_TOKEN routes

# 2. 通过慢通信代号代理发起 HTTP 请求
python3 smtpp-client/smtpp_client.py \
  --url ws://127.0.0.1:36001 --token YOUR_WS_TOKEN \
  http --to B_SERVER --port 3000 --method GET --path /api/health

# 3. 开启本地 TCP 端口映射隧道
python3 smtpp-client/smtpp_client.py \
  --url ws://127.0.0.1:36001 --token YOUR_WS_TOKEN \
  forward -L 13000:B_SERVER:3000 -L 13001:B_SERVER:3001
```
