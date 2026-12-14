# Slow Mail Transport Proxy Protocol (SMTPP) v3.0 协议与管理架构规范

## 1. 概述与设计目标

**Slow Mail Transport Proxy Protocol (SMTPP)** 是一种基于**单一共享邮箱草稿箱（IMAP Drafts）**作为异步“死信箱总线（Dead-Drop Bus）”的跨隔离域**慢速出站 TCP/HTTP 代理协议**，服务端内置 **Web 可视化管理端** 与 **SQLite 单文件持久化存储**。

在两个或多个逻辑/物理网络隔离、但均能通过 `IMAPS` 访问同一邮箱账号的节点之间，SMTPP **无需在目标侧部署任何接收端客户端**：只存在连接入口侧 Rust 服务端的**发送端客户端**，跨网流量经 60 秒合并加密为 `<= 45 MiB` 二进制邮件附件写入草稿箱，由对端**出口侧 Rust 服务端**拾取解密后**直接向目标主机与目标端口发起 TCP 连接**，并将目标服务的响应字节流原路加密带回发送端客户端。

### 1.1 核心设计决策

| 维度 | 设计选型 |
| :--- | :--- |
| **Web 管理端与配置体系** | `server.toml` 仅作为引导配置（指定 `[web]` 监听端口、**静态管理密码**与 `[database]` SQLite 文件路径）；所有节点拓扑、WebSocket 接入、共享邮箱草稿箱、加密密钥与目标路由表均迁入 **Web 管理端**，支持 **TOML / JSON 配置导入导出**、对端镜像配置生成及零停机热重载 |
| **SQLite 数据持久化** | 基于内嵌 SQLite（WAL 模式）保存全部运行时配置、配置变更历史、目标路由表、IMAP 增量同步游标、幂等去重窗口、在途 ARQ 附件重传队列、实时/历史代理流明细、1 分钟时序吞吐指标与安全审计日志 |
| **业务代理模型** | **无接收客户端 · 服务端出站直连代理**：只存在发送端客户端（支持本地 `-L` TCP 端口映射、HTTP 请求、原始 TCP 请求）；出口 Rust 服务端按静态 `[[routes]]` 表直接拨号连接目标服务 `client_ip:dst_port` |
| **目标限制与来源限制解耦** | `[[routes]]` 中的 `ports` **仅限制出口服务端连接的目标端口**（不写表明不限制目标端口）；来源限制单独通过 `[ws]` 或 `[[routes]]` 下的 `source_ips`、`source_ports`、`allowed_sources` 字段配置，**默认均不配置（不限制来源）** |
| **采样与攒包周期** | 初次/默认草稿箱同步周期为 **`60s`**（叠加随机抖动 `0..J` 秒防并发撞车，支持 Web 端手动触发立即同步），周期内多条代理连接请求、双向数据流分片与回执**合并打包（Coalescing）** |
| **草稿封装格式（IMBP/2.0）** | 标准 RFC 5322 多段邮件（`multipart/mixed`），采用 **二进制文件附件（默认单附件上限 `45 MiB`）** 承载紧凑容器 `SM2\0`（`[4B 清单长度] + [JSON 清单] + [原始字节流]`），彻底消除双重 Base64 膨胀 |
| **加密与路由隐私** | 基于 256-bit 预共享主密钥（PSK）派生双子密钥：附件采用 **`ChaCha20-Poly1305` (AEAD)** 认证加密；邮件 `Subject` 采用 **`HMAC-SHA256` 盲化目标节点标签**并作为 `AAD` 绑定，绝不误删人工草稿 |

---

## 2. 系统拓扑与数据流架构

```text
  [Network Zone A · 请求发起侧]                                     [Network Zone B · 目标服务侧（无接收客户端）]
+----------------------------+                                    +-----------------------------------+
| Sending Python Client      |                                    | Target Service (Web / API / TCP)  |
| -L 13000:B_SERVER:3000     |                                    | 127.0.0.1:3000  (Allowed by ports)|
| http / tcp / SDK           |                                    +-----------------+-----------------+
+-------------+--------------+                                                      ^
              | External Protocol (EWSP/1.0)                                        | Outbound TCP Connect
              | Stateful WSS/WS + Token (+ optional source_*)                       | (ports = [3000, 3001])
              v                                                                     |
+----------------------------+                                    +-----------------+-----------------+
| Entry Rust Server A        |                                    | Exit Rust Server B                |
| (node_id = "server_a")     |                                    | (node_id = "server_b")            |
+-------------+--------------+                                    +-----------------+-----------------+
              | IMAPS (993) · 60s + Jitter                                          ^
              | APPEND <=45MiB Encrypted Attachment                                 | UID FETCH + EXPUNGE
              v                                                                     |
              +---------------------------------------------------------------------+
              |                Shared Mailbox: [Drafts] Bus (IMBP/2.0)              |
              |        Subject: Draft-Memo-<16hex_nonce>-<16hex_hmac_tag>           |
              |        Attachment: bundle-*.bin (SM2\0 ChaCha20-Poly1305)           |
              +---------------------------------------------------------------------+
```

---

## 3. 目标端口限制与独立来源限制规范

### 3.1 全局 WebSocket 接入层来源限制（`[ws]`，可选，默认不限制）

| 字段名 | 类型 | 必填 | 默认行为与说明 |
| :--- | :--- | :--- | :--- |
| `auth_token` | `String` | 是 | 发送端客户端握手鉴权密钥（常量时间比对，失败施加 300ms 防爆破延迟） |
| `source_ips` | `Vec<SourceHostRule>` | 否 | 允许连入本服务端 WebSocket 的客户端**源 IP 白名单**（支持 `"localhost"`、单 IPv4/IPv6、CIDR 网段如 `"10.10.1.0/24"`）；**不写该字段表明不限制客户端源 IP** |
| `source_ports` | `Vec<u16>` | 否 | 允许连入本服务端 WebSocket 的客户端**源 TCP 端口白名单**；**不写该字段表明不限制客户端源端口** |

### 3.2 静态目标路由表字段定义（`[[routes]]`）

| 字段类别 | 字段名 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| **目标寻址** | `codename` | `String` | 是 | 全局唯一的目标逻辑代号（如 `A_SERVER`、`B_SERVER`），仅允许 `[A-Za-z0-9_-]` |
| **目标寻址** | `owner_node` | `String` | 是 | 负责向该目标发起出站 TCP 连接的出口 Rust 服务端节点 ID |
| **目标寻址** | `client_ip` | `String` | 是 | 出口服务端连接的目标主机地址（支持 `"localhost"`、IPv4/IPv6 或域名；亦可使用别名 `target_host`）。若出口服务端运行在 Docker 容器内并配置了 `[node] localhost_alias = "host.docker.internal"`，`"localhost"` 将自动解析至宿主机 |
| **目标限制** | `ports` | `Vec<u16>` | 否 | **【仅限制连接的目标端口】** 允许出口服务端向该目标主机发起 TCP 连接的目标端口列表（如 `[3000, 3001]`）；**不写该字段表明不限制目标端口** |
| **来源限制** | `source_ips` | `Vec<SourceHostRule>` | 否 | **【独立来源限制】** 允许访问本条路由的入口客户端源 IP / CIDR / `"localhost"`；**默认不配置 = 不限制** |
| **来源限制** | `source_ports` | `Vec<u16>` | 否 | **【独立来源限制】** 允许访问本条路由的入口客户端源 TCP 端口；**默认不配置 = 不限制** |
| **来源限制** | `allowed_sources` | `Vec<String>` | 否 | **【独立来源限制】** 允许访问本条路由的客户端逻辑身份 `source_id` 或入口节点 `src_node`；**默认不配置 = 不限制** |

### 3.3 双重零信任校验规则

1. **入口服务端预校验**：收到客户端 `PROXY_OPEN(stream_id, dst_codename, dst_port)` 时，入口服务端立即校验 `dst_port` 是否在 `route.ports` 目标端口白名单内，并校验可选的 `route.source_ips`、`route.source_ports` 与 `route.allowed_sources`；任一不满足立即返回 `PROXY_CLOSE(error)`，不写入草稿箱。
2. **同节点实时直连优化**：若 `route.owner_node == local_node_id`，入口服务端无需经过邮箱草稿箱，直接在本地异步拨号连接 `<target_host>:<dst_port>` 并实时双向转发字节流。
3. **出口服务端二次校验**：当跨网请求经草稿箱到达出口服务端 `owner_node` 时，出口服务端在发起真实 TCP `connect` 前**再次独立校验**本地静态表中的 `route.ports` 目标端口白名单与 `route.allowed_sources`，防止入口侧配置漂移导致越权端口访问。

---

## 4. 内部通信协议规范（IMBP/2.0 — Internal Mail-Bus Protocol）

### 4.1 密钥派生与盲化标题标签

- `enc_key = HMAC-SHA256(master_psk, b"SMTPP-v1-AEAD-KEY")`
- `route_key = HMAC-SHA256(master_psk, b"SMTPP-v1-ROUTE-KEY")`
- 每封草稿生成 8 字节随机 `route_nonce`，计算 `tag = HMAC-SHA256(route_key, route_nonce || b":" || dst_node)[0..8]`，构造邮件标题 `Subject: Draft-Memo-<16hex_nonce>-<16hex_tag>`，并将 33 字节 `<16hex_nonce>-<16hex_tag>` 作为 `ChaCha20-Poly1305` 的 `AAD` 认证数据。

### 4.2 `SM2\0` 紧凑二进制附件与代理流帧结构

加密前明文由 `[4B 大端 Manifest 长度] + [BundleManifest UTF-8 JSON] + [原始二进制载荷拼接区]` 组成：

```json
{
  "v": 2,
  "bundle_id": "550e8400-e29b-41d4-a716-446655440000",
  "src_node": "server_a",
  "dst_node": "server_b",
  "created_at_ms": 1796980000123,
  "ttl_secs": 86400,
  "acks": [{ "bundle_id": "2c91a410-91b0-40e2-8f2c-123456789abc" }],
  "frames": [
    {
      "kind": "PROXY_OPEN",
      "stream_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "src_identity": "laptop-dev",
      "dst_codename": "B_SERVER",
      "dst_port": 3000,
      "seq": 0,
      "eof": true,
      "payload_offset": 0,
      "payload_len": 128,
      "opened_at_ms": 1796979985000
    },
    {
      "kind": "PROXY_DATA",
      "stream_id": "3f29a100-1122-4333-9444-556677889900",
      "direction": "TARGET_TO_CLIENT",
      "seq": 0,
      "eof": true,
      "payload_offset": 128,
      "payload_len": 15728640
    },
    {
      "kind": "PROXY_CLOSE",
      "stream_id": "7a881100-2233-4455-8666-77889900aabb",
      "direction": "TARGET_TO_CLIENT",
      "error": "Exit server rejected target port 22 on 'B_SERVER' (allowed target ports: [3000, 3001])"
    }
  ]
}
```

### 4.3 同周期快速响应采集与多轮有状态 TCP 流控

1. **0-RTT 首包携带与同周期回传**：客户端在 `PROXY_OPEN` 中可直接附带首段请求字节（如完整 HTTP 请求或协议握手包）。出口服务端解密后立即连接目标 `host:dst_port`、写入请求并在 `proxy_initial_wait_ms` 安静窗口内采集目标响应，使短请求响应在**同一次轮询周期内**直接写回草稿箱，往返耗时缩减一半。
2. **多轮双向流与乱序重排**：若目标 TCP 连接在首轮采集后仍保持打开（`eof == false`），出口服务端将该连接转入后台双工会话，双方对每个方向的数据块分配严格递增的 `seq: u64`，接收侧通过 `BTreeMap` 重排缓冲区保证字节流严格按序无损还原。

---

## 5. 外部通信协议规范（EWSP/1.0 — Sending Client ↔ Entry Server）

1. **握手鉴权（`AUTH` → `AUTH_OK`）**：
   - 客户端：`{"type": "AUTH", "version": 1, "token": "...", "source_id": "optional-caller-name"}`
   - 服务端：`{"type": "AUTH_OK", "source_id": "...", "node_id": "server_a", "poll_interval_secs": 60, "routes": [{"codename": "B_SERVER", "local": false, "allowed_ports": [3000, 3001], "description": "..."}]}`（仅返回代号与允许的目标端口，绝不暴露目标内网 IP）。
2. **开启出站代理流（`PROXY_OPEN`）**：
   - `{"type": "PROXY_OPEN", "stream_id": "<uuid>", "dst_codename": "B_SERVER", "dst_port": 3000, "payload_b64": "...", "eof": false}`
3. **双向流数据与关闭（`PROXY_DATA` / `PROXY_CLOSE` / `STATUS`）**：
   - 后续发送/接收分块：`{"type": "PROXY_DATA", "stream_id": "<uuid>", "payload_b64": "...", "eof": false}`
   - 关闭或错误通知：`{"type": "PROXY_CLOSE", "stream_id": "<uuid>", "error": null}`
   - 慢通信阶段状态推送：`QUEUED` → `APPENDED` → `PEER_ACKED` / `CONNECTED`。
