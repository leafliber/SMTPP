# Slow Mail Transport Proxy Protocol (SMTPP) v1.0 协议规范

## 1. 概述与设计目标

**Slow Mail Transport Proxy Protocol (SMTPP)** 是一种基于**单一共享邮箱草稿箱（IMAP Drafts）**作为异步“死信箱总线（Dead-Drop Bus）”的多发多收慢速通信代理协议。

在两个或多个逻辑/物理网络隔离、但均能通过 `IMAPS` 访问同一邮箱账号的节点之间，SMTPP 通过定时轮询与合并写入草稿箱（不触发 SMTP 投递、不经过外部 MX 路由），为两侧客户端提供安全、多路复用、带状态回执的单播消息总线能力。

### 1.1 核心设计决策

| 维度 | 设计选型 |
| :--- | :--- |
| **业务路由模型** | **客户端消息总线（单播）**：收发双方均为连接至各自侧 Rust 服务端的有状态 WebSocket 客户端；服务端依据手动配置的**静态代号 ↔ IP 路由表**完成源身份校验与跨节点寻址 |
| **采样与攒包周期** | 初次/默认草稿箱同步周期为 **`60s`**（支持配置随机抖动 `0..J` 秒防并发撞车），周期内发往同一对端节点的多条消息与回执**合并打包（Coalescing）**为一封草稿 |
| **草稿封装格式** | 标准 RFC 5322 多段邮件（`multipart/mixed`），采用 **二进制文件附件（`Content-Disposition: attachment`，默认单附件上限 `45 MiB`）** 承载紧凑二进制包 `SM2\0`，彻底消除双重 Base64 膨胀（体积节省约 25%） |
| **加密与路由隐私** | 基于 256-bit 预共享主密钥（PSK）派生双子密钥：正文采用 **`ChaCha20-Poly1305` (AEAD)** 认证加密；邮件 `Subject` 采用 **`HMAC-SHA256` 盲化目标节点标签**，并作为 AEAD 的 `AAD` 绑定防篡改 |
| **IMAP 并发优化** | 基于 `UIDVALIDITY` + `last_seen_uid` 增量扫描，先仅拉取邮件头校验 `Subject` 盲化标签，命中本节点才拉取正文；消费后优先通过 `UID EXPUNGE`（RFC 4315）精准删除并配合滑动去重窗口保证幂等 |
| **慢通信可靠性** | 支持大载荷自动分片重组、顺风车捎带确认（Piggybacked ACK）与超时重传、目标客户端断线暂存队列（Offline Queue）、僵尸草稿 TTL 自动清理及全生命周期异步状态推送 |

---

## 2. 系统拓扑与数据流架构

```
  [Network Zone A]                                                  [Network Zone B]
+-------------------+                                             +-------------------+
| Python Client A1  |--+                                       +--| Python Client B1  |
| (10.10.1.11)      |  |  External Protocol (EWSP/1.0)         |  | (10.20.2.21)      |
+-------------------+  |  Stateful WSS/WS + Token + IP Bind    |  +-------------------+
                       v                                       v
+-------------------+  +---------------------------------------+  +-------------------+
| Python Client A2  |->| Rust Server A          Rust Server B  |<-| Python Client B2  |
| (10.10.1.12)      |  | (node: server_a)    (node: server_b)  |  | (10.20.2.22)      |
+-------------------+  +---------+-------------------+---------+  +-------------------+
                                 |                   ^
                                 | IMAPS (993)       | IMAPS (993)
                                 | 60s + Jitter      | 60s + Jitter
                                 v                   |
                       +---------------------------------------+
                       |     Shared Mailbox: [Drafts] Bus      |
                       |   Internal Protocol (IMBP/2.0)        |
                       |   AEAD Binary Attachment (<= 45 MiB)  |
                       +---------------------------------------+
```

---

## 3. 静态目的地代号与 IP 路由表规范

每个 Rust 服务端均持有手动指定的静态路由表。路由表禁止通过外部客户端动态篡改，且**绝不向客户端或邮件总线暴露对端内网真实 IP 地址**。

### 3.1 路由表字段定义

| 字段名 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `codename` | `String` | 是 | 全局唯一的目的地/端点代号（如 `ALPHA_OPS`、`BRAVO_CORE`），仅允许 `[A-Za-z0-9_-]` |
| `owner_node` | `String` | 是 | 该代号归属的 Rust 服务端节点 ID（如 `server_a`、`server_b`） |
| `client_ip` | `IpAddr \| "localhost"` | 是 | 允许绑定该代号的客户端源地址：支持具体 IPv4/IPv6，或填写 `"localhost"` 代表服务端本机地址（匹配环回接口及本机网卡地址） |
| `ports` | `Vec<u16>` | 否 | 允许访问该路由的客户端 TCP 端口白名单（如 `[51001, 51002]`）；**不写该字段表明不限制端口** |
| `description` | `String` | 否 | 人类可读备注信息 |

### 3.2 路由匹配与多层安全校验规则

1. **TCP 握手前一级防火墙预拦截**：
   - 在 TCP `accept` 阶段（尚未进入 TLS 或 WebSocket 升级前），立即核对 `(peer_ip, peer_port)` 是否至少满足本节点某一条本地路由的 `client_ip` 与 `ports` 白名单；若不匹配任何本地路由，立即在 `0ms` 内直接断开裸 TCP 连接，阻断端口扫描与未授权探测。
2. **接入侧源身份与端口强绑定**：当客户端连入某台 Rust 服务端（设本节点为 `local_node`）并声明代号 `C` 时：
   - 路由表中必须存在 `codename == C` 且 `route.owner_node == local_node`（禁止跨侧冒用对端代号）；
   - 客户端真实 `peer_ip` 必须匹配 `route.client_ip`（若配置为 `"localhost"`，则仅允许本机环回 `127.0.0.0/8`、`::1` 或服务端自身网卡地址）；
   - 若该路由配置了 `ports` 字段，则客户端连接端口 `peer_port` **必须位于 `ports` 列表中**；未配置 `ports` 字段则不限制源端口；
   - 鉴权帧大小限制在 `16 KiB` 以内，且鉴权失败时强制施加防爆破延迟。
2. **发送侧目的寻址**：当已鉴权客户端 `S` 发送消息至目的代号 `D` 时：
   - 服务端查询静态路由表中的 `D`，若不存在则立即返回 `STATUS(FAILED, "Unknown destination codename")`；
   - 若 `D.owner_node == local_node`，走本地内存直投/本地离线队列；
   - 若 `D.owner_node == remote_node`，送入目标为 `remote_node` 的内部协议合并攒包缓冲区，等待下一个 60 秒同步周期写入草稿箱。

---

## 4. 内部通信协议规范（IMBP/2.0 — Internal Mail-Bus Protocol）

IMBP/2.0 负责 Rust 服务端通过 IMAP 协议对共享草稿箱进行**加密二进制附件写入**、盲化检索、大文件分片重组、可靠确认与垃圾清理。

### 4.1 密钥派生方案（Key Derivation）

配置一个 32 字节（256-bit，64 位十六进制字符串）预共享主密钥 `master_psk`，通过 `HMAC-SHA256` 域分离派生两个独立子密钥：

- **AEAD 载荷加密密钥（32 Bytes）**：
  `enc_key = HMAC-SHA256(key = master_psk, msg = b"SMTPP-v1-AEAD-KEY")`
- **Subject 盲化路由密钥（32 Bytes）**：
  `route_key = HMAC-SHA256(key = master_psk, msg = b"SMTPP-v1-ROUTE-KEY")`

### 4.2 盲化邮件标题路由标签（Blinded Subject Routing Tag）

为避免每次轮询下载非本节点的草稿正文，同时防止邮件服务商从标题推断节点拓扑或误删人工草稿：

1. 发送方生成 8 字节密码学随机数 `route_nonce`，编码为 16 位小写十六进制字符串 `<nonce_hex>`。
2. 计算目标服务端节点 `dst_node` 的 8 字节截断认证标签：
   `tag_bytes = HMAC-SHA256(route_key, route_nonce || b":" || UTF8(dst_node))[0..8]`
   编码为 16 位小写十六进制字符串 `<tag_hex>`。
3. 构造路由令牌：`subject_token = "<nonce_hex>-<tag_hex>"`（固定 33 字节 ASCII）。
4. 邮件 `Subject` 头固定格式为：
   ```text
   Subject: Draft-Memo-<nonce_hex>-<tag_hex>
   ```
   示例：`Subject: Draft-Memo-7a1f9c2304b8e112-d4908e12aa3b7c01`

**接收方快速过滤逻辑**：
- 仅拉取新增 `UID` 的邮件头部（`BODY.PEEK[HEADER]`）；
- 若 `Subject` 不符合 `Draft-Memo-<16hex>-<16hex>` 格式，直接跳过（保护邮箱中真实用户手写的普通草稿绝不被触碰）；
- 提取 `route_nonce`，使用本节点 `local_node_id` 重算 `HMAC`：
  - 若与 `<tag_hex>` 一致：**命中本节点**，继续拉取邮件正文并解密消费；
  - 若不一致：检查是否为已知 `peer_nodes` 的合法标签且邮件时间已超过 `draft_ttl_secs`（默认 `86400s`），若是则作为超期僵尸草稿执行安全清理，否则忽略并记录该 `UID` 已扫描。

### 4.3 零双重膨胀的紧凑二进制内层容器（Manifest + Raw Binary Blob）

为支持图片、压缩包、音视频等大文件高效传输并彻底消除 JSON 内嵌 Base64 带来的双重膨胀（由 `1.78x` 降至标准邮件单次附件极限 `1.33x`），加密前的明文采用 **`[4字节大端清单长度] + [UTF-8 JSON 清单头] + [原始二进制载荷拼接区]`** 布局：

```text
+---------------------------+----------------------------------+------------------------------------+
| Manifest Length (4 Bytes) | BundleManifest JSON (H Bytes)    | Raw Binary Payload Blob (P Bytes)  |
| u32 Big-Endian            | UTF-8 元数据清单（仅记录偏移与长度）| 多条消息/大文件分片的原始字节直接拼接 |
+---------------------------+----------------------------------+------------------------------------+
```

其中 `BundleManifest` JSON 结构如下（不含任何 Base64 载荷字符串，解析开销恒定在百字节级）：

```json
{
  "v": 2,
  "bundle_id": "550e8400-e29b-41d4-a716-446655440000",
  "src_node": "server_a",
  "dst_node": "server_b",
  "created_at_ms": 1796980000123,
  "ttl_secs": 86400,
  "acks": [
    {
      "bundle_id": "2c91a410-91b0-40e2-8f2c-123456789abc"
    }
  ],
  "frames": [
    {
      "kind": "DATA",
      "msg_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "src_codename": "ALPHA_OPS",
      "dst_codename": "BRAVO_CORE",
      "frag_idx": 0,
      "frag_total": 1,
      "content_type": "image/png; name=topology.png",
      "payload_offset": 0,
      "payload_len": 15728640,
      "sent_at_ms": 1796979985000
    },
    {
      "kind": "RECEIPT",
      "msg_id": "3f29a100-1122-4333-9444-556677889900",
      "src_codename": "BRAVO_CORE",
      "dst_codename": "ALPHA_OPS",
      "status": "DELIVERED",
      "detail": "Delivered and acknowledged by target client",
      "ts_ms": 1796979992000
    }
  ]
}
```

### 4.4 AEAD 二进制附件布局与 RFC 5322 `multipart/mixed` 草稿格式

1. **二进制加密附件文件布局（`bundle-<short_id>.bin`，默认上限 `45 MiB = 47,185,920 Bytes`）**：
   ```text
   +------------------+-------------------+------------------------------------------------+
   | Magic (4 Bytes)  | Nonce (12 Bytes)  | Ciphertext + Poly1305 Tag (4 + H + P + 16 B)   |
   | "SM2\x00"        | Random 96-bit     | ChaCha20-Poly1305(enc_key, Nonce, Plain, AAD)  |
   +------------------+-------------------+------------------------------------------------+
   ```
   - `Magic`: 固定 `0x53 0x4D 0x32 0x00` (`"SM2\0"`)，标识 IMBP/2.0 二进制附件容器。
   - `Nonce`: 12 字节密码学随机一次性数。
   - `AAD` (Additional Authenticated Data): 取 `Subject` 中的 33 字节 ASCII 字符串 `<nonce_hex>-<tag_hex>`，将邮件标题路由标签与加密附件强绑定，阻止标题替换或重放攻击。

2. **RFC 5322 / RFC 2046 `multipart/mixed` 附件草稿封装**：
   将上述二进制附件文件（`<= 45 MiB`）按 RFC 2045 标准进行单次 Base64 编码（76 列 `\r\n` 折行），作为标准 `application/octet-stream` 文件附件写入草稿箱：
   ```eml
   From: shared-bus@example.com
   To: shared-bus@example.com
   Subject: Draft-Memo-7a1f9c2304b8e112-d4908e12aa3b7c01
   Date: Fri, 11 Dec 2026 02:05:00 +0000
   Message-ID: <550e8400-e29b-41d4-a716-446655440000@smtpp.internal>
   MIME-Version: 1.0
   Content-Type: multipart/mixed; boundary="smtpp-mime-9f8e7d6c5b4a3210"

   --smtpp-mime-9f8e7d6c5b4a3210
   Content-Type: text/plain; charset=utf-8
   Content-Transfer-Encoding: 7bit

   Draft attachment synchronized.

   --smtpp-mime-9f8e7d6c5b4a3210
   Content-Type: application/octet-stream; name="bundle-7a1f9c23.bin"
   Content-Disposition: attachment; filename="bundle-7a1f9c23.bin"
   Content-Transfer-Encoding: base64

   U00yAMf4k2L9pQ1x7vR3...（每行 76 字符标准 Base64 附件数据）...
   ...
   --smtpp-mime-9f8e7d6c5b4a3210--
   ```
   接收方解析 MIME `boundary`，定位 `Content-Disposition: attachment`（或 `application/octet-stream`）附件段并解码还原二进制密文包。

### 4.5 45MB 附件容量管理、大文件分片与 ARQ 重传机制

- **单附件默认上限（`max_attachment_bytes = 45 MiB = 47,185,920 Bytes`）**：
  - `44.9 MiB` 以内的图片、文档或压缩包无需拆分，直接由单封草稿的**单个加密附件**一次传完；
  - 同一 `60s` 周期内的多张图片或多条短消息，只要合并后的加密附件二进制总大小不超过 `45 MiB`，均自动打包进**同一个附件**；超出时自动滚动生成下一封附件草稿。
- **超大文件自动分片（Fragmentation）**：若单个文件超过单附件净载荷上限（默认 `max_fragment_bytes = 44 MiB`，且自动受 `max_attachment_bytes` 约束），发送端服务端将其切分为 `frag_total` 个原始字节分片，分装在多封 `<= 45 MiB` 的附件草稿中发送；接收端服务端在内存重组池中集齐所有分片后无损拼接投递（超过 `reassembly_timeout_secs = 600s` 未集齐的残片自动回收）。
- **捎带确认与超时重传（Piggybacked ACK & ARQ）**：
  - 接收端成功解密并入队一个 `Bundle` 后，首先标记并 `UID EXPUNGE` 删除该草稿，同时向原 `src_node` 的待发队列推入一条 `BundleAck(bundle_id)`；
  - 发送端将已 `APPEND` 的 `Bundle` 保留在待确认表（In-Flight Table）中。若超过 `ack_timeout_secs`（默认 `180s`，即 3 个轮询周期）仍未收到 `BundleAck`，则使用新随机 Nonce 重新写入草稿箱，最多重试 `max_retries`（默认 `3` 次）；
  - 接收端维护最近已处理的 `bundle_id` 和 `msg_id` 滑动去重集合（默认容量 `4096`），确保即使因删信延迟或网络抖动触发重传，也绝不向客户端重复投递（At-Most-Once / Exactly-Once 投递语义）。

---

## 5. 外部通信协议规范（EWSP/1.0 — External WebSocket Protocol）

EWSP/1.0 运行在客户端与各自侧 Rust 服务端之间，采用有状态 `WSS`（TLS 1.2/1.3，开发态可降级为 `WS`）长连接，所有协议帧均为 UTF-8 JSON 文本帧（二进制业务数据置于 `payload_b64` 字段，纯文本亦可直接读取解码）。

### 5.1 连接握手与鉴权流程

TCP/TLS 建立后，客户端必须在 `10s` 内发送 `AUTH` 帧，未鉴权前发送任何其他业务帧将被立即断开连接。

1. **客户端 → 服务端：`AUTH`**
   ```json
   {
     "type": "AUTH",
     "version": 1,
     "codename": "ALPHA_OPS",
     "token": "your-ws-access-token"
   }
   ```
   *(注：若该客户端源 IP 在本服务端静态路由表中唯一对应某一代号，`codename` 字段可省略或留空，由服务端按源 IP 自动识别。)*

2. **服务端 → 客户端：`AUTH_OK`（成功）或 `AUTH_ERR`（失败并关闭）**
   ```json
   {
     "type": "AUTH_OK",
     "codename": "ALPHA_OPS",
     "node_id": "server_a",
     "poll_interval_secs": 60,
     "pending_offline_count": 1,
     "destinations": [
       { "codename": "ALPHA_SENSOR", "local": true, "description": "Network A Sensor" },
       { "codename": "BRAVO_CORE", "local": false, "description": "Network B Core" }
     ]
   }
   ```
   鉴权成功后，若该代号下存在离线期间积压的待投递消息，服务端立即按 FIFO 顺序推送 `DELIVER` 帧。

### 5.2 消息发送与慢通信状态机回执

1. **客户端 → 服务端：`SEND`**
   ```json
   {
     "type": "SEND",
     "client_req_id": "cli-0001",
     "dst_codename": "BRAVO_CORE",
     "content_type": "text/plain",
     "payload_b64": "SGVsbG8gQlJBVk9fQ09SRSE="
   }
   ```

2. **服务端 → 客户端：`STATUS`（异步多阶段推送）**
   ```json
   {
     "type": "STATUS",
     "msg_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
     "client_req_id": "cli-0001",
     "dst_codename": "BRAVO_CORE",
     "status": "QUEUED",
     "detail": "Accepted into coalescing queue for server_b",
     "ts_ms": 1796979985010
   }
   ```

   **消息全生命周期状态流转图**：
   ```
   [Client SEND]
         |
         v
      QUEUED  -----------------(同节点目标)-----------------> DELIVERED / QUEUED_OFFLINE
         |
         | (等待 <= 60s 攒包周期，加密 APPEND 至草稿箱)
         v
     APPENDED -----------------(重试耗尽仍无对端 ACK)--------> FAILED
         |
         | (对端服务端轮询拉取草稿并捎带返回 BundleAck)
         v
    PEER_ACKED
         |
         | (目标客户端在线签收 DELIVER_ACK，回执捎带返回)
         v
     DELIVERED
   ```

### 5.3 消息接收与客户端确认

1. **服务端 → 客户端：`DELIVER`**
   ```json
   {
     "type": "DELIVER",
     "msg_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
     "src_codename": "ALPHA_OPS",
     "dst_codename": "BRAVO_CORE",
     "content_type": "text/plain",
     "payload_b64": "SGVsbG8gQlJBVk9fQ09SRSE=",
     "sent_at_ms": 1796979985000,
     "delivered_at_ms": 1796980045200
   }
   ```

2. **客户端 → 服务端：`DELIVER_ACK`**
   ```json
   {
     "type": "DELIVER_ACK",
     "msg_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
   }
   ```
   服务端仅在收到客户端的 `DELIVER_ACK` 后才将该消息从待投递缓冲中移除，并向源端服务端回传 `RECEIPT(DELIVERED)` 帧；若客户端在确认前断线，重连后会自动重推。

### 5.4 路由查询与保活心跳

- **路由表查询**：客户端发送 `{"type": "ROUTES"}`，服务端返回 `{"type": "ROUTES_RESP", "destinations": [...]}`（仅含代号、是否同侧、描述，不含任何 IP）。
- **应用层保活**：因邮件轮询间隔长达 `60s` 以上，为防止中间 NAT/防火墙回收空闲 TCP 连接，支持 `{"type": "PING", "ts_ms": ...}` 与 `{"type": "PONG", "ts_ms": ...}`（同时兼容底层 WebSocket 控制帧 Ping/Pong）。
