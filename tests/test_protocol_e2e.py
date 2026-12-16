#!/usr/bin/env python3
"""
End-to-End Verification Suite for SMTPP Outbound Target-Port Proxy (IMBP/2.0 + EWSP).

Verifies:
1. IMBP/2.0 45MB Binary MIME Attachment (`SM2\\0`) zero-double-Base64 container & blinded Subject HMAC.
2. Outbound Target-Port Proxy (NO receiving client — exit server dials target service directly):
   - Default unrestricted client source IP & source port (only `auth_token` required by default).
   - `ports` ONLY restricts target destination port (`dst_port`); omitted `ports` allows any target port.
   - Separate `allowed_sources` / `ws.source_ports` optional restrictions work independently when configured.
   - Multi-attachment large binary HTTP download (> attachment cap) splits & reassembles in exact `seq` order.
   - Local TCP port-forward tunnel (`127.0.0.1:<local> ===(SMTPP)===> B_SERVER:<target_port>`) works end-to-end.
"""

from __future__ import annotations

import asyncio
import base64
import email
import email.utils
import hashlib
import hmac
import json
import os
import sqlite3
import struct
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "smtpp-client"))

from smtpp_client import (  # noqa: E402
    SmtppAuthError,
    SmtppClient,
    SmtppProxyError,
    WS_GUID,
    _fast_xor_mask,
)

WIRE_MAGIC_V2 = b"SM2\x00"
WIRE_FIXED_OVERHEAD = 36
DEFAULT_MAX_ATTACHMENT_BYTES = 45 * 1024 * 1024  # 45 MiB
SUBJECT_PREFIX = "Draft-Memo-"


class ImbpV2CryptoRef:
    def __init__(self, master_psk: bytes) -> None:
        assert len(master_psk) == 32
        self.enc_key = hmac.new(master_psk, b"SMTPP-v1-AEAD-KEY", hashlib.sha256).digest()
        self.route_key = hmac.new(master_psk, b"SMTPP-v1-ROUTE-KEY", hashlib.sha256).digest()

    def make_subject(self, dst_node: str) -> Tuple[str, str]:
        nonce = os.urandom(8)
        tag = hmac.new(
            self.route_key, nonce + b":" + dst_node.encode("utf-8"), hashlib.sha256
        ).digest()[:8]
        token = f"{nonce.hex()}-{tag.hex()}"
        return token, f"{SUBJECT_PREFIX}{token}"

    def match_subject(self, subject: str, candidate_node: str) -> Optional[str]:
        s = subject.strip()
        if not s.startswith(SUBJECT_PREFIX):
            return None
        token = s[len(SUBJECT_PREFIX) :].strip()
        if len(token) != 33 or token[16] != "-":
            return None
        try:
            nonce = bytes.fromhex(token[:16])
            claimed_tag = bytes.fromhex(token[17:])
        except ValueError:
            return None
        expected = hmac.new(
            self.route_key, nonce + b":" + candidate_node.encode("utf-8"), hashlib.sha256
        ).digest()[:8]
        return token if hmac.compare_digest(claimed_tag, expected) else None

    def encrypt_bundle_to_eml(
        self, manifest: Dict[str, Any], raw_payload_blob: bytes
    ) -> Tuple[str, int, str]:
        token, subject = self.make_subject(manifest["dst_node"])
        manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
        plaintext = struct.pack("!I", len(manifest_bytes)) + manifest_bytes + raw_payload_blob

        nonce = os.urandom(12)
        ciphertext = ChaCha20Poly1305(self.enc_key).encrypt(nonce, plaintext, token.encode("ascii"))
        wire = WIRE_MAGIC_V2 + nonce + ciphertext
        attachment_len = len(wire)

        b64 = base64.b64encode(wire).decode("ascii")
        wrapped_b64 = "\r\n".join(b64[i : i + 76] for i in range(0, len(b64), 76))
        boundary = f"smtpp-mime-{os.urandom(8).hex()}"
        short_id = "".join(c for c in manifest["bundle_id"] if c.isalnum())[:10]
        filename = f"bundle-{short_id}.bin"

        eml = (
            f"From: smtpp-bus@localhost\r\n"
            f"To: smtpp-bus@localhost\r\n"
            f"Subject: {subject}\r\n"
            f"Date: {email.utils.formatdate(usegmt=True)}\r\n"
            f"Message-ID: <{uuid.uuid4()}@smtpp.internal>\r\n"
            f"MIME-Version: 1.0\r\n"
            f'Content-Type: multipart/mixed; boundary="{boundary}"\r\n'
            f"\r\n"
            f"--{boundary}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"\r\n"
            f"Draft attachment synchronized.\r\n"
            f"\r\n"
            f"--{boundary}\r\n"
            f'Content-Type: application/octet-stream; name="{filename}"\r\n'
            f'Content-Disposition: attachment; filename="{filename}"\r\n'
            f"Content-Transfer-Encoding: base64\r\n"
            f"\r\n"
            f"{wrapped_b64}\r\n"
            f"--{boundary}--\r\n"
        )
        return token, attachment_len, eml

    def decrypt_bundle_from_eml(
        self,
        token: str,
        raw_eml: bytes,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
    ) -> Tuple[Dict[str, Any], bytes]:
        msg = email.message_from_bytes(raw_eml)
        wire: Optional[bytes] = None
        for part in msg.walk():
            cdisp = (part.get("Content-Disposition") or "").lower()
            ctype = (part.get_content_type() or "").lower()
            if "attachment" in cdisp or ctype == "application/octet-stream":
                wire = part.get_payload(decode=True)
                break
        if wire is None:
            raise ValueError("No binary attachment found")
        if len(wire) > max_attachment_bytes + 65536:
            raise ValueError("Attachment exceeds limit")
        if len(wire) < WIRE_FIXED_OVERHEAD or wire[:4] != WIRE_MAGIC_V2:
            raise ValueError("Invalid SM2\\0 magic")

        plaintext = ChaCha20Poly1305(self.enc_key).decrypt(
            wire[4:16], wire[16:], token.encode("ascii")
        )
        m_len = struct.unpack("!I", plaintext[:4])[0]
        manifest = json.loads(plaintext[4 : 4 + m_len].decode("utf-8"))
        return manifest, plaintext[4 + m_len :]


class _MiniWsServerConn:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self._lock = asyncio.Lock()

    async def send_json(self, obj: Dict[str, Any]) -> None:
        data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(n)
        elif n < 65536:
            hdr.append(126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(127)
            hdr.extend(struct.pack("!Q", n))
        async with self._lock:
            self.writer.write(bytes(hdr) + data)
            await self.writer.drain()

    async def recv_json(self) -> Optional[Dict[str, Any]]:
        while True:
            try:
                head = await self.reader.readexactly(2)
            except asyncio.IncompleteReadError:
                return None
            opcode = head[0] & 0x0F
            masked = bool(head[1] & 0x80)
            length = head[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", await self.reader.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", await self.reader.readexactly(8))[0]
            mask = await self.reader.readexactly(4) if masked else b""
            payload = await self.reader.readexactly(length) if length else b""
            if masked and payload:
                payload = _fast_xor_mask(payload, mask)
            if opcode == 0x8:
                return None
            if opcode == 0x9:
                async with self._lock:
                    self.writer.write(bytes([0x8A, len(payload)]) + payload)
                    await self.writer.drain()
                continue
            if opcode == 0x1:
                return json.loads(payload.decode("utf-8"))


class ReferenceOutboundProxyNode:
    """Reference node mirroring Rust `smtpp-server` outbound TCP proxy semantics."""

    def __init__(
        self,
        node_id: str,
        peer_node: str,
        auth_token: str,
        routes: List[Dict[str, Any]],
        drafts_dir: Path,
        crypto: ImbpV2CryptoRef,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        ws_source_ports: Optional[List[int]] = None,
    ) -> None:
        self.node_id = node_id
        self.peer_node = peer_node
        self.auth_token = auth_token
        self.routes = {r["codename"]: r for r in routes}
        self.drafts_dir = drafts_dir
        self.crypto = crypto
        self.max_attachment_bytes = max_attachment_bytes
        self.effective_max_frag = max(1024, max_attachment_bytes - 2048)
        self.ws_source_ports = ws_source_ports

        self.entry_streams: Dict[str, Dict[str, Any]] = {}
        self.outbox_items: List[Dict[str, Any]] = []
        self.outbox_acks: List[Dict[str, str]] = []
        self.last_seen_uid = 0
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_ws_tcp, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def sync_drafts_once(self) -> List[int]:
        for fpath in sorted(self.drafts_dir.glob("*.eml")):
            uid = int(fpath.stem)
            if uid <= self.last_seen_uid:
                continue
            raw = fpath.read_bytes()
            hdr_part = raw.split(b"\r\n\r\n", 1)[0].decode("utf-8", errors="replace")
            subj = ""
            for line in hdr_part.splitlines():
                if line.lower().startswith("subject:"):
                    subj = line.split(":", 1)[1].strip()
                    break
            token = self.crypto.match_subject(subj, self.node_id)
            self.last_seen_uid = max(self.last_seen_uid, uid)
            if token is None:
                continue

            manifest, raw_blob = self.crypto.decrypt_bundle_from_eml(
                token, raw, max_attachment_bytes=self.max_attachment_bytes
            )
            fpath.unlink()
            self.outbox_acks.append({"bundle_id": manifest["bundle_id"]})

            for frame in manifest.get("frames", []):
                kind = frame["kind"]
                if kind == "PROXY_OPEN":
                    off, ln = frame["payload_offset"], frame["payload_len"]
                    await self._execute_exit_open(
                        manifest["src_node"], frame, raw_blob[off : off + ln]
                    )
                elif kind == "PROXY_DATA" and frame["direction"] == "TARGET_TO_CLIENT":
                    off, ln = frame["payload_offset"], frame["payload_len"]
                    await self._deliver_entry_data(frame, raw_blob[off : off + ln])
                elif kind == "PROXY_CLOSE" and frame["direction"] == "TARGET_TO_CLIENT":
                    st = self.entry_streams.pop(frame["stream_id"], None)
                    if st is not None:
                        await st["ws"].send_json(
                            {
                                "type": "PROXY_CLOSE",
                                "stream_id": frame["stream_id"],
                                "error": frame.get("error"),
                            }
                        )

        written_sizes: List[int] = []
        while self.outbox_items or self.outbox_acks:
            acks = self.outbox_acks[:]
            self.outbox_acks.clear()
            m_frames: List[Dict[str, Any]] = []
            blob = bytearray()
            est = WIRE_FIXED_OVERHEAD + 256 + len(acks) * 64

            while self.outbox_items:
                front = self.outbox_items[0]
                payload = front.get("payload", b"")
                cost = 240 + len(payload)
                if m_frames and est + cost > self.max_attachment_bytes:
                    break
                item = self.outbox_items.pop(0)
                est += cost
                k = item["kind"]
                if k in ("PROXY_OPEN", "PROXY_DATA"):
                    off = len(blob)
                    blob.extend(payload)
                    entry = {key: val for key, val in item.items() if key != "payload"}
                    entry["payload_offset"] = off
                    entry["payload_len"] = len(payload)
                    m_frames.append(entry)
                else:
                    m_frames.append(item)

            manifest = {
                "v": 2,
                "bundle_id": str(uuid.uuid4()),
                "src_node": self.node_id,
                "dst_node": self.peer_node,
                "created_at_ms": int(time.time() * 1000),
                "ttl_secs": 86400,
                "acks": acks,
                "frames": m_frames,
            }
            _, att_len, eml_text = self.crypto.encrypt_bundle_to_eml(manifest, bytes(blob))
            existing = [int(p.stem) for p in self.drafts_dir.glob("*.eml")]
            next_uid = max([self.last_seen_uid] + existing) + 1
            (self.drafts_dir / f"{next_uid:010d}.eml").write_bytes(eml_text.encode("utf-8"))
            written_sizes.append(att_len)

        return written_sizes

    async def _execute_exit_open(
        self, src_node: str, meta: Dict[str, Any], initial_bytes: bytes
    ) -> None:
        sid = meta["stream_id"]
        route = self.routes.get(meta["dst_codename"])
        if not route or route["owner_node"] != self.node_id:
            self.outbox_items.append(
                {
                    "kind": "PROXY_CLOSE",
                    "stream_id": sid,
                    "direction": "TARGET_TO_CLIENT",
                    "error": "Unknown route on exit node",
                }
            )
            return

        allowed_ports = route.get("ports")
        if allowed_ports is not None and meta["dst_port"] not in allowed_ports:
            self.outbox_items.append(
                {
                    "kind": "PROXY_CLOSE",
                    "stream_id": sid,
                    "direction": "TARGET_TO_CLIENT",
                    "error": f"Exit blocked disallowed target port {meta['dst_port']}",
                }
            )
            return

        allowed_srcs = route.get("allowed_sources")
        if allowed_srcs is not None and meta["src_identity"] not in allowed_srcs and src_node not in allowed_srcs:
            self.outbox_items.append(
                {
                    "kind": "PROXY_CLOSE",
                    "stream_id": sid,
                    "direction": "TARGET_TO_CLIENT",
                    "error": f"Caller {meta['src_identity']} blocked by allowed_sources",
                }
            )
            return

        host = "127.0.0.1" if route["client_ip"].lower() == "localhost" else route["client_ip"]
        try:
            r_target, w_target = await asyncio.wait_for(
                asyncio.open_connection(host, meta["dst_port"]), timeout=5.0
            )
            if initial_bytes:
                w_target.write(initial_bytes)
                await w_target.drain()
            if meta.get("eof") and w_target.can_write_eof():
                w_target.write_eof()

            resp = await asyncio.wait_for(r_target.read(), timeout=5.0)
            w_target.close()
        except Exception as exc:
            self.outbox_items.append(
                {
                    "kind": "PROXY_CLOSE",
                    "stream_id": sid,
                    "direction": "TARGET_TO_CLIENT",
                    "error": str(exc),
                }
            )
            return

        chunks = [
            resp[i : i + self.effective_max_frag]
            for i in range(0, max(1, len(resp)), self.effective_max_frag)
        ]
        for idx, ch in enumerate(chunks):
            self.outbox_items.append(
                {
                    "kind": "PROXY_DATA",
                    "stream_id": sid,
                    "direction": "TARGET_TO_CLIENT",
                    "seq": idx,
                    "eof": idx + 1 == len(chunks),
                    "payload": ch,
                }
            )

    async def _deliver_entry_data(self, frame: Dict[str, Any], chunk: bytes) -> None:
        sid = frame["stream_id"]
        st = self.entry_streams.get(sid)
        if st is None:
            return
        st["reorder"][frame["seq"]] = (chunk, frame["eof"])
        while st["expected_seq"] in st["reorder"]:
            c, eof = st["reorder"].pop(st["expected_seq"])
            st["expected_seq"] += 1
            await st["ws"].send_json(
                {
                    "type": "PROXY_DATA",
                    "stream_id": sid,
                    "payload_b64": base64.b64encode(c).decode("ascii"),
                    "eof": eof,
                }
            )
            if eof:
                await st["ws"].send_json({"type": "PROXY_CLOSE", "stream_id": sid})
                self.entry_streams.pop(sid, None)

    async def _handle_ws_tcp(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer_port = int(writer.get_extra_info("peername")[1])
        if self.ws_source_ports is not None and peer_port not in self.ws_source_ports:
            writer.close()
            await writer.wait_closed()
            return

        req_line = await reader.readline()
        if not req_line:
            writer.close()
            return
        ws_key = ""
        while True:
            line = await reader.readline()
            if not line or line in (b"\r\n", b"\n"):
                break
            s = line.decode("latin1").strip()
            if s.lower().startswith("sec-websocket-key:"):
                ws_key = s.split(":", 1)[1].strip()
        accept = base64.b64encode(
            hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        writer.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
        )
        await writer.drain()

        conn = _MiniWsServerConn(reader, writer)
        auth = await conn.recv_json()
        if not auth or auth.get("type") != "AUTH" or auth.get("token") != self.auth_token:
            await conn.send_json({"type": "AUTH_ERR", "reason": "Invalid token"})
            writer.close()
            return

        source_id = auth.get("source_id") or "anon-client"
        routes_summary = [
            {
                "codename": r["codename"],
                "local": r["owner_node"] == self.node_id,
                "allowed_ports": r.get("ports"),
                "description": r.get("description", ""),
            }
            for r in self.routes.values()
        ]
        await conn.send_json(
            {
                "type": "AUTH_OK",
                "source_id": source_id,
                "node_id": self.node_id,
                "poll_interval_secs": 60,
                "routes": routes_summary,
            }
        )

        try:
            while True:
                frame = await conn.recv_json()
                if frame is None:
                    break
                ftype = frame.get("type")
                if ftype == "PROXY_OPEN":
                    sid = frame["stream_id"]
                    dst = frame["dst_codename"]
                    dport = int(frame["dst_port"])
                    route = self.routes.get(dst)
                    if not route:
                        await conn.send_json(
                            {"type": "PROXY_CLOSE", "stream_id": sid, "error": "Unknown codename"}
                        )
                        continue
                    # `ports` ONLY restricts target destination port!
                    if route.get("ports") is not None and dport not in route["ports"]:
                        await conn.send_json(
                            {
                                "type": "PROXY_CLOSE",
                                "stream_id": sid,
                                "error": f"Target port {dport} not in allowed ports {route['ports']}",
                            }
                        )
                        continue
                    if (
                        route.get("allowed_sources") is not None
                        and source_id not in route["allowed_sources"]
                    ):
                        await conn.send_json(
                            {
                                "type": "PROXY_CLOSE",
                                "stream_id": sid,
                                "error": f"Caller '{source_id}' not in allowed_sources",
                            }
                        )
                        continue

                    init_raw = base64.b64decode(frame.get("payload_b64", ""))
                    self.entry_streams[sid] = {"ws": conn, "expected_seq": 0, "reorder": {}}
                    self.outbox_items.append(
                        {
                            "kind": "PROXY_OPEN",
                            "stream_id": sid,
                            "src_identity": source_id,
                            "dst_codename": dst,
                            "dst_port": dport,
                            "seq": 0,
                            "eof": bool(frame.get("eof", False)),
                            "payload": init_raw,
                            "opened_at_ms": int(time.time() * 1000),
                        }
                    )
                    await conn.send_json(
                        {
                            "type": "STATUS",
                            "stream_id": sid,
                            "dst_codename": dst,
                            "dst_port": dport,
                            "status": "QUEUED",
                            "detail": "Queued for exit server",
                            "ts_ms": int(time.time() * 1000),
                        }
                    )
                elif ftype == "ROUTES":
                    await conn.send_json({"type": "ROUTES_RESP", "routes": routes_summary})
                elif ftype == "PING":
                    await conn.send_json(
                        {"type": "PONG", "ts_ms": frame.get("ts_ms") or int(time.time() * 1000)}
                    )
        finally:
            writer.close()


class SmtppOutboundProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.psk = bytes.fromhex(
            "e284463216871f0293147057f35bcf3d0218db13c96ba220a50b075573c5c9e5"
        )
        self.crypto = ImbpV2CryptoRef(self.psk)

    def test_01_imbp_v2_mime_attachment_and_zero_double_base64(self) -> None:
        self.assertEqual(DEFAULT_MAX_ATTACHMENT_BYTES, 47_185_920)
        raw_image = b"\x89PNG\r\n\x1a\n" + os.urandom(512 * 1024 - 8)
        manifest = {
            "v": 2,
            "bundle_id": str(uuid.uuid4()),
            "src_node": "server_a",
            "dst_node": "server_b",
            "created_at_ms": 1796980000000,
            "ttl_secs": 86400,
            "acks": [],
            "frames": [
                {
                    "kind": "PROXY_DATA",
                    "stream_id": str(uuid.uuid4()),
                    "direction": "TARGET_TO_CLIENT",
                    "seq": 0,
                    "eof": True,
                    "payload_offset": 0,
                    "payload_len": len(raw_image),
                }
            ],
        }
        token, att_len, eml = self.crypto.encrypt_bundle_to_eml(manifest, raw_image)
        eml_bytes = eml.encode("utf-8")

        self.assertLess(att_len - len(raw_image), 512)
        self.assertLess(len(eml_bytes) / len(raw_image), 1.38)
        dec_m, dec_b = self.crypto.decrypt_bundle_from_eml(token, eml_bytes)
        self.assertEqual(dec_m["bundle_id"], manifest["bundle_id"])
        self.assertEqual(dec_b, raw_image)

    def test_02_outbound_proxy_target_ports_separate_source_limits_and_tunnel(self) -> None:
        asyncio.run(self._async_proxy_e2e())

    async def _async_proxy_e2e(self) -> None:
        large_png = b"\x89PNG\r\n\x1a\n" + os.urandom(140_000)

        # Start a REAL target HTTP service on Zone B (NO receiving SMTPP client!)
        async def _target_http_service(
            r: asyncio.StreamReader, w: asyncio.StreamWriter
        ) -> None:
            req_data = await r.read(65536)
            first_line = req_data.splitlines()[0].decode("latin1") if req_data else ""
            if "/large.png" in first_line:
                body = large_png
                ctype = "image/png"
            else:
                body = b'{"service":"zone-b-web","ok":true}'
                ctype = "application/json"
            hdr = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            w.write(hdr + body)
            await w.drain()
            w.close()

        target_srv = await asyncio.start_server(_target_http_service, "127.0.0.1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]
        blocked_target_port = target_port + 1

        routes: List[Dict[str, Any]] = [
            # Target `ports` ONLY restricts target destination port (`target_port` allowed, others blocked);
            # client source is completely unrestricted!
            {
                "codename": "B_SERVER",
                "owner_node": "server_b",
                "client_ip": "localhost",
                "ports": [target_port],
            },
            # Omitted `ports` -> any target port on localhost is permitted!
            {
                "codename": "B_UNRESTRICTED",
                "owner_node": "server_b",
                "client_ip": "localhost",
            },
            # Separate `allowed_sources` field restricts which caller `source_id` may access this target
            {
                "codename": "B_VIP_ONLY",
                "owner_node": "server_b",
                "client_ip": "localhost",
                "ports": [target_port],
                "allowed_sources": ["vip-admin"],
            },
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            drafts_dir = Path(tmpdir)
            test_att_cap = 64 * 1024  # 64 KiB cap to exercise multi-attachment HTTP response splitting

            server_a = ReferenceOutboundProxyNode(
                node_id="server_a",
                peer_node="server_b",
                auth_token="tok-a",
                routes=routes,
                drafts_dir=drafts_dir,
                crypto=self.crypto,
                max_attachment_bytes=test_att_cap,
            )
            server_b = ReferenceOutboundProxyNode(
                node_id="server_b",
                peer_node="server_a",
                auth_token="tok-b",
                routes=routes,
                drafts_dir=drafts_dir,
                crypto=self.crypto,
                max_attachment_bytes=test_att_cap,
            )
            await server_a.start()
            await server_b.start()

            url_a = f"ws://127.0.0.1:{server_a.port}"

            try:
                # 1. Invalid token is still rejected
                with self.assertRaises(SmtppAuthError):
                    await SmtppClient(url_a, token="wrong", auto_reconnect=False).start()

                # 2. Sending client connects from ANY random ephemeral source port (default unrestricted!)
                sender = SmtppClient(url_a, token="tok-a", source_id="normal-user")
                await sender.start()

                # 3. `ports` restricts target destination port: `blocked_target_port` MUST fail immediately!
                with self.assertRaises(SmtppProxyError):
                    await sender.http_request("B_SERVER", blocked_target_port, path="/")

                # 4. `allowed_sources` restricts caller identity: `normal-user` blocked on `B_VIP_ONLY`,
                #    while `vip-admin` succeeds!
                with self.assertRaises(SmtppProxyError):
                    await sender.http_request("B_VIP_ONLY", target_port, path="/")

                vip_sender = SmtppClient(url_a, token="tok-a", source_id="vip-admin")
                await vip_sender.start()

                # 5. Concurrent outbound proxy requests (NO receiving SMTPP client on Zone B!):
                #    - Request 1: `normal-user` -> `B_SERVER:target_port` (`GET /large.png`, 140 KB > 64 KB cap!)
                #    - Request 2: `normal-user` -> `B_UNRESTRICTED:target_port` (no `ports` configured!)
                #    - Request 3: `vip-admin`   -> `B_VIP_ONLY:target_port`
                req1 = asyncio.create_task(
                    sender.http_request("B_SERVER", target_port, path="/large.png")
                )
                req2 = asyncio.create_task(
                    sender.http_request("B_UNRESTRICTED", target_port, path="/api")
                )
                req3 = asyncio.create_task(
                    vip_sender.http_request("B_VIP_ONLY", target_port, path="/vip")
                )
                await asyncio.sleep(0.05)

                # Entry Server A coalesces all 3 PROXY_OPEN frames into 1 Draft attachment!
                att_a = await server_a.sync_drafts_once()
                self.assertEqual(len(att_a), 1)

                # Exit Server B decrypts Draft, dials local HTTP service directly, harvests responses,
                # and writes multi-attachment response Drafts (<= 64 KiB each)!
                att_b = await server_b.sync_drafts_once()
                self.assertGreaterEqual(len(att_b), 3)
                for sz in att_b:
                    self.assertLessEqual(sz, test_att_cap)

                # Entry Server A polls response attachments and streams back to sending clients
                await server_a.sync_drafts_once()

                (st1, _, body1), (st2, _, body2), (st3, _, body3) = await asyncio.gather(
                    req1, req2, req3
                )
                self.assertIn("200 OK", st1)
                self.assertEqual(body1, large_png)
                self.assertIn("200 OK", st2)
                self.assertEqual(json.loads(body2.decode("utf-8"))["ok"], True)
                self.assertIn("200 OK", st3)

                # 6. Test Local TCP Port-Forward Tunnel (`127.0.0.1:<local> ===(SMTPP)===> B_SERVER:<target_port>`)
                mapped_port = await sender.start_local_port_forward(
                    "127.0.0.1", 0, "B_SERVER", target_port
                )

                async def _curl_via_local_tunnel() -> bytes:
                    r, w = await asyncio.open_connection("127.0.0.1", mapped_port)
                    w.write(b"GET /tunnel HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    await w.drain()
                    data = await r.read()
                    w.close()
                    return data

                tunnel_task = asyncio.create_task(_curl_via_local_tunnel())
                await asyncio.sleep(0.15)
                await server_a.sync_drafts_once()
                await server_b.sync_drafts_once()
                await server_a.sync_drafts_once()

                raw_tunnel_resp = await asyncio.wait_for(tunnel_task, timeout=3.0)
                self.assertIn(b"HTTP/1.1 200 OK", raw_tunnel_resp)
                self.assertIn(b'"zone-b-web"', raw_tunnel_resp)

                await asyncio.gather(sender.close(), vip_sender.close())
            finally:
                await server_a.stop()
                await server_b.stop()
                target_srv.close()
                await target_srv.wait_closed()

    def test_03_v3_bootstrap_template_and_sqlite_config_roundtrip(self) -> None:
        bootstrap_tpl = (ROOT_DIR / "config" / "server.template.toml").read_text(encoding="utf-8")
        active_lines = "\n".join(
            line for line in bootstrap_tpl.splitlines() if not line.strip().startswith("#")
        )
        self.assertIn("[web]", active_lines)
        self.assertIn("password =", active_lines)
        self.assertIn("[database]", active_lines)
        self.assertIn("sqlite_path =", active_lines)
        self.assertNotIn("[[routes]]", active_lines)
        self.assertNotIn("[mail]", active_lines)

        web_import_a = (ROOT_DIR / "config" / "server_a.toml").read_text(encoding="utf-8")
        self.assertIn('node_id = "server_a"', web_import_a)
        self.assertIn("poll_interval_secs = 180", web_import_a)
        self.assertIn("active_poll_interval_secs = 30", web_import_a)
        self.assertIn("immediate_outbound_flush = true", web_import_a)
        self.assertIn("[[routes]]", web_import_a)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "smtpp.db"
            conn = sqlite3.connect(str(db_file))
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute(
                "CREATE TABLE app_config (id INTEGER PRIMARY KEY, configured INTEGER, revision INTEGER, config_json TEXT, updated_at_ms INTEGER)"
            )
            sample_cfg = {
                "enabled": True,
                "node": {"node_id": "server_a", "peer_nodes": ["server_b"]},
                "ws": {"listen_addr": "0.0.0.0:36001", "auth_token": "tok"},
                "mail": {"driver": "dir", "psk_hex": self.psk.hex()},
                "routes": [
                    {"codename": "B_SERVER", "owner_node": "server_b", "client_ip": "localhost", "ports": [3000]}
                ],
            }
            conn.execute(
                "INSERT INTO app_config VALUES (1, 1, 1, ?, 1797000000000)",
                (json.dumps(sample_cfg),),
            )
            conn.commit()
            row = conn.execute("SELECT configured, revision, config_json FROM app_config WHERE id = 1").fetchone()
            conn.close()

            self.assertEqual(row[0], 1)
            self.assertEqual(row[1], 1)
            loaded = json.loads(row[2])
            self.assertEqual(loaded["node"]["node_id"], "server_a")
            self.assertEqual(loaded["routes"][0]["ports"], [3000])


if __name__ == "__main__":
    unittest.main(verbosity=2)
