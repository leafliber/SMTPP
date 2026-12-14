#!/usr/bin/env python3
"""
End-to-End Protocol & Stateful Client Verification Suite for SMTPP (IMBP/2.0 + EWSP/1.0).

Verifies:
1. IMBP/2.0 45MB MIME Binary Attachment format (byte-for-byte compatible with `crypto.rs`):
   - Default `max_attachment_bytes = 45 MiB (47,185,920 bytes)`
   - RFC 5322 `multipart/mixed` email parsed via Python stdlib `email.message_from_bytes`
   - `SM2\\0` + 12B Nonce + ChaCha20-Poly1305([4B BE ManifestLen][Manifest JSON][Raw Binary Blob])
   - Zero double-Base64 overhead proof (~1.35x total `.eml` ratio on 1 MiB binary image vs ~1.79x)
   - Blinded Subject HMAC routing tag + AAD binding + attachment size bomb protection
2. EWSP/1.0 + IMBP/2.0 live socket multi-client workflow using `smtpp_client.py`:
   - `SmtppClient.send_file()` automatic image MIME & filename preservation (`image/png; name=...`)
   - Multi-sender coalescing into a single MIME attachment draft
   - Oversized file automatic splitting across multiple `<= max_attachment_bytes` attachments & reassembly
   - Offline client buffering, reconnect delivery, `DELIVER_ACK`, and `QUEUED -> APPENDED -> PEER_ACKED -> DELIVERED`
"""

from __future__ import annotations

import asyncio
import base64
import email
import email.utils
import hashlib
import hmac
import ipaddress
import json
import os
import socket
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
    InboundMessage,
    SmtppAuthError,
    SmtppClient,
    StatusEvent,
    WS_GUID,
    _fast_xor_mask,
)

WIRE_MAGIC_V2 = b"SM2\x00"
WIRE_FIXED_OVERHEAD = 36  # 4 magic + 12 nonce + 4 manifest_len + 16 poly1305 tag
DEFAULT_MAX_ATTACHMENT_BYTES = 45 * 1024 * 1024  # 45 MiB = 47,185,920 bytes
SUBJECT_PREFIX = "Draft-Memo-"


# ============================================================================
# Byte-for-byte Reference Implementation of IMBP/2.0 MIME Attachment Crypto
# ============================================================================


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
            f"Content-Transfer-Encoding: 7bit\r\n"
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
        if not msg.is_multipart():
            raise ValueError("Expected multipart/mixed MIME draft")

        wire: Optional[bytes] = None
        for part in msg.walk():
            cdisp = (part.get("Content-Disposition") or "").lower()
            ctype = (part.get_content_type() or "").lower()
            if "attachment" in cdisp or ctype == "application/octet-stream":
                wire = part.get_payload(decode=True)
                break

        if wire is None:
            raise ValueError("No binary attachment part found in MIME draft")
        if len(wire) > max_attachment_bytes + 65536:
            raise ValueError(f"Attachment size {len(wire)} exceeds limit {max_attachment_bytes}")
        if len(wire) < WIRE_FIXED_OVERHEAD or wire[:4] != WIRE_MAGIC_V2:
            raise ValueError("Invalid IMBP/2.0 SM2\\0 attachment header")

        nonce = wire[4:16]
        ciphertext = wire[16:]
        plaintext = ChaCha20Poly1305(self.enc_key).decrypt(nonce, ciphertext, token.encode("ascii"))

        manifest_len = struct.unpack("!I", plaintext[:4])[0]
        manifest_end = 4 + manifest_len
        if manifest_end > len(plaintext):
            raise ValueError("Corrupted manifest_len in SM2\\0 container")

        manifest = json.loads(plaintext[4:manifest_end].decode("utf-8"))
        raw_blob = plaintext[manifest_end:]
        return manifest, raw_blob


# ============================================================================
# Reference EWSP/1.0 + IMBP/2.0 Node Harness for Live Socket Testing
# ============================================================================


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


class ReferenceSmtppV2Node:
    def __init__(
        self,
        node_id: str,
        peer_node: str,
        auth_token: str,
        routes: List[Dict[str, Any]],
        drafts_dir: Path,
        crypto: ImbpV2CryptoRef,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        max_fragment_bytes: Optional[int] = None,
    ) -> None:
        self.node_id = node_id
        self.peer_node = peer_node
        self.auth_token = auth_token
        self.routes = {r["codename"]: r for r in routes}
        self.drafts_dir = drafts_dir
        self.crypto = crypto
        self.max_attachment_bytes = max_attachment_bytes
        safe_budget = max(1024, max_attachment_bytes - 2048)
        self.effective_max_frag = min(max_fragment_bytes or safe_budget, safe_budget)

        self.sessions: Dict[str, _MiniWsServerConn] = {}
        self.delivery_queues: Dict[str, List[Dict[str, Any]]] = {}
        self.origins: Dict[str, Tuple[str, Optional[str], str]] = {}
        self.outbox_items: List[Dict[str, Any]] = []
        self.outbox_acks: List[Dict[str, str]] = []
        self.in_flight: Dict[str, List[str]] = {}
        self.reassembly: Dict[str, Dict[int, bytes]] = {}
        self.last_seen_uid = 0
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_tcp, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def sync_drafts_once(self) -> List[int]:
        """Polls unseen Draft attachments and flushes coalesced `<= max_attachment_bytes` attachments.
        Returns a list of binary attachment sizes written during this sync cycle.
        """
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
            for ack in manifest.get("acks", []):
                for mid in self.in_flight.pop(ack["bundle_id"], []):
                    await self._notify_origin(mid, "PEER_ACKED", f"Acked by {manifest['src_node']}")

            for frame in manifest.get("frames", []):
                if frame["kind"] == "DATA":
                    off = frame["payload_offset"]
                    ln = frame["payload_len"]
                    await self._ingest_data(manifest["src_node"], frame, raw_blob[off : off + ln])
                elif frame["kind"] == "RECEIPT":
                    await self._notify_origin(frame["msg_id"], frame["status"], frame["detail"])

        written_sizes: List[int] = []
        while self.outbox_items or self.outbox_acks:
            acks = self.outbox_acks[:]
            self.outbox_acks.clear()
            manifest_frames: List[Dict[str, Any]] = []
            blob = bytearray()
            est_wire = WIRE_FIXED_OVERHEAD + 256 + len(acks) * 64
            data_mids_set = set()

            while self.outbox_items:
                front = self.outbox_items[0]
                if front["kind"] == "DATA":
                    cost = 280 + len(front["content_type"]) + len(front["payload"])
                else:
                    cost = 240 + len(front["detail"])

                if manifest_frames and est_wire + cost > self.max_attachment_bytes:
                    break

                item = self.outbox_items.pop(0)
                est_wire += cost
                if item["kind"] == "DATA":
                    off = len(blob)
                    raw_chunk: bytes = item["payload"]
                    blob.extend(raw_chunk)
                    data_mids_set.add(item["msg_id"])
                    manifest_frames.append(
                        {
                            "kind": "DATA",
                            "msg_id": item["msg_id"],
                            "src_codename": item["src_codename"],
                            "dst_codename": item["dst_codename"],
                            "frag_idx": item["frag_idx"],
                            "frag_total": item["frag_total"],
                            "content_type": item["content_type"],
                            "payload_offset": off,
                            "payload_len": len(raw_chunk),
                            "sent_at_ms": item["sent_at_ms"],
                        }
                    )
                else:
                    manifest_frames.append(item)

            bundle_id = str(uuid.uuid4())
            manifest = {
                "v": 2,
                "bundle_id": bundle_id,
                "src_node": self.node_id,
                "dst_node": self.peer_node,
                "created_at_ms": int(time.time() * 1000),
                "ttl_secs": 86400,
                "acks": acks,
                "frames": manifest_frames,
            }
            _, att_len, eml_text = self.crypto.encrypt_bundle_to_eml(manifest, bytes(blob))
            existing_uids = [int(p.stem) for p in self.drafts_dir.glob("*.eml")]
            next_uid = max([self.last_seen_uid] + existing_uids) + 1
            (self.drafts_dir / f"{next_uid:010d}.eml").write_bytes(eml_text.encode("utf-8"))
            written_sizes.append(att_len)

            data_mids = sorted(data_mids_set)
            if manifest_frames:
                self.in_flight[bundle_id] = data_mids
            for mid in data_mids:
                await self._notify_origin(mid, "APPENDED", f"Written MIME attachment {att_len}B")

        return written_sizes

    async def _ingest_data(self, src_node: str, meta: Dict[str, Any], chunk: bytes) -> None:
        mid = meta["msg_id"]
        total = meta["frag_total"]
        if total > 1:
            buf = self.reassembly.setdefault(mid, {})
            buf[meta["frag_idx"]] = chunk
            if len(buf) < total:
                return
            full_bytes = b"".join(buf[i] for i in range(total))
            del self.reassembly[mid]
        else:
            full_bytes = chunk

        item = {
            "msg_id": mid,
            "src_codename": meta["src_codename"],
            "src_node": src_node,
            "dst_codename": meta["dst_codename"],
            "content_type": meta["content_type"],
            "payload": full_bytes,
            "sent_at_ms": meta["sent_at_ms"],
        }
        self.delivery_queues.setdefault(meta["dst_codename"], []).append(item)
        ws = self.sessions.get(meta["dst_codename"])
        if ws is not None:
            await ws.send_json(
                {
                    "type": "DELIVER",
                    "msg_id": mid,
                    "src_codename": item["src_codename"],
                    "dst_codename": item["dst_codename"],
                    "content_type": item["content_type"],
                    "payload_b64": base64.b64encode(item["payload"]).decode("ascii"),
                    "sent_at_ms": item["sent_at_ms"],
                    "delivered_at_ms": int(time.time() * 1000),
                }
            )

    async def _notify_origin(self, mid: str, status: str, detail: str) -> None:
        orig = self.origins.get(mid)
        if not orig:
            return
        src_code, req_id, dst_code = orig
        ws = self.sessions.get(src_code)
        if ws is not None:
            await ws.send_json(
                {
                    "type": "STATUS",
                    "msg_id": mid,
                    "client_req_id": req_id,
                    "dst_codename": dst_code,
                    "status": status,
                    "detail": detail,
                    "ts_ms": int(time.time() * 1000),
                }
            )

    @staticmethod
    def _matches_host(spec: str, peer_ip: str, local_ip: str) -> bool:
        p = ipaddress.ip_address(peer_ip)
        loc = ipaddress.ip_address(local_ip)
        if isinstance(p, ipaddress.IPv6Address) and p.ipv4_mapped:
            p = p.ipv4_mapped
        if isinstance(loc, ipaddress.IPv6Address) and loc.ipv4_mapped:
            loc = loc.ipv4_mapped
        if spec.strip().lower() == "localhost":
            return p.is_loopback or (not loc.is_unspecified and p == loc)
        exp = ipaddress.ip_address(spec.strip())
        return p == exp

    @staticmethod
    def _matches_port(allowed_ports: Optional[List[int]], peer_port: int) -> bool:
        if allowed_ports is None:
            return True
        return peer_port in allowed_ports

    async def _handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer_info = writer.get_extra_info("peername")
        local_info = writer.get_extra_info("sockname")
        peer_ip, peer_port = peer_info[0], int(peer_info[1])
        local_ip = local_info[0] if local_info else "127.0.0.1"

        # Layer-1 pre-handshake TCP firewall guard
        permitted = any(
            r["owner_node"] == self.node_id
            and self._matches_host(r["client_ip"], peer_ip, local_ip)
            and self._matches_port(r.get("ports"), peer_port)
            for r in self.routes.values()
        )
        if not permitted:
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
        if not auth or auth.get("type") != "AUTH":
            await conn.send_json({"type": "AUTH_ERR", "reason": "Expected AUTH"})
            writer.close()
            return
        if auth.get("token") != self.auth_token:
            await conn.send_json({"type": "AUTH_ERR", "reason": "Invalid token"})
            writer.close()
            return

        code = auth.get("codename")
        route = self.routes.get(code or "")
        if not route or route["owner_node"] != self.node_id:
            await conn.send_json({"type": "AUTH_ERR", "reason": "Unauthorized codename/node"})
            writer.close()
            return
        if not self._matches_host(route["client_ip"], peer_ip, local_ip):
            await conn.send_json({"type": "AUTH_ERR", "reason": f"IP mismatch for {code}"})
            writer.close()
            return
        if not self._matches_port(route.get("ports"), peer_port):
            await conn.send_json({"type": "AUTH_ERR", "reason": f"Port {peer_port} not allowed for {code}"})
            writer.close()
            return

        assert code is not None
        self.sessions[code] = conn
        pending = self.delivery_queues.get(code, [])
        dests = [
            {
                "codename": r["codename"],
                "local": r["owner_node"] == self.node_id,
                "description": r.get("description", ""),
            }
            for r in self.routes.values()
            if r["codename"] != code
        ]
        await conn.send_json(
            {
                "type": "AUTH_OK",
                "codename": code,
                "node_id": self.node_id,
                "poll_interval_secs": 60,
                "pending_offline_count": len(pending),
                "destinations": dests,
            }
        )
        for item in list(pending):
            await conn.send_json(
                {
                    "type": "DELIVER",
                    "msg_id": item["msg_id"],
                    "src_codename": item["src_codename"],
                    "dst_codename": item["dst_codename"],
                    "content_type": item["content_type"],
                    "payload_b64": base64.b64encode(item["payload"]).decode("ascii"),
                    "sent_at_ms": item["sent_at_ms"],
                    "delivered_at_ms": int(time.time() * 1000),
                }
            )

        try:
            while True:
                frame = await conn.recv_json()
                if frame is None:
                    break
                ftype = frame.get("type")
                if ftype == "SEND":
                    mid = str(uuid.uuid4())
                    dst = frame["dst_codename"]
                    if dst not in self.routes:
                        await conn.send_json(
                            {
                                "type": "STATUS",
                                "msg_id": mid,
                                "client_req_id": frame.get("client_req_id"),
                                "dst_codename": dst,
                                "status": "FAILED",
                                "detail": "Unknown destination codename",
                                "ts_ms": int(time.time() * 1000),
                            }
                        )
                        continue
                    raw = base64.b64decode(frame["payload_b64"])
                    chunks = [
                        raw[i : i + self.effective_max_frag]
                        for i in range(0, max(1, len(raw)), self.effective_max_frag)
                    ]
                    self.origins[mid] = (code, frame.get("client_req_id"), dst)
                    for idx, ch in enumerate(chunks):
                        self.outbox_items.append(
                            {
                                "kind": "DATA",
                                "msg_id": mid,
                                "src_codename": code,
                                "dst_codename": dst,
                                "frag_idx": idx,
                                "frag_total": len(chunks),
                                "content_type": frame.get("content_type", "text/plain"),
                                "payload": ch,
                                "sent_at_ms": int(time.time() * 1000),
                            }
                        )
                    await self._notify_origin(mid, "QUEUED", "Queued for MIME attachment sync")
                elif ftype == "DELIVER_ACK":
                    ack_mid = frame["msg_id"]
                    q = self.delivery_queues.get(code, [])
                    for i, it in enumerate(q):
                        if it["msg_id"] == ack_mid:
                            removed = q.pop(i)
                            self.outbox_items.append(
                                {
                                    "kind": "RECEIPT",
                                    "msg_id": ack_mid,
                                    "src_codename": removed["src_codename"],
                                    "dst_codename": code,
                                    "status": "DELIVERED",
                                    "detail": f"Confirmed by {code}",
                                    "ts_ms": int(time.time() * 1000),
                                }
                            )
                            break
                elif ftype == "ROUTES":
                    await conn.send_json({"type": "ROUTES_RESP", "destinations": dests})
                elif ftype == "PING":
                    await conn.send_json(
                        {"type": "PONG", "ts_ms": frame.get("ts_ms") or int(time.time() * 1000)}
                    )
        finally:
            if self.sessions.get(code) is conn:
                del self.sessions[code]
            writer.close()


# ============================================================================
# Automated Test Cases
# ============================================================================


class SmtppImbpV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.psk = bytes.fromhex(
            "8f4b2e91c7a053d61e84b9207c3f5a1d6e9b0c42781a3f5d90c2e4b6a81d3f57"
        )
        self.crypto = ImbpV2CryptoRef(self.psk)

    def test_01_imbp_v2_mime_attachment_and_zero_double_base64(self) -> None:
        self.assertEqual(DEFAULT_MAX_ATTACHMENT_BYTES, 47_185_920)  # 45 MiB exact

        # Simulate a 1 MiB PNG image binary payload
        raw_image = b"\x89PNG\r\n\x1a\n" + os.urandom(1024 * 1024 - 8)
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
                    "kind": "DATA",
                    "msg_id": str(uuid.uuid4()),
                    "src_codename": "ALPHA_SENSOR",
                    "dst_codename": "BRAVO_CORE",
                    "frag_idx": 0,
                    "frag_total": 1,
                    "content_type": "image/png; name=architecture.png",
                    "payload_offset": 0,
                    "payload_len": len(raw_image),
                    "sent_at_ms": 1796979985000,
                }
            ],
        }
        token, att_len, eml = self.crypto.encrypt_bundle_to_eml(manifest, raw_image)
        eml_bytes = eml.encode("utf-8")

        # 1. Verify binary attachment size has < 512 bytes overhead on a 1 MiB file!
        self.assertLess(att_len - len(raw_image), 512)

        # 2. Verify total RFC 5322 `.eml` size is ~1.35x (single Base64), NOT 1.78x double-Base64!
        ratio = len(eml_bytes) / len(raw_image)
        self.assertLess(ratio, 1.38)

        # 3. Verify standard RFC 5322 MIME attachment headers
        parsed_mime = email.message_from_bytes(eml_bytes)
        self.assertTrue(parsed_mime.is_multipart())
        self.assertEqual(parsed_mime.get_content_type(), "multipart/mixed")

        # 4. Blinded Subject routing check
        subj_val = parsed_mime["Subject"]
        self.assertEqual(self.crypto.match_subject(subj_val, "server_b"), token)
        self.assertIsNone(self.crypto.match_subject(subj_val, "server_a"))
        self.assertIsNone(self.crypto.match_subject("Draft: Q4 Budget Plan", "server_b"))

        # 5. Decrypt & verify bit-for-bit raw image recovery
        dec_manifest, dec_blob = self.crypto.decrypt_bundle_from_eml(token, eml_bytes)
        self.assertEqual(dec_manifest["bundle_id"], manifest["bundle_id"])
        self.assertEqual(dec_blob, raw_image)

        # 6. Verify max_attachment_bytes limit guard rejects oversized attachments
        with self.assertRaises(ValueError):
            self.crypto.decrypt_bundle_from_eml(token, eml_bytes, max_attachment_bytes=256 * 1024)

    def test_02_e2e_image_file_coalescing_attachment_splitting_and_offline_queue(self) -> None:
        asyncio.run(self._async_e2e_flow())

    async def _async_e2e_flow(self) -> None:
        # Reserve an available ephemeral TCP port to test strict `ports = [whitelisted_port]` enforcement
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", 0))
            whitelisted_port = probe.getsockname()[1]

        routes: List[Dict[str, Any]] = [
            # "localhost" WITH explicit port whitelist (`ports` configured)
            {
                "codename": "ALPHA_OPS",
                "owner_node": "server_a",
                "client_ip": "localhost",
                "ports": [whitelisted_port],
            },
            # "localhost" WITHOUT `ports` field ("不写该字段表明不进行配置" -> any port allowed)
            {"codename": "ALPHA_SENSOR", "owner_node": "server_a", "client_ip": "localhost"},
            {"codename": "BRAVO_CORE", "owner_node": "server_b", "client_ip": "localhost"},
            {"codename": "BRAVO_AUDIT", "owner_node": "server_b", "client_ip": "127.0.0.1"},
            {"codename": "ALPHA_STRICT_IP", "owner_node": "server_a", "client_ip": "10.99.99.99"},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            drafts_dir = tmp_path / "drafts"
            drafts_dir.mkdir()

            # Create a real temporary PNG file to test `SmtppClient.send_file()`
            sample_png = tmp_path / "satellite_capture.png"
            png_bytes = b"\x89PNG\r\n\x1a\n" + os.urandom(24_000)
            sample_png.write_bytes(png_bytes)

            # Create an oversized binary archive exceeding the test attachment cap (e.g., 140 KB > 64 KB cap)
            oversized_bin = os.urandom(140_000)

            human_draft = drafts_dir / "0000000001.eml"
            human_draft.write_text(
                "Subject: Personal Shopping List\r\n\r\nMilk, Eggs, Coffee\r\n",
                encoding="utf-8",
            )

            # Configure 64 KiB attachment cap in test harness to exercise multi-attachment splitting
            test_att_cap = 64 * 1024
            server_a = ReferenceSmtppV2Node(
                node_id="server_a",
                peer_node="server_b",
                auth_token="tok-a",
                routes=routes,
                drafts_dir=drafts_dir,
                crypto=self.crypto,
                max_attachment_bytes=test_att_cap,
            )
            server_b = ReferenceSmtppV2Node(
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
            url_b = f"ws://127.0.0.1:{server_b.port}"

            try:
                # 1. Verify AUTH rejections (bad token, IP mismatch, and unlisted port for ALPHA_OPS!)
                with self.assertRaises(SmtppAuthError):
                    await SmtppClient(
                        url_a,
                        token="wrong",
                        codename="ALPHA_OPS",
                        local_port=whitelisted_port,
                        auto_reconnect=False,
                    ).start()
                with self.assertRaises(SmtppAuthError):
                    await SmtppClient(
                        url_a, token="tok-a", codename="ALPHA_STRICT_IP", auto_reconnect=False
                    ).start()
                # ALPHA_OPS requires `ports = [whitelisted_port]`; connecting from an unlisted port MUST fail!
                with self.assertRaises(SmtppAuthError):
                    await SmtppClient(
                        url_a, token="tok-a", codename="ALPHA_OPS", auto_reconnect=False
                    ).start()

                # 2. Connect active clients:
                #    - ALPHA_OPS binds `local_port=whitelisted_port` on "localhost" -> succeeds!
                #    - ALPHA_SENSOR omits `ports` in route -> connects from any port on "localhost"!
                alpha_ops = SmtppClient(
                    url_a, token="tok-a", codename="ALPHA_OPS", local_port=whitelisted_port
                )
                alpha_sensor = SmtppClient(url_a, token="tok-a", codename="ALPHA_SENSOR")
                bravo_core = SmtppClient(url_b, token="tok-b", codename="BRAVO_CORE")
                await asyncio.gather(alpha_ops.start(), alpha_sensor.start(), bravo_core.start())

                # 3. Phase A: Coalesce text + PNG image (`24 KB + text < 64 KiB` -> 1 single attachment!)
                t_txt = await alpha_ops.send_text("BRAVO_CORE", "Image metadata header")
                t_png = await alpha_sensor.send_file("BRAVO_CORE", sample_png)
                t_off = await alpha_ops.send_text("BRAVO_AUDIT", "Offline audit log")

                await asyncio.gather(
                    t_txt.wait_for_stage("QUEUED", timeout=2.0),
                    t_png.wait_for_stage("QUEUED", timeout=2.0),
                    t_off.wait_for_stage("QUEUED", timeout=2.0),
                )

                att_sizes_1 = await server_a.sync_drafts_once()
                self.assertEqual(len(att_sizes_1), 1)  # All 3 coalesced into 1 MIME attachment!
                self.assertLessEqual(att_sizes_1[0], test_att_cap)

                await server_b.sync_drafts_once()

                rx_a = await bravo_core.recv_message(timeout=2.0)
                rx_b = await bravo_core.recv_message(timeout=2.0)
                by_src = {rx_a.src_codename: rx_a, rx_b.src_codename: rx_b}

                self.assertEqual(by_src["ALPHA_OPS"].text(), "Image metadata header")
                self.assertEqual(by_src["ALPHA_SENSOR"].payload, png_bytes)
                self.assertEqual(by_src["ALPHA_SENSOR"].filename(), "satellite_capture.png")
                self.assertIn("image/png", by_src["ALPHA_SENSOR"].content_type)

                # 4. Phase B: Send oversized file (140 KB > 64 KiB cap) -> splits into 3 attachments <= 64 KiB!
                t_big = await alpha_sensor.send_bytes(
                    "BRAVO_CORE",
                    oversized_bin,
                    content_type="application/octet-stream; name=big_archive.tar.zst",
                )
                await t_big.wait_for_stage("QUEUED", timeout=2.0)

                att_sizes_2 = await server_a.sync_drafts_once()
                self.assertEqual(len(att_sizes_2), 3)
                for sz in att_sizes_2:
                    self.assertLessEqual(sz, test_att_cap)

                await server_b.sync_drafts_once()
                rx_big = await bravo_core.recv_message(timeout=2.0)
                self.assertEqual(rx_big.payload, oversized_bin)
                self.assertEqual(rx_big.filename(), "big_archive.tar.zst")

                # 5. Bring offline BRAVO_AUDIT online -> drains offline queue & triggers DELIVERED receipts
                bravo_audit = SmtppClient(url_b, token="tok-b", codename="BRAVO_AUDIT")
                await bravo_audit.start()
                rx_off = await bravo_audit.recv_message(timeout=2.0)
                self.assertEqual(rx_off.text(), "Offline audit log")
                await asyncio.sleep(0.05)

                await server_b.sync_drafts_once()
                await server_a.sync_drafts_once()

                await asyncio.gather(
                    t_txt.wait_for_stage("DELIVERED", timeout=2.0),
                    t_png.wait_for_stage("DELIVERED", timeout=2.0),
                    t_big.wait_for_stage("DELIVERED", timeout=2.0),
                    t_off.wait_for_stage("DELIVERED", timeout=2.0),
                )

                # Human draft untouched
                self.assertTrue(human_draft.exists())

                await asyncio.gather(
                    alpha_ops.close(),
                    alpha_sensor.close(),
                    bravo_core.close(),
                    bravo_audit.close(),
                )
            finally:
                await server_a.stop()
                await server_b.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
