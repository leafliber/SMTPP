#!/usr/bin/env python3
"""
Slow Mail Transport Proxy Protocol (SMTPP) - Python Stateful Client SDK & CLI
Implements External WebSocket Protocol (EWSP/1.0) over WSS/WS.

Features:
- Zero external dependency required: uses `websockets` if installed, otherwise falls back
  automatically to a built-in RFC 6455 `asyncio` + `ssl` WebSocket client transport.
- Stateful authentication (`AUTH` with Token + optional Codename / automatic IP binding).
- Asynchronous slow-link lifecycle tracking (`QUEUED` -> `APPENDED` -> `PEER_ACKED` -> `DELIVERED`).
- Automatic `DELIVER_ACK` confirmation, background `PING`/`PONG` keepalive, and auto-reconnect.
- CLI modes: `interactive`, `send`, and `listen`.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import mimetypes
import os
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

try:
    import websockets  # type: ignore

    HAS_WEBSOCKETS_LIB = True
except ImportError:
    HAS_WEBSOCKETS_LIB = False

PROTOCOL_VERSION = 1
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_WS_FRAME_BYTES = 128 * 1024 * 1024  # 128 MiB WebSocket frame budget for 45 MiB+ files


def _fast_xor_mask(data: bytes, mask4: bytes) -> bytes:
    """Applies RFC 6455 4-byte XOR masking at C speed even on 45 MiB+ payloads."""
    n = len(data)
    if n == 0:
        return b""
    full_mask = (mask4 * ((n // 4) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(full_mask, "big")).to_bytes(n, "big")


async def _connect_bound_socket(
    host: str, port: int, local_port: int, timeout: float
) -> socket.socket:
    """Creates a TCP socket bound to `local_port` (with SO_REUSEADDR) and connects to `(host, port)`."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    last_err: Optional[Exception] = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            bind_addr = ("::", local_port, 0, 0) if family == socket.AF_INET6 else ("0.0.0.0", local_port)
            sock.bind(bind_addr)
            await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=timeout)
            return sock
        except Exception as exc:
            last_err = exc
            sock.close()
    raise last_err or OSError(f"Failed to connect to {host}:{port} from local port {local_port}")

STAGE_ORDER: Dict[str, int] = {
    "QUEUED": 1,
    "QUEUED_OFFLINE": 2,
    "APPENDED": 2,
    "PEER_ACKED": 3,
    "DELIVERED": 4,
    "FAILED": 99,
}

logger = logging.getLogger("smtpp.client")


# ============================================================================
# Built-in Standard-Library RFC 6455 Asyncio WebSocket Transport (ws:// & wss://)
# ============================================================================


class WsClosedError(Exception):
    """Raised when the underlying WebSocket connection is closed."""


class SmtppAuthError(PermissionError):
    """Raised when the SMTPP server rejects AUTH (invalid token, codename, or source IP)."""


class StdlibAsyncWebSocket:
    """Minimal, compliant RFC 6455 client transport built purely on `asyncio` and `ssl`."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._write_lock = asyncio.Lock()
        self._closed = False

    @classmethod
    async def connect(
        cls,
        url: str,
        ssl_context: Optional[ssl.SSLContext] = None,
        connect_timeout: float = 10.0,
        local_port: Optional[int] = None,
    ) -> "StdlibAsyncWebSocket":
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("ws", "wss"):
            raise ValueError(f"Unsupported WebSocket URL scheme: {parsed.scheme!r}")

        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        resource = parsed.path or "/"
        if parsed.query:
            resource = f"{resource}?{parsed.query}"

        use_ssl: Any = None
        if parsed.scheme == "wss":
            use_ssl = ssl_context or ssl.create_default_context()

        if local_port is not None:
            sock = await _connect_bound_socket(host, port, local_port, connect_timeout)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    sock=sock,
                    ssl=use_ssl,
                    server_hostname=host if use_ssl else None,
                ),
                timeout=connect_timeout,
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=host,
                    port=port,
                    ssl=use_ssl,
                    server_hostname=host if use_ssl else None,
                ),
                timeout=connect_timeout,
            )

        raw_key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = f"{host}:{port}" if parsed.port else host
        handshake_req = (
            f"GET {resource} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {raw_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        )
        writer.write(handshake_req.encode("ascii"))
        await writer.drain()

        status_line_bytes = await asyncio.wait_for(reader.readline(), timeout=connect_timeout)
        if not status_line_bytes:
            writer.close()
            raise WsClosedError("Server closed connection during WebSocket HTTP handshake")

        status_line = status_line_bytes.decode("latin1").strip()
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or parts[1] != "101":
            writer.close()
            raise ConnectionError(f"WebSocket upgrade rejected: {status_line}")

        headers: Dict[str, str] = {}
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=connect_timeout)
            if not line or line in (b"\r\n", b"\n"):
                break
            decoded = line.decode("latin1").strip()
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        expected_accept = base64.b64encode(
            hashlib.sha1((raw_key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if headers.get("sec-websocket-accept") != expected_accept:
            writer.close()
            raise ConnectionError("Invalid Sec-WebSocket-Accept header from server")

        return cls(reader, writer)

    async def send_text(self, text: str) -> None:
        await self._send_frame(opcode=0x1, payload=text.encode("utf-8"))

    async def recv_text(self) -> str:
        fragments: List[bytes] = []
        while True:
            fin, opcode, payload = await self._read_frame()
            if opcode == 0x8:  # CLOSE
                self._closed = True
                await self.close()
                raise WsClosedError("WebSocket closed by remote server")
            if opcode == 0x9:  # PING -> reply PONG
                await self._send_frame(opcode=0xA, payload=payload)
                continue
            if opcode == 0xA:  # PONG
                continue
            if opcode in (0x1, 0x0):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")
            else:
                raise ValueError(f"Unexpected WebSocket frame opcode: {opcode}")

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                await self._send_frame(opcode=0x8, payload=b"")
            except Exception:
                pass
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed and opcode != 0x8:
            raise WsClosedError("Cannot send on closed WebSocket")

        # RFC 6455 Section 5.3: Client-to-server frames MUST be masked
        mask_key = os.urandom(4)
        first_byte = 0x80 | (opcode & 0x0F)
        length = len(payload)

        header = bytearray([first_byte])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))

        header.extend(mask_key)
        masked_payload = _fast_xor_mask(payload, mask_key)

        async with self._write_lock:
            self._writer.write(bytes(header) + masked_payload)
            await self._writer.drain()

    async def _read_frame(self) -> Tuple[bool, int, bytes]:
        try:
            head = await self._reader.readexactly(2)
        except asyncio.IncompleteReadError as exc:
            self._closed = True
            raise WsClosedError("EOF while reading WebSocket frame") from exc

        fin = bool(head[0] & 0x80)
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F

        if length == 126:
            ext = await self._reader.readexactly(2)
            length = struct.unpack("!H", ext)[0]
        elif length == 127:
            ext = await self._reader.readexactly(8)
            length = struct.unpack("!Q", ext)[0]

        mask_key = await self._reader.readexactly(4) if masked else b""
        payload = await self._reader.readexactly(length) if length > 0 else b""
        if masked and payload:
            payload = _fast_xor_mask(payload, mask_key)

        return fin, opcode, payload


class _TransportAdapter:
    """Unifies optional `websockets` library and built-in `StdlibAsyncWebSocket`."""

    def __init__(self, impl: Any, is_stdlib: bool) -> None:
        self._impl = impl
        self._is_stdlib = is_stdlib

    @classmethod
    async def connect(
        cls,
        url: str,
        ssl_context: Optional[ssl.SSLContext] = None,
        force_stdlib: bool = False,
        local_port: Optional[int] = None,
    ) -> "_TransportAdapter":
        if HAS_WEBSOCKETS_LIB and not force_stdlib and local_port is None:
            kwargs: Dict[str, Any] = {"max_size": MAX_WS_FRAME_BYTES}
            if url.startswith("wss://"):
                kwargs["ssl"] = ssl_context or ssl.create_default_context()
            ws = await websockets.connect(url, **kwargs)
            return cls(ws, is_stdlib=False)

        ws_std = await StdlibAsyncWebSocket.connect(
            url, ssl_context=ssl_context, local_port=local_port
        )
        return cls(ws_std, is_stdlib=True)

    async def send_json(self, obj: Dict[str, Any]) -> None:
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        if self._is_stdlib:
            await self._impl.send_text(raw)
        else:
            await self._impl.send(raw)

    async def recv_json(self) -> Dict[str, Any]:
        if self._is_stdlib:
            raw = await self._impl.recv_text()
        else:
            try:
                msg = await self._impl.recv()
            except Exception as exc:
                raise WsClosedError(str(exc)) from exc
            raw = msg.decode("utf-8") if isinstance(msg, (bytes, bytearray)) else msg
        return json.loads(raw)

    async def close(self) -> None:
        await self._impl.close()


# ============================================================================
# Data Models & Outbound Lifecycle Handle
# ============================================================================


@dataclass
class InboundMessage:
    msg_id: str
    src_codename: str
    dst_codename: str
    content_type: str
    payload: bytes
    sent_at_ms: int
    delivered_at_ms: int

    def text(self, encoding: str = "utf-8") -> str:
        return self.payload.decode(encoding, errors="replace")

    def filename(self) -> Optional[str]:
        """Extracts sanitized original filename from `content_type` parameter `name=...`."""
        for part in self.content_type.split(";")[1:]:
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip().lower() in ("name", "filename"):
                    clean = Path(v.strip().strip("\"'")).name
                    if clean:
                        return clean
        return None


@dataclass
class StatusEvent:
    msg_id: str
    client_req_id: Optional[str]
    dst_codename: str
    status: str
    detail: str
    ts_ms: int


@dataclass
class OutboundTracker:
    client_req_id: str
    dst_codename: str
    msg_id: Optional[str] = None
    latest_status: str = "SENDING"
    latest_detail: str = ""
    history: List[StatusEvent] = field(default_factory=list)
    _cond: asyncio.Condition = field(default_factory=asyncio.Condition)

    async def record_event(self, ev: StatusEvent) -> None:
        async with self._cond:
            self.msg_id = ev.msg_id
            self.latest_status = ev.status
            self.latest_detail = ev.detail
            self.history.append(ev)
            self._cond.notify_all()

    async def wait_for_stage(self, target_stage: str, timeout: Optional[float] = None) -> StatusEvent:
        """
        Waits asynchronously until the message reaches at least `target_stage`
        (`QUEUED`, `APPENDED`, `PEER_ACKED`, or `DELIVERED`), or raises RuntimeError on `FAILED`.
        """
        target_rank = STAGE_ORDER[target_stage.upper()]

        async def _wait() -> StatusEvent:
            async with self._cond:
                while True:
                    if self.latest_status == "FAILED":
                        raise RuntimeError(f"Message delivery failed: {self.latest_detail}")
                    curr_rank = STAGE_ORDER.get(self.latest_status, 0)
                    if curr_rank >= target_rank and self.history:
                        return self.history[-1]
                    await self._cond.wait()

        return await asyncio.wait_for(_wait(), timeout=timeout)


MessageCallback = Callable[[InboundMessage], Awaitable[None]]
StatusCallback = Callable[[StatusEvent], Awaitable[None]]


# ============================================================================
# Stateful SMTPP Client SDK
# ============================================================================


class SmtppClient:
    """
    Stateful External WebSocket Protocol (EWSP/1.0) client for SMTPP.
    """

    def __init__(
        self,
        url: str,
        token: str,
        codename: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        heartbeat_secs: float = 25.0,
        auto_reconnect: bool = True,
        on_message: Optional[MessageCallback] = None,
        on_status: Optional[StatusCallback] = None,
        force_stdlib_ws: bool = False,
        local_port: Optional[int] = None,
    ) -> None:
        self.url = url
        self.token = token
        self.requested_codename = codename
        self.ssl_context = ssl_context
        self.heartbeat_secs = heartbeat_secs
        self.auto_reconnect = auto_reconnect
        self.on_message = on_message
        self.on_status = on_status
        self.force_stdlib_ws = force_stdlib_ws
        self.local_port = local_port

        self.bound_codename: Optional[str] = None
        self.node_id: Optional[str] = None
        self.poll_interval_secs: int = 60
        self.destinations: List[Dict[str, Any]] = []

        self._ws: Optional[_TransportAdapter] = None
        self._connected_event = asyncio.Event()
        self._closing = False
        self._bg_tasks: List[asyncio.Task[Any]] = []
        self._inbox: "asyncio.Queue[InboundMessage]" = asyncio.Queue()
        self._trackers_by_req: Dict[str, OutboundTracker] = {}
        self._trackers_by_msg: Dict[str, OutboundTracker] = {}
        self._routes_waiters: List[asyncio.Future[List[Dict[str, Any]]]] = []

    async def start(self) -> None:
        """Connects, authenticates, and spawns background reader + keepalive loops."""
        self._closing = False
        await self._connect_and_auth_once()
        self._bg_tasks = [
            asyncio.create_task(self._session_supervisor_loop()),
            asyncio.create_task(self._heartbeat_loop()),
        ]

    async def close(self) -> None:
        """Gracefully closes the WebSocket session and stops background tasks."""
        self._closing = True
        self._connected_event.clear()
        if self._ws is not None:
            await self._ws.close()
            self._ws = None
        for task in self._bg_tasks:
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()

    async def send_bytes(
        self,
        dst_codename: str,
        payload: bytes,
        content_type: str = "application/octet-stream",
    ) -> OutboundTracker:
        await self._connected_event.wait()
        assert self._ws is not None

        req_id = f"req-{uuid.uuid4().hex[:12]}"
        tracker = OutboundTracker(client_req_id=req_id, dst_codename=dst_codename)
        self._trackers_by_req[req_id] = tracker

        frame = {
            "type": "SEND",
            "client_req_id": req_id,
            "dst_codename": dst_codename,
            "content_type": content_type,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
        }
        await self._ws.send_json(frame)
        return tracker

    async def send_text(self, dst_codename: str, text: str) -> OutboundTracker:
        return await self.send_bytes(
            dst_codename=dst_codename,
            payload=text.encode("utf-8"),
            content_type="text/plain; charset=utf-8",
        )

    async def send_file(self, dst_codename: str, file_path: Path | str) -> OutboundTracker:
        """Reads an image or arbitrary large file, guesses MIME type, and submits via SMTPP."""
        fpath = Path(file_path).expanduser()
        guessed_mime, _ = mimetypes.guess_type(fpath.name)
        base_mime = guessed_mime or "application/octet-stream"
        content_type = f"{base_mime}; name={fpath.name}"
        return await self.send_bytes(
            dst_codename=dst_codename,
            payload=fpath.read_bytes(),
            content_type=content_type,
        )

    async def recv_message(self, timeout: Optional[float] = None) -> InboundMessage:
        """Pulls the next delivered message from the internal async inbox."""
        if timeout is None:
            return await self._inbox.get()
        return await asyncio.wait_for(self._inbox.get(), timeout=timeout)

    async def refresh_routes(self, timeout: float = 5.0) -> List[Dict[str, Any]]:
        await self._connected_event.wait()
        assert self._ws is not None
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[List[Dict[str, Any]]] = loop.create_future()
        self._routes_waiters.append(fut)
        await self._ws.send_json({"type": "ROUTES"})
        return await asyncio.wait_for(fut, timeout=timeout)

    async def _connect_and_auth_once(self) -> None:
        ws = await _TransportAdapter.connect(
            self.url,
            ssl_context=self.ssl_context,
            force_stdlib=self.force_stdlib_ws,
            local_port=self.local_port,
        )
        auth_frame: Dict[str, Any] = {
            "type": "AUTH",
            "version": PROTOCOL_VERSION,
            "token": self.token,
        }
        if self.requested_codename:
            auth_frame["codename"] = self.requested_codename

        await ws.send_json(auth_frame)
        resp = await ws.recv_json()
        rtype = resp.get("type")

        if rtype == "AUTH_ERR":
            await ws.close()
            raise SmtppAuthError(f"SMTPP AUTH rejected: {resp.get('reason')}")
        if rtype != "AUTH_OK":
            await ws.close()
            raise ConnectionError(f"Unexpected handshake response: {resp}")

        self._ws = ws
        self.bound_codename = resp["codename"]
        self.node_id = resp["node_id"]
        self.poll_interval_secs = int(resp.get("poll_interval_secs", 60))
        self.destinations = resp.get("destinations", [])
        self._connected_event.set()

        logger.info(
            "Authenticated as '%s' on server '%s' (mail sync interval=%ds, offline pending=%d)",
            self.bound_codename,
            self.node_id,
            self.poll_interval_secs,
            resp.get("pending_offline_count", 0),
        )

    async def _session_supervisor_loop(self) -> None:
        backoff = 1.0
        while not self._closing:
            try:
                await self._read_frames_until_disconnect()
            except asyncio.CancelledError:
                return
            except Exception as exc:
                if self._closing:
                    return
                logger.warning("WebSocket connection lost: %s", exc)

            self._connected_event.clear()
            if self._ws is not None:
                await self._ws.close()
                self._ws = None

            if not self.auto_reconnect or self._closing:
                return

            while not self._closing:
                logger.info("Reconnecting to %s in %.1fs...", self.url, backoff)
                await asyncio.sleep(backoff)
                try:
                    await self._connect_and_auth_once()
                    backoff = 1.0
                    break
                except asyncio.CancelledError:
                    return
                except PermissionError as exc:
                    logger.error("Fatal authentication error on reconnect: %s", exc)
                    self._closing = True
                    return
                except Exception as exc:
                    logger.warning("Reconnect attempt failed: %s", exc)
                    backoff = min(backoff * 2.0, 30.0)

    async def _read_frames_until_disconnect(self) -> None:
        while not self._closing and self._ws is not None:
            frame = await self._ws.recv_json()
            ftype = frame.get("type")

            if ftype == "DELIVER":
                raw_bytes = base64.b64decode(frame["payload_b64"])
                msg = InboundMessage(
                    msg_id=frame["msg_id"],
                    src_codename=frame["src_codename"],
                    dst_codename=frame["dst_codename"],
                    content_type=frame.get("content_type", "application/octet-stream"),
                    payload=raw_bytes,
                    sent_at_ms=int(frame.get("sent_at_ms", 0)),
                    delivered_at_ms=int(frame.get("delivered_at_ms", 0)),
                )
                await self._inbox.put(msg)
                if self.on_message is not None:
                    await self.on_message(msg)

                # Confirm receipt to Rust server so offline queue pops & sender gets DELIVERED receipt
                if self._ws is not None:
                    await self._ws.send_json({"type": "DELIVER_ACK", "msg_id": msg.msg_id})

            elif ftype == "STATUS":
                ev = StatusEvent(
                    msg_id=frame["msg_id"],
                    client_req_id=frame.get("client_req_id"),
                    dst_codename=frame["dst_codename"],
                    status=frame["status"],
                    detail=frame.get("detail", ""),
                    ts_ms=int(frame.get("ts_ms", 0)),
                )
                tracker = None
                if ev.client_req_id and ev.client_req_id in self._trackers_by_req:
                    tracker = self._trackers_by_req[ev.client_req_id]
                    self._trackers_by_msg[ev.msg_id] = tracker
                elif ev.msg_id in self._trackers_by_msg:
                    tracker = self._trackers_by_msg[ev.msg_id]

                if tracker is not None:
                    await tracker.record_event(ev)
                if self.on_status is not None:
                    await self.on_status(ev)

            elif ftype == "ROUTES_RESP":
                self.destinations = frame.get("destinations", [])
                while self._routes_waiters:
                    waiter = self._routes_waiters.pop(0)
                    if not waiter.done():
                        waiter.set_result(self.destinations)

            elif ftype == "PONG":
                logger.debug("Received keepalive PONG (ts_ms=%s)", frame.get("ts_ms"))

            elif ftype == "ERROR":
                logger.error("Server error frame: %s", frame.get("reason"))

    async def _heartbeat_loop(self) -> None:
        while not self._closing:
            await asyncio.sleep(self.heartbeat_secs)
            if self._connected_event.is_set() and self._ws is not None:
                try:
                    await self._ws.send_json(
                        {"type": "PING", "ts_ms": int(time.time() * 1000)}
                    )
                except Exception:
                    pass


# ============================================================================
# CLI Commands (`interactive`, `send`, `listen`)
# ============================================================================


def _build_ssl_context(ca_cert: Optional[str], insecure: bool) -> Optional[ssl.SSLContext]:
    ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _print_inbound(msg: InboundMessage, save_dir: Optional[Path] = None) -> None:
    latency_s = max(0.0, (msg.delivered_at_ms - msg.sent_at_ms) / 1000.0)
    orig_name = msg.filename()
    is_binary_file = orig_name is not None or not (
        "text" in msg.content_type or "json" in msg.content_type
    )
    if save_dir is not None or (orig_name is not None and is_binary_file):
        target_dir = save_dir if save_dir is not None else Path("./smtpp_downloads")
        target_dir.mkdir(parents=True, exist_ok=True)
        suffix_name = orig_name if orig_name else f"{msg.msg_id}.bin"
        out_file = target_dir / f"{msg.src_codename}_{msg.msg_id[:8]}_{suffix_name}"
        out_file.write_bytes(msg.payload)
        print(
            f"\n[DELIVER-FILE] {msg.src_codename} -> {msg.dst_codename} | type={msg.content_type} "
            f"| {len(msg.payload)} bytes | transit={latency_s:.1f}s | saved={out_file}",
            flush=True,
        )
    elif not is_binary_file:
        print(
            f"\n[DELIVER] {msg.src_codename} -> {msg.dst_codename} "
            f"(transit={latency_s:.1f}s, id={msg.msg_id[:8]}): {msg.text()}",
            flush=True,
        )
    else:
        print(
            f"\n[DELIVER] {msg.src_codename} -> {msg.dst_codename} "
            f"(binary {len(msg.payload)} bytes, type={msg.content_type}, id={msg.msg_id[:8]})",
            flush=True,
        )


async def _print_status(ev: StatusEvent) -> None:
    print(
        f"[STATUS] msg={ev.msg_id[:8]} -> {ev.dst_codename} | {ev.status}: {ev.detail}",
        flush=True,
    )


async def _run_interactive_cli(args: argparse.Namespace) -> None:
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure) if args.url.startswith("wss://") else None
    client = SmtppClient(
        url=args.url,
        token=args.token,
        codename=args.codename,
        ssl_context=ssl_ctx,
        on_message=_print_inbound,
        on_status=_print_status,
        local_port=args.local_port,
    )
    await client.start()

    print(
        f"=== SMTPP Interactive Console ===\n"
        f"Bound Codename : {client.bound_codename} (Server Node: {client.node_id})\n"
        f"Mail Sync Cycle: {client.poll_interval_secs}s\n"
        f"Commands:\n"
        f"  /routes                   List reachable destination codenames\n"
        f"  /send <CODENAME> <TEXT>   Send UTF-8 text message via SMTPP\n"
        f"  /sendfile <CODENAME> <F>  Send local file (auto-fragmented if large)\n"
        f"  /quit                     Disconnect and exit\n"
    )

    loop = asyncio.get_running_loop()
    try:
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            cmd = line.strip()
            if not cmd:
                continue
            if cmd in ("/quit", "/exit"):
                break
            if cmd == "/routes":
                routes = await client.refresh_routes()
                for r in routes:
                    scope = "LOCAL" if r.get("local") else "REMOTE-MAIL"
                    print(f"  - {r['codename']:16s} [{scope:11s}] {r.get('description', '')}")
                continue
            if cmd.startswith("/send "):
                parts = cmd.split(" ", 2)
                if len(parts) < 3:
                    print("Usage: /send <DST_CODENAME> <MESSAGE>")
                    continue
                await client.send_text(parts[1], parts[2])
                continue
            if cmd.startswith("/sendfile "):
                parts = cmd.split(" ", 2)
                if len(parts) < 3:
                    print("Usage: /sendfile <DST_CODENAME> <FILE_PATH>")
                    continue
                fpath = Path(parts[2]).expanduser()
                if not fpath.is_file():
                    print(f"File not found: {fpath}")
                    continue
                size_bytes = fpath.stat().st_size
                await client.send_file(parts[1], fpath)
                print(f"Submitted file '{fpath.name}' ({size_bytes} bytes) to {parts[1]}")
                continue

            print("Unknown command. Type /routes, /send, /sendfile, or /quit.")
    finally:
        await client.close()


async def _run_send_cli(args: argparse.Namespace) -> None:
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure) if args.url.startswith("wss://") else None
    client = SmtppClient(
        url=args.url,
        token=args.token,
        codename=args.codename,
        ssl_context=ssl_ctx,
        auto_reconnect=False,
        on_status=_print_status,
        local_port=args.local_port,
    )
    await client.start()
    try:
        if args.file:
            tracker = await client.send_file(args.to, args.file)
        else:
            tracker = await client.send_text(args.to, args.message or "")

        ev = await tracker.wait_for_stage(args.wait_stage, timeout=args.timeout)
        print(f"Reached target stage '{ev.status}' (msg_id={ev.msg_id})")
    finally:
        await client.close()


async def _run_listen_cli(args: argparse.Namespace) -> None:
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure) if args.url.startswith("wss://") else None
    save_dir = Path(args.save_dir).expanduser() if args.save_dir else None

    async def _on_msg(m: InboundMessage) -> None:
        await _print_inbound(m, save_dir=save_dir)

    client = SmtppClient(
        url=args.url,
        token=args.token,
        codename=args.codename,
        ssl_context=ssl_ctx,
        on_message=_on_msg,
        local_port=args.local_port,
    )
    await client.start()
    print(f"Listening for incoming SMTPP messages as '{client.bound_codename}'... (Ctrl-C to stop)")
    try:
        while True:
            await asyncio.sleep(3600)
    finally:
        await client.close()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SMTPP Python Stateful WebSocket Client")
    parser.add_argument("--url", default="ws://127.0.0.1:9001", help="Rust Server WS/WSS URL")
    parser.add_argument("--token", required=True, help="WebSocket shared authentication token")
    parser.add_argument(
        "--codename",
        default=None,
        help="Local endpoint codename (optional if client IP/port uniquely identifies route)",
    )
    parser.add_argument(
        "--local-port",
        type=int,
        default=None,
        help="Bind client TCP socket to a specific whitelisted local port (when server route sets 'ports')",
    )
    parser.add_argument("--ca-cert", default=None, help="CA PEM certificate path for WSS")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS certificate hostname/CA verification (dev self-signed WSS)",
    )
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")

    sub = parser.add_subparsers(dest="mode", required=True)

    sub.add_parser("interactive", help="Start interactive full-duplex REPL console")

    p_send = sub.add_parser("send", help="Send a text or file message to a destination codename")
    p_send.add_argument("--to", required=True, help="Destination codename (e.g. BRAVO_CORE)")
    p_send.add_argument("--message", default=None, help="UTF-8 text message content")
    p_send.add_argument("--file", default=None, help="Path to file to send as binary payload")
    p_send.add_argument(
        "--wait-stage",
        default="QUEUED",
        choices=["QUEUED", "APPENDED", "PEER_ACKED", "DELIVERED"],
        help="Lifecycle receipt stage to wait for before exiting (default: QUEUED)",
    )
    p_send.add_argument("--timeout", type=float, default=300.0, help="Max wait seconds")

    p_listen = sub.add_parser("listen", help="Continuously receive and acknowledge messages")
    p_listen.add_argument(
        "--save-dir",
        default=None,
        help="Optional directory to save incoming payloads as files",
    )

    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    try:
        if args.mode == "interactive":
            asyncio.run(_run_interactive_cli(args))
        elif args.mode == "send":
            if not args.message and not args.file:
                parser.error("send mode requires either --message or --file")
            asyncio.run(_run_send_cli(args))
        elif args.mode == "listen":
            asyncio.run(_run_listen_cli(args))
    except KeyboardInterrupt:
        print("\nInterrupted by user.")


if __name__ == "__main__":
    main()
