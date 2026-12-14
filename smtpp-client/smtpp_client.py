#!/usr/bin/env python3
"""
Slow Mail Transport Proxy Protocol (SMTPP) - Sending Proxy Client SDK & CLI

Architecture:
  There is NO receiving client on the remote end. Only sending clients exist:
  [Local App / curl / Browser] -> [Python Sending Client] -> (WSS/WS) -> [Entry Rust Server]
      -> (60s Encrypted 45MB MIME Attachment in Shared IMAP Drafts) ->
  [Exit Rust Server] -> (Direct Outbound TCP Connect) -> [Target Host:Port Service]

CLI Modes:
  1. `forward`: Map local TCP port(s) (`-L 13000:B_SERVER:3000`) to remote target services
  2. `http`   : Execute an HTTP/1.1 request against `<CODENAME>:<PORT>` (supports 45MB+ files)
  3. `tcp`    : Send raw TCP payload / file to `<CODENAME>:<PORT>` and capture response
  4. `routes` : List available target codenames and their permitted target `ports`
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import os
import socket
import ssl
import struct
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

try:
    import websockets  # type: ignore

    HAS_WEBSOCKETS_LIB = True
except ImportError:
    HAS_WEBSOCKETS_LIB = False

PROTOCOL_VERSION = 1
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_WS_FRAME_BYTES = 128 * 1024 * 1024  # 128 MiB WebSocket frame budget

logger = logging.getLogger("smtpp.client")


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
    """Creates a TCP socket bound to `local_port` (when `ws.source_ports` is used)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    last_err: Optional[Exception] = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            bind_addr = (
                ("::", local_port, 0, 0)
                if family == socket.AF_INET6
                else ("0.0.0.0", local_port)
            )
            sock.bind(bind_addr)
            await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=timeout)
            return sock
        except Exception as exc:
            last_err = exc
            sock.close()
    raise last_err or OSError(f"Failed to connect to {host}:{port} from local port {local_port}")


# ============================================================================
# Built-in Standard-Library RFC 6455 Asyncio WebSocket Transport (ws:// & wss://)
# ============================================================================


class WsClosedError(Exception):
    """Raised when the underlying WebSocket connection is closed."""


class SmtppAuthError(PermissionError):
    """Raised when the SMTPP server rejects AUTH."""


class SmtppProxyError(RuntimeError):
    """Raised when the entry or exit server rejects or resets a proxied connection."""


class StdlibAsyncWebSocket:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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
            if opcode == 0x8:
                self._closed = True
                await self.close()
                raise WsClosedError("WebSocket closed by remote server")
            if opcode == 0x9:
                await self._send_frame(opcode=0xA, payload=payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x0):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")
            else:
                raise ValueError(f"Unexpected WebSocket opcode: {opcode}")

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
            length = struct.unpack("!H", await self._reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._reader.readexactly(8))[0]

        mask_key = await self._reader.readexactly(4) if masked else b""
        payload = await self._reader.readexactly(length) if length > 0 else b""
        if masked and payload:
            payload = _fast_xor_mask(payload, mask_key)

        return fin, opcode, payload


class _TransportAdapter:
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
# Duplex Proxy Stream & Status Models
# ============================================================================


@dataclass
class StatusEvent:
    stream_id: str
    dst_codename: str
    dst_port: int
    status: str
    detail: str
    ts_ms: int


StatusCallback = Callable[[StatusEvent], Awaitable[None]]


class ProxyStream:
    """Represents a single proxied TCP stream (`stream_id`) to `<dst_codename>:<dst_port>`."""

    def __init__(
        self,
        client: "SmtppClient",
        stream_id: str,
        dst_codename: str,
        dst_port: int,
    ) -> None:
        self._client = client
        self.stream_id = stream_id
        self.dst_codename = dst_codename
        self.dst_port = dst_port
        self._rx_queue: "asyncio.Queue[Optional[bytes]]" = asyncio.Queue()
        self.error: Optional[str] = None
        self.closed = False

    def _feed_data(self, data: bytes, eof: bool) -> None:
        if data:
            self._rx_queue.put_nowait(data)
        if eof and not self.closed:
            self.closed = True
            self._rx_queue.put_nowait(None)

    def _feed_close(self, error: Optional[str]) -> None:
        if error:
            self.error = error
        if not self.closed:
            self.closed = True
            self._rx_queue.put_nowait(None)

    async def write(self, data: bytes, eof: bool = False) -> None:
        await self._client._send_proxy_data(self.stream_id, data, eof=eof)

    async def read_chunk(self, timeout: Optional[float] = None) -> Optional[bytes]:
        """Reads the next response chunk (`None` on clean EOF; raises `SmtppProxyError` on error)."""
        if timeout is None:
            chunk = await self._rx_queue.get()
        else:
            chunk = await asyncio.wait_for(self._rx_queue.get(), timeout=timeout)
        if chunk is None and self.error:
            raise SmtppProxyError(self.error)
        return chunk

    async def read_all(self, timeout: float = 300.0) -> bytes:
        """Reads until target TCP EOF (or raises `SmtppProxyError` if rejected/reset)."""
        parts: List[bytes] = []

        async def _collect() -> bytes:
            while True:
                chunk = await self.read_chunk()
                if chunk is None:
                    return b"".join(parts)
                parts.append(chunk)

        return await asyncio.wait_for(_collect(), timeout=timeout)

    async def close(self) -> None:
        if not self.closed:
            self.closed = True
            await self._client._send_proxy_close(self.stream_id)


# ============================================================================
# Sending Proxy Client SDK
# ============================================================================


class SmtppClient:
    """Stateful Sending Proxy Client for SMTPP."""

    def __init__(
        self,
        url: str,
        token: str,
        source_id: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        heartbeat_secs: float = 25.0,
        auto_reconnect: bool = True,
        on_status: Optional[StatusCallback] = None,
        force_stdlib_ws: bool = False,
        local_port: Optional[int] = None,
    ) -> None:
        self.url = url
        self.token = token
        self.requested_source_id = source_id
        self.ssl_context = ssl_context
        self.heartbeat_secs = heartbeat_secs
        self.auto_reconnect = auto_reconnect
        self.on_status = on_status
        self.force_stdlib_ws = force_stdlib_ws
        self.local_port = local_port

        self.source_id: Optional[str] = None
        self.node_id: Optional[str] = None
        self.poll_interval_secs: int = 60
        self.routes: List[Dict[str, Any]] = []

        self._ws: Optional[_TransportAdapter] = None
        self._connected_event = asyncio.Event()
        self._closing = False
        self._bg_tasks: List[asyncio.Task[Any]] = []
        self._streams: Dict[str, ProxyStream] = {}
        self._forward_servers: List[asyncio.AbstractServer] = []
        self._routes_waiters: List[asyncio.Future[List[Dict[str, Any]]]] = []

    async def start(self) -> None:
        self._closing = False
        await self._connect_and_auth_once()
        self._bg_tasks = [
            asyncio.create_task(self._session_supervisor_loop()),
            asyncio.create_task(self._heartbeat_loop()),
        ]

    async def close(self) -> None:
        self._closing = True
        self._connected_event.clear()
        for srv in self._forward_servers:
            srv.close()
            await srv.wait_closed()
        self._forward_servers.clear()

        if self._ws is not None:
            await self._ws.close()
            self._ws = None
        for task in self._bg_tasks:
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()

    async def open_stream(
        self,
        dst_codename: str,
        dst_port: int,
        initial_data: bytes = b"",
        eof: bool = False,
    ) -> ProxyStream:
        """Opens a proxied TCP connection via the server to `<dst_codename>:<dst_port>`."""
        await self._connected_event.wait()
        assert self._ws is not None

        stream_id = str(uuid.uuid4())
        stream = ProxyStream(self, stream_id, dst_codename, dst_port)
        self._streams[stream_id] = stream

        frame = {
            "type": "PROXY_OPEN",
            "stream_id": stream_id,
            "dst_codename": dst_codename,
            "dst_port": int(dst_port),
            "payload_b64": base64.b64encode(initial_data).decode("ascii") if initial_data else "",
            "eof": bool(eof),
        }
        await self._ws.send_json(frame)
        return stream

    async def proxy_request(
        self,
        dst_codename: str,
        dst_port: int,
        payload: bytes,
        half_close: bool = True,
        timeout: float = 300.0,
    ) -> bytes:
        """Sends a TCP/HTTP request payload to `<dst_codename>:<dst_port>` and awaits full reply."""
        stream = await self.open_stream(
            dst_codename=dst_codename,
            dst_port=dst_port,
            initial_data=payload,
            eof=half_close,
        )
        return await stream.read_all(timeout=timeout)

    async def http_request(
        self,
        dst_codename: str,
        dst_port: int,
        method: str = "GET",
        path: str = "/",
        headers: Optional[Dict[str, str]] = None,
        body: bytes = b"",
        timeout: float = 300.0,
    ) -> Tuple[str, Dict[str, str], bytes]:
        """Executes an HTTP/1.1 request over the slow-mail proxy and parses the response."""
        req_headers = {
            "Host": f"{dst_codename.lower()}:{dst_port}",
            "User-Agent": "SMTPP-Proxy-Client/2.1",
            "Connection": "close",
        }
        if body:
            req_headers["Content-Length"] = str(len(body))
        if headers:
            req_headers.update(headers)

        hdr_lines = [f"{method.upper()} {path} HTTP/1.1"]
        for k, v in req_headers.items():
            hdr_lines.append(f"{k}: {v}")
        raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("utf-8") + body

        raw_resp = await self.proxy_request(
            dst_codename=dst_codename,
            dst_port=dst_port,
            payload=raw_req,
            half_close=True,
            timeout=timeout,
        )
        return _parse_http_response(raw_resp)

    async def start_local_port_forward(
        self,
        bind_host: str,
        bind_port: int,
        dst_codename: str,
        dst_port: int,
        initial_coalesce_ms: int = 80,
    ) -> int:
        """
        Listens locally on `bind_host:bind_port` and tunnels every incoming TCP connection
        through the SMTPP proxy to `<dst_codename>:<dst_port>`. Returns actual bound local port.
        """

        async def _handle_local_client(
            local_reader: asyncio.StreamReader, local_writer: asyncio.StreamWriter
        ) -> None:
            # Coalesce initial request burst (e.g. HTTP headers + body) into 0-RTT PROXY_OPEN!
            initial_buf = bytearray()
            local_eof = False
            try:
                first = await asyncio.wait_for(
                    local_reader.read(65536), timeout=max(0.05, initial_coalesce_ms / 1000.0)
                )
                if not first:
                    local_eof = True
                else:
                    initial_buf.extend(first)
                    while len(initial_buf) < 4 * 1024 * 1024:
                        more = await asyncio.wait_for(local_reader.read(65536), timeout=0.02)
                        if not more:
                            local_eof = True
                            break
                        initial_buf.extend(more)
            except asyncio.TimeoutError:
                pass
            except Exception:
                local_writer.close()
                return

            try:
                stream = await self.open_stream(
                    dst_codename=dst_codename,
                    dst_port=dst_port,
                    initial_data=bytes(initial_buf),
                    eof=local_eof,
                )
            except Exception as exc:
                logger.error("Failed to open proxy stream to %s:%d: %s", dst_codename, dst_port, exc)
                local_writer.close()
                return

            async def _pump_tx() -> None:
                if local_eof:
                    return
                try:
                    while not stream.closed:
                        data = await local_reader.read(65536)
                        if not data:
                            await stream.write(b"", eof=True)
                            break
                        await stream.write(data, eof=False)
                except Exception:
                    await stream.close()

            async def _pump_rx() -> None:
                try:
                    while True:
                        chunk = await stream.read_chunk()
                        if chunk is None:
                            break
                        local_writer.write(chunk)
                        await local_writer.drain()
                except SmtppProxyError as exc:
                    logger.warning("Remote proxy closed stream %s with error: %s", stream.stream_id[:8], exc)
                finally:
                    try:
                        local_writer.close()
                        await local_writer.wait_closed()
                    except Exception:
                        pass

            await asyncio.gather(_pump_tx(), _pump_rx(), return_exceptions=True)

        srv = await asyncio.start_server(_handle_local_client, bind_host, bind_port)
        self._forward_servers.append(srv)
        bound_port = srv.sockets[0].getsockname()[1]
        logger.info(
            "Local TCP tunnel listening: %s:%d ===(SMTPP)===> %s:%d",
            bind_host,
            bound_port,
            dst_codename,
            dst_port,
        )
        return bound_port

    async def refresh_routes(self, timeout: float = 5.0) -> List[Dict[str, Any]]:
        await self._connected_event.wait()
        assert self._ws is not None
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[List[Dict[str, Any]]] = loop.create_future()
        self._routes_waiters.append(fut)
        await self._ws.send_json({"type": "ROUTES"})
        return await asyncio.wait_for(fut, timeout=timeout)

    async def _send_proxy_data(self, stream_id: str, data: bytes, eof: bool) -> None:
        if not self._connected_event.is_set() or self._ws is None:
            raise WsClosedError("WebSocket is not connected")
        await self._ws.send_json(
            {
                "type": "PROXY_DATA",
                "stream_id": stream_id,
                "payload_b64": base64.b64encode(data).decode("ascii") if data else "",
                "eof": bool(eof),
            }
        )

    async def _send_proxy_close(self, stream_id: str) -> None:
        self._streams.pop(stream_id, None)
        if self._connected_event.is_set() and self._ws is not None:
            try:
                await self._ws.send_json({"type": "PROXY_CLOSE", "stream_id": stream_id})
            except Exception:
                pass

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
        if self.requested_source_id:
            auth_frame["source_id"] = self.requested_source_id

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
        self.source_id = resp["source_id"]
        self.node_id = resp["node_id"]
        self.poll_interval_secs = int(resp.get("poll_interval_secs", 60))
        self.routes = resp.get("routes", [])
        self._connected_event.set()

        logger.info(
            "Connected to entry server '%s' as '%s' (mail sync interval=%ds, %d target routes)",
            self.node_id,
            self.source_id,
            self.poll_interval_secs,
            len(self.routes),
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
            for st in list(self._streams.values()):
                st._feed_close("Entry server WebSocket disconnected")
            self._streams.clear()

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
                except SmtppAuthError as exc:
                    logger.error("Authentication rejected on reconnect: %s", exc)
                    self._closing = True
                    return
                except Exception as exc:
                    logger.warning("Reconnect attempt failed: %s", exc)
                    backoff = min(backoff * 2.0, 30.0)

    async def _read_frames_until_disconnect(self) -> None:
        while not self._closing and self._ws is not None:
            frame = await self._ws.recv_json()
            ftype = frame.get("type")

            if ftype == "PROXY_DATA":
                sid = frame["stream_id"]
                st = self._streams.get(sid)
                if st is not None:
                    b64 = frame.get("payload_b64", "")
                    raw = base64.b64decode(b64) if b64 else b""
                    eof = bool(frame.get("eof", False))
                    st._feed_data(raw, eof=eof)
                    if eof:
                        self._streams.pop(sid, None)

            elif ftype == "PROXY_CLOSE":
                sid = frame["stream_id"]
                st = self._streams.pop(sid, None)
                if st is not None:
                    st._feed_close(frame.get("error"))

            elif ftype == "STATUS":
                ev = StatusEvent(
                    stream_id=frame["stream_id"],
                    dst_codename=frame["dst_codename"],
                    dst_port=int(frame["dst_port"]),
                    status=frame["status"],
                    detail=frame.get("detail", ""),
                    ts_ms=int(frame.get("ts_ms", 0)),
                )
                if self.on_status is not None:
                    await self.on_status(ev)

            elif ftype == "ROUTES_RESP":
                self.routes = frame.get("routes", [])
                while self._routes_waiters:
                    w = self._routes_waiters.pop(0)
                    if not w.done():
                        w.set_result(self.routes)

            elif ftype == "PONG":
                logger.debug("Received keepalive PONG (ts_ms=%s)", frame.get("ts_ms"))

            elif ftype == "ERROR":
                logger.error("Server error frame: %s", frame.get("reason"))

    async def _heartbeat_loop(self) -> None:
        while not self._closing:
            await asyncio.sleep(self.heartbeat_secs)
            if self._connected_event.is_set() and self._ws is not None:
                try:
                    await self._ws.send_json({"type": "PING", "ts_ms": int(time.time() * 1000)})
                except Exception:
                    pass


def _parse_http_response(raw: bytes) -> Tuple[str, Dict[str, str], bytes]:
    sep = b"\r\n\r\n"
    idx = raw.find(sep)
    if idx == -1:
        sep = b"\n\n"
        idx = raw.find(sep)
    if idx == -1:
        return "RAW", {}, raw

    hdr_block = raw[:idx].decode("latin1", errors="replace")
    body = raw[idx + len(sep) :]
    lines = hdr_block.splitlines()
    status_line = lines[0].strip() if lines else "HTTP/1.1 000 Unknown"
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    if headers.get("Transfer-Encoding", "").lower() == "chunked" or headers.get(
        "transfer-encoding", ""
    ).lower() == "chunked":
        body = _decode_chunked_body(body)

    return status_line, headers, body


def _decode_chunked_body(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(raw)
    while pos < n:
        line_end = raw.find(b"\r\n", pos)
        if line_end == -1:
            break
        size_str = raw[pos:line_end].split(b";", 1)[0].strip()
        try:
            chunk_sz = int(size_str, 16)
        except ValueError:
            return raw
        pos = line_end + 2
        if chunk_sz == 0:
            break
        out.extend(raw[pos : pos + chunk_sz])
        pos += chunk_sz + 2
    return bytes(out)


# ============================================================================
# CLI Implementation (`forward`, `http`, `tcp`, `routes`)
# ============================================================================


def _build_ssl_context(ca_cert: Optional[str], insecure: bool) -> Optional[ssl.SSLContext]:
    ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _print_status(ev: StatusEvent) -> None:
    print(
        f"[STATUS] stream={ev.stream_id[:8]} -> {ev.dst_codename}:{ev.dst_port} "
        f"| {ev.status}: {ev.detail}",
        flush=True,
    )


def _parse_forward_spec(spec: str) -> Tuple[str, int, str, int]:
    """Parses `[bind_host:]local_port:CODENAME:target_port`."""
    parts = spec.split(":")
    if len(parts) == 3:
        return "127.0.0.1", int(parts[0]), parts[1], int(parts[2])
    if len(parts) == 4:
        return parts[0], int(parts[1]), parts[2], int(parts[3])
    raise ValueError(
        f"Invalid -L spec {spec!r}; expected 'LOCAL_PORT:CODENAME:TARGET_PORT' "
        f"or 'BIND_IP:LOCAL_PORT:CODENAME:TARGET_PORT'"
    )


async def _run_forward_cli(args: argparse.Namespace) -> None:
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure) if args.url.startswith("wss://") else None
    client = SmtppClient(
        url=args.url,
        token=args.token,
        source_id=args.source_id,
        ssl_context=ssl_ctx,
        on_status=_print_status,
        local_port=args.local_port,
    )
    await client.start()
    try:
        for spec in args.listen:
            b_host, b_port, code, t_port = _parse_forward_spec(spec)
            await client.start_local_port_forward(b_host, b_port, code, t_port)
        print("SMTPP local port-forward tunnels active. Press Ctrl-C to stop.")
        while True:
            await asyncio.sleep(3600)
    finally:
        await client.close()


async def _run_http_cli(args: argparse.Namespace) -> None:
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure) if args.url.startswith("wss://") else None
    client = SmtppClient(
        url=args.url,
        token=args.token,
        source_id=args.source_id,
        ssl_context=ssl_ctx,
        auto_reconnect=False,
        on_status=_print_status,
        local_port=args.local_port,
    )
    await client.start()
    try:
        body = b""
        headers: Dict[str, str] = {}
        for h in args.header or []:
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()

        if args.upload_file:
            fpath = Path(args.upload_file).expanduser()
            body = fpath.read_bytes()
            headers.setdefault("Content-Type", "application/octet-stream")
        elif args.data:
            body = args.data.encode("utf-8")

        status_line, resp_hdrs, resp_body = await client.http_request(
            dst_codename=args.to,
            dst_port=args.port,
            method=args.method,
            path=args.path,
            headers=headers,
            body=body,
            timeout=args.timeout,
        )
        print(f"\n=== {status_line} ===")
        for k, v in resp_hdrs.items():
            print(f"{k}: {v}")
        print(f"--- Body ({len(resp_body)} bytes) ---")
        if args.out:
            out_path = Path(args.out).expanduser()
            out_path.write_bytes(resp_body)
            print(f"Saved response body to {out_path}")
        else:
            print(resp_body.decode("utf-8", errors="replace"))
    finally:
        await client.close()


async def _run_tcp_cli(args: argparse.Namespace) -> None:
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure) if args.url.startswith("wss://") else None
    client = SmtppClient(
        url=args.url,
        token=args.token,
        source_id=args.source_id,
        ssl_context=ssl_ctx,
        auto_reconnect=False,
        on_status=_print_status,
        local_port=args.local_port,
    )
    await client.start()
    try:
        payload = (
            Path(args.file).expanduser().read_bytes()
            if args.file
            else (args.data or "").encode("utf-8")
        )
        resp = await client.proxy_request(
            dst_codename=args.to,
            dst_port=args.port,
            payload=payload,
            half_close=True,
            timeout=args.timeout,
        )
        if args.out:
            Path(args.out).expanduser().write_bytes(resp)
            print(f"Saved {len(resp)} response bytes to {args.out}")
        else:
            print(f"\n=== Received {len(resp)} bytes ===")
            print(resp.decode("utf-8", errors="replace"))
    finally:
        await client.close()


async def _run_routes_cli(args: argparse.Namespace) -> None:
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure) if args.url.startswith("wss://") else None
    client = SmtppClient(
        url=args.url,
        token=args.token,
        source_id=args.source_id,
        ssl_context=ssl_ctx,
        auto_reconnect=False,
        local_port=args.local_port,
    )
    await client.start()
    try:
        routes = await client.refresh_routes()
        print(f"Entry Server: {client.node_id} (poll interval: {client.poll_interval_secs}s)")
        for r in routes:
            scope = "LOCAL-DIRECT" if r.get("local") else "REMOTE-MAIL"
            ports = r.get("allowed_ports")
            port_desc = f"ports={ports}" if ports else "ports=ANY (unrestricted)"
            print(f"  - {r['codename']:14s} [{scope:12s}] {port_desc:26s} | {r.get('description', '')}")
    finally:
        await client.close()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SMTPP Sending Proxy Client (TCP Tunnel & HTTP Proxy)")
    parser.add_argument("--url", default="ws://127.0.0.1:36001", help="Entry Rust Server WS/WSS URL")
    parser.add_argument("--token", required=True, help="WebSocket authentication token")
    parser.add_argument(
        "--source-id",
        default=None,
        help="Optional caller source_id (used only if server configures allowed_sources)",
    )
    parser.add_argument(
        "--local-port",
        type=int,
        default=None,
        help="Optional client TCP source port (used only if server configures ws.source_ports)",
    )
    parser.add_argument("--ca-cert", default=None, help="CA PEM certificate path for WSS")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS verification for self-signed WSS")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")

    sub = parser.add_subparsers(dest="mode", required=True)

    p_fwd = sub.add_parser("forward", help="Map local TCP port(s) to remote target codename:port")
    p_fwd.add_argument(
        "-L",
        "--listen",
        action="append",
        required=True,
        help="Tunnel spec: LOCAL_PORT:CODENAME:TARGET_PORT (e.g. 13000:B_SERVER:3000)",
    )

    p_http = sub.add_parser("http", help="Send HTTP/1.1 request to remote target codename:port")
    p_http.add_argument("--to", "--dst", dest="to", required=True, help="Target codename (e.g. B_SERVER)")
    p_http.add_argument("--port", type=int, required=True, help="Target service port (e.g. 3000)")
    p_http.add_argument("--method", default="GET", help="HTTP method (GET, POST, PUT, ...)")
    p_http.add_argument("--path", default="/", help="HTTP request path (e.g. /api/status)")
    p_http.add_argument("-H", "--header", action="append", help="Extra HTTP header 'Key: Value'")
    p_http.add_argument("--data", default=None, help="UTF-8 request body string")
    p_http.add_argument("--upload-file", default=None, help="Send local file as binary HTTP body")
    p_http.add_argument("--out", default=None, help="Save response body to local file (images/archives)")
    p_http.add_argument("--timeout", type=float, default=300.0, help="Max wait seconds across mail sync")

    p_tcp = sub.add_parser("tcp", help="Send raw TCP payload to remote target codename:port")
    p_tcp.add_argument("--to", "--dst", dest="to", required=True, help="Target codename (e.g. B_SERVER)")
    p_tcp.add_argument("--port", type=int, required=True, help="Target service port")
    p_tcp.add_argument("--data", default=None, help="UTF-8 string payload")
    p_tcp.add_argument("--file", default=None, help="Binary file payload")
    p_tcp.add_argument("--out", default=None, help="Optional output file for response bytes")
    p_tcp.add_argument("--timeout", type=float, default=300.0, help="Max wait seconds")

    sub.add_parser("routes", help="Query available target codenames and permitted target ports")

    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    try:
        if args.mode == "forward":
            asyncio.run(_run_forward_cli(args))
        elif args.mode == "http":
            asyncio.run(_run_http_cli(args))
        elif args.mode == "tcp":
            asyncio.run(_run_tcp_cli(args))
        elif args.mode == "routes":
            asyncio.run(_run_routes_cli(args))
    except KeyboardInterrupt:
        print("\nStopped by user.")


if __name__ == "__main__":
    main()
