#!/usr/bin/env python3
"""
Demonstration Script for SMTPP Outbound Target-Port Proxy.

Connects ONLY as a sending client to Entry Server A (`ws://127.0.0.1:36001`),
and proxies concurrent HTTP/TCP requests across the shared 60s IMAP Drafts bus
directly out of Exit Server B to target services (`B_SERVER:3000`, `B_SERVER:3001`) —
with ZERO receiving client running on Zone B!
"""

from __future__ import annotations

import argparse
import asyncio
import logging

from smtpp_client import SmtppClient, StatusEvent


async def run_demo(entry_url: str, token: str, target_code: str, target_port: int, timeout: float) -> None:
    async def on_status(ev: StatusEvent) -> None:
        print(
            f"[STATUS] stream={ev.stream_id[:8]} -> {ev.dst_codename}:{ev.dst_port} "
            f"| {ev.status:10s} | {ev.detail}"
        )

    client = SmtppClient(url=entry_url, token=token, source_id="demo-sender", on_status=on_status)
    await client.start()
    try:
        routes = await client.refresh_routes()
        print("Configured Target Routes:")
        for r in routes:
            print(f"  - {r['codename']} | allowed_target_ports={r.get('allowed_ports')}")

        print(f"\nSending proxied HTTP GET / to {target_code}:{target_port} via slow-mail bus...")
        status_line, headers, body = await client.http_request(
            dst_codename=target_code,
            dst_port=target_port,
            method="GET",
            path="/",
            timeout=timeout,
        )
        print(f"\nResponse Status : {status_line}")
        print(f"Response Headers: {headers}")
        print(f"Response Bytes  : {len(body)} bytes")
        print(body[:512].decode("utf-8", errors="replace"))
    finally:
        await client.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="SMTPP Outbound Proxy Demo (Sending Client Only)")
    parser.add_argument("--url", default="ws://127.0.0.1:36001")
    parser.add_argument("--token", default="r62xtuzvfjunb3uy")
    parser.add_argument("--to", default="B_SERVER")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--timeout", type=float, default=240.0)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    asyncio.run(run_demo(args.url, args.token, args.to, args.port, args.timeout))


if __name__ == "__main__":
    main()
