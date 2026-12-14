#!/usr/bin/env python3
"""
Multi-Sender / Multi-Receiver Demonstration Script for SMTPP.

Connects 4 concurrent Python clients across two Rust SMTPP servers:
  - Zone A (ws://127.0.0.1:9001): ALPHA_OPS, ALPHA_SENSOR
  - Zone B (ws://127.0.0.1:9002): BRAVO_CORE, BRAVO_AUDIT

Demonstrates:
  1. Concurrent multi-client authentication against static Codename <-> IP tables
  2. Burst sending of multiple messages within a single 60-second cycle (coalesced into 1 Draft)
  3. Bidirectional cross-zone delivery and full async lifecycle receipts:
     QUEUED -> APPENDED -> PEER_ACKED -> DELIVERED
"""

from __future__ import annotations

import argparse
import asyncio
import logging

from smtpp_client import InboundMessage, SmtppClient, StatusEvent


async def run_demo(
    server_a_url: str,
    token_a: str,
    server_b_url: str,
    token_b: str,
    wait_timeout: float,
) -> None:
    def make_msg_printer(label: str):
        async def _cb(msg: InboundMessage) -> None:
            print(
                f"[{label} RECEIVED] from={msg.src_codename} -> to={msg.dst_codename} "
                f"| msg_id={msg.msg_id[:8]} | text={msg.text()!r}"
            )

        return _cb

    def make_status_printer(label: str):
        async def _cb(ev: StatusEvent) -> None:
            print(
                f"[{label} STATUS]   msg_id={ev.msg_id[:8]} -> {ev.dst_codename} "
                f"| {ev.status:12s} | {ev.detail}"
            )

        return _cb

    alpha_ops = SmtppClient(
        url=server_a_url,
        token=token_a,
        codename="ALPHA_OPS",
        on_message=make_msg_printer("ALPHA_OPS"),
        on_status=make_status_printer("ALPHA_OPS"),
    )
    alpha_sensor = SmtppClient(
        url=server_a_url,
        token=token_a,
        codename="ALPHA_SENSOR",
        on_message=make_msg_printer("ALPHA_SENSOR"),
        on_status=make_status_printer("ALPHA_SENSOR"),
    )
    bravo_core = SmtppClient(
        url=server_b_url,
        token=token_b,
        codename="BRAVO_CORE",
        on_message=make_msg_printer("BRAVO_CORE"),
        on_status=make_status_printer("BRAVO_CORE"),
    )
    bravo_audit = SmtppClient(
        url=server_b_url,
        token=token_b,
        codename="BRAVO_AUDIT",
        on_message=make_msg_printer("BRAVO_AUDIT"),
        on_status=make_status_printer("BRAVO_AUDIT"),
    )

    clients = [alpha_ops, alpha_sensor, bravo_core, bravo_audit]
    await asyncio.gather(*(c.start() for c in clients))

    try:
        print("\n--- Submitting multi-sender burst (will coalesce into 1 Draft per direction) ---")
        t1 = await alpha_ops.send_text("BRAVO_CORE", "Command #1: Query cluster status")
        t2 = await alpha_ops.send_text("BRAVO_AUDIT", "Audit #1: Operator login event")
        t3 = await alpha_sensor.send_text("BRAVO_CORE", "Telemetry #1: temp=23.4C, load=0.42")
        t4 = await bravo_core.send_text("ALPHA_OPS", "Report #1: Zone B healthy, standing by")

        print(f"Waiting up to {wait_timeout:.0f}s for slow-mail Draft sync & delivery...")
        await asyncio.gather(
            t1.wait_for_stage("PEER_ACKED", timeout=wait_timeout),
            t2.wait_for_stage("PEER_ACKED", timeout=wait_timeout),
            t3.wait_for_stage("PEER_ACKED", timeout=wait_timeout),
            t4.wait_for_stage("PEER_ACKED", timeout=wait_timeout),
        )
        print("\nAll 4 cross-zone messages reached PEER_ACKED / DELIVERED successfully!")
    finally:
        await asyncio.gather(*(c.close() for c in clients))


def main() -> None:
    parser = argparse.ArgumentParser(description="SMTPP 4-Client Multi-Send/Multi-Receive Demo")
    parser.add_argument("--server-a", default="ws://127.0.0.1:9001")
    parser.add_argument("--token-a", default="local-dev-token-a")
    parser.add_argument("--server-b", default="ws://127.0.0.1:9002")
    parser.add_argument("--token-b", default="local-dev-token-b")
    parser.add_argument(
        "--timeout",
        type=float,
        default=240.0,
        help="Max seconds to wait across 60s mail polling cycles",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    asyncio.run(
        run_demo(
            server_a_url=args.server_a,
            token_a=args.token_a,
            server_b_url=args.server_b,
            token_b=args.token_b,
            wait_timeout=args.timeout,
        )
    )


if __name__ == "__main__":
    main()
