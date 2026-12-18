"""
Lightweight Remote Site Collector (snoc-collector) for branch/client LANs behind NAT/firewall.
Features:
- RFC 3164/5424 Syslog UDP listener + parser (BGP down, link flap, auth fail, firewall drop, hardware thermal)
- Active LAN TCP port reachability prober for network switches, routers, and firewalls
- Bounded in-memory retry buffer across transient HTTP/uplink outages
- Encrypted outbound HTTPS push to SNOC-Flow (/api/v1/ingest/universal/syslog_snmp) via X-API-Key or HMAC

Usage:
  python automation/snoc_collector.py --dry-run --once --site SEMARANG
  python automation/snoc_collector.py --listen-udp 0.0.0.0:5514 --interval 15 --server-url https://snoc.example.com --api-key snoc_... --site SEMARANG --targets 10.10.0.1:443
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import hmac
import json
import logging
import os
import re
import signal
import socket
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [snoc-collector] %(message)s")
logger = logging.getLogger("snoc_collector")


class CollectorRetryBuffer:
    """Bounded FIFO buffer retaining unsent telemetry batches across temporary uplink failures."""

    def __init__(self, max_items: int = 500) -> None:
        self._buf: deque[dict[str, Any]] = deque(maxlen=max(max_items, 1))

    def enqueue(self, events: list[dict[str, Any]]) -> None:
        for ev in events:
            self._buf.append(ev)

    def drain_all(self) -> list[dict[str, Any]]:
        items = list(self._buf)
        self._buf.clear()
        return items

    def __len__(self) -> int:
        return len(self._buf)


def run_udp_collector_once(
    bind_host: str,
    bind_port: int,
    site_code: str,
    timeout_sec: float = 1.5,
    max_packets: int = 100,
) -> tuple[int, list[dict[str, Any]]]:
    """Listen on a UDP socket for up to timeout_sec or max_packets and return (bound_port, parsed_events)."""
    events: list[dict[str, Any]] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((bind_host, bind_port))
        actual_port = int(sock.getsockname()[1])
        sock.settimeout(min(0.2, max(timeout_sec, 0.05)))
        deadline = time.monotonic() + max(timeout_sec, 0.05)
        while len(events) < max_packets and time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            line = data.decode("utf-8", errors="replace").strip()
            if line:
                events.append(parse_syslog_message(line, source_ip=addr[0], default_site=site_code))
    return actual_port, events


def parse_syslog_message(raw_line: str, source_ip: str = "10.10.0.1", default_site: str = "SEMARANG") -> dict[str, Any]:
    """Parse raw RFC 3164/5424 Syslog line from router/switch/firewall into normalized SNOC event dict."""
    line = (raw_line or "").strip()
    lower = line.lower()

    host_match = re.search(r"(?:<\d+>)?(?:\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+)?([A-Za-z0-9._-]+)", line)
    host = host_match.group(1) if host_match else f"net-{source_ip}"
    if host.lower() in {"1", "2"} and len(line.split()) > 2:
        host = line.split()[2]

    rule_id = "NET-SYSLOG-EVENT"
    source_type = "NOC"
    rule_level = 8

    if "bgp" in lower and ("down" in lower or "idle" in lower or "reset" in lower):
        rule_id = "NET-BGP-NEIGHBOR-DOWN"
        rule_level = 13
    elif "link" in lower and ("down" in lower or "flap" in lower):
        rule_id = "NET-INTERFACE-DOWN"
        rule_level = 12
    elif any(k in lower for k in ("failed password", "authentication fail", "invalid user", "brute", "acl deny", "dropped")):
        rule_id = "NET-FIREWALL-AUTH-DENY"
        source_type = "SOC"
        rule_level = 11
    elif any(k in lower for k in ("temp", "thermal", "fan fail", "psu")):
        rule_id = "NET-HARDWARE-HEALTH"
        rule_level = 11

    return {
        "external_id": f"SYSLOG-{uuid.uuid4().hex[:10]}",
        "site_code": default_site,
        "host": host[:100],
        "src_ip": source_ip,
        "source_type": source_type,
        "source_tool": "snoc-collector/syslog",
        "rule_id": rule_id,
        "rule_level": rule_level,
        "title": f"Network Collector [{host}] {line[:120]}",
        "raw_summary": line[:1800],
    }


def probe_network_targets(targets: list[str], site_code: str = "SEMARANG", timeout_sec: float = 2.0) -> list[dict[str, Any]]:
    """Run local TCP port/hostname reachability checks inside site LAN without inbound firewall holes."""
    events: list[dict[str, Any]] = []
    for target in targets:
        cleaned = target.strip()
        if not cleaned:
            continue
        host_part, _, port_part = cleaned.partition(":")
        port = int(port_part) if port_part.isdigit() else 443
        try:
            with socket.create_connection((host_part, port), timeout=timeout_sec):
                pass
        except OSError as exc:
            events.append(
                {
                    "external_id": f"LANPROBE-{host_part}-{int(datetime.now(timezone.utc).timestamp())}",
                    "site_code": site_code,
                    "host": host_part[:100],
                    "src_ip": host_part[:64],
                    "source_type": "NOC",
                    "source_tool": "snoc-collector/tcp-probe",
                    "rule_id": "NET-LAN-TARGET-UNREACHABLE",
                    "rule_level": 12,
                    "title": f"LAN Probe Gagal: {host_part}:{port}",
                    "raw_summary": f"Koneksi TCP dari remote collector ke {host_part}:{port} gagal: {exc}",
                }
            )
    return events


def build_collector_payload(site_code: str, events: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "collector_id": f"collector-{site_code.lower()}",
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "site_code": site_code,
        "events": events,
    }


def push_to_snoc(
    server_url: str,
    payload: dict[str, Any],
    api_key: str = "",
    hmac_secret: str = "",
    ca_bundle: str = "",
) -> tuple[int, dict[str, Any]]:
    """Push batched Syslog/SNMP/LAN events to SNOC-Flow over HTTPS."""
    url = f"{server_url.rstrip('/')}/api/v1/ingest/universal/syslog_snmp"
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers: dict[str, str] = {"Content-Type": "application/json", "X-Webhook-Source": "snoc-collector"}
    if api_key:
        headers["X-API-Key"] = api_key
    elif hmac_secret:
        sig = hmac.new(hmac_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers["X-Webhook-Signature"] = f"sha256={sig}"

    verify_opt: str | bool = ca_bundle.strip() if ca_bundle and ca_bundle.strip() else True
    with httpx.Client(timeout=8.0, trust_env=False, verify=verify_opt) as client:
        resp = client.post(url, content=raw, headers=headers)
        try:
            body = resp.json()
        except Exception:  # noqa: BLE001
            body = {"raw": resp.text}
        return resp.status_code, body


def _parse_listen_udp(spec: str) -> tuple[str, int]:
    cleaned = spec.strip()
    if ":" in cleaned:
        host_part, _, port_part = cleaned.rpartition(":")
        return (host_part.strip("[]") or "0.0.0.0"), int(port_part)
    return "0.0.0.0", int(cleaned)


def _flush_events(
    server_url: str,
    site_code: str,
    fresh_events: list[dict[str, Any]],
    retry_buffer: CollectorRetryBuffer,
    *,
    api_key: str = "",
    hmac_secret: str = "",
    ca_bundle: str = "",
    dry_run: bool = False,
) -> tuple[bool, int | None, dict[str, Any] | None]:
    """Drain retry buffer + fresh events and push as one batch; re-buffer on failure."""
    pending = retry_buffer.drain_all()
    combined = pending + list(fresh_events)
    if not combined:
        return True, None, None

    batch = build_collector_payload(site_code, combined)
    if dry_run or not (api_key or hmac_secret):
        out = {"mode": "DRY_RUN", "target_url": f"{server_url.rstrip('/')}/api/v1/ingest/universal/syslog_snmp", "batch": batch}
        print(json.dumps(out, indent=2))
        return True, 200, out

    try:
        code, res = push_to_snoc(server_url, batch, api_key=api_key, hmac_secret=hmac_secret, ca_bundle=ca_bundle)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Push to SNOC failed (%s); buffering %d events for retry.", exc, len(combined))
        retry_buffer.enqueue(combined)
        return False, None, {"error": str(exc)}

    if 200 <= code < 300:
        print(json.dumps({"http_status": code, "response": res, "events_sent": len(combined)}, indent=2))
        return True, code, res

    logger.warning("SNOC returned HTTP %s; buffering %d events for retry.", code, len(combined))
    retry_buffer.enqueue(combined)
    print(json.dumps({"http_status": code, "response": res, "buffered": len(retry_buffer)}, indent=2))
    return False, code, res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SNOC-Flow Remote Site Network Collector")
    parser.add_argument("--site", default="SEMARANG", choices=["SEMARANG", "HQ_JAKARTA"])
    parser.add_argument("--server-url", default=os.getenv("SNOC_SERVER_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--api-key", default=os.getenv("SNOC_COLLECTOR_API_KEY", ""))
    parser.add_argument("--hmac-secret", default=os.getenv("SNOC_WEBHOOK_HMAC_SECRET", ""))
    parser.add_argument("--ca-bundle", default=os.getenv("SNOC_OUTBOUND_CA_BUNDLE", ""))
    parser.add_argument("--listen-udp", default="", help="Bind UDP Syslog listener host:port (e.g. 0.0.0.0:5514)")
    parser.add_argument("--interval", type=int, default=15, help="Collection/flush interval in seconds when running daemon")
    parser.add_argument("--targets", default="", help="Comma separated host:port LAN probes")
    parser.add_argument("--dry-run", action="store_true", help="Print normalized batch without sending over network")
    parser.add_argument("--once", action="store_true", help="Run single collection pass and exit")
    args = parser.parse_args(argv)

    retry_buffer = CollectorRetryBuffer(max_items=500)
    targets_list = [t for t in args.targets.split(",") if t.strip()] if args.targets else []

    if not args.listen_udp:
        sample_logs = [
            ("<131>Dec 17 11:05:00 gw-smg-clientA %BGP-5-ADJCHANGE: neighbor 10.200.1.2 Down BGP Notification", "10.10.1.1"),
            ("<132>Dec 17 11:05:02 fw-smg-edge %SEC-4-DENY: Failed password / ACL deny from 185.220.101.99", "10.10.1.254"),
        ]
        events = [parse_syslog_message(line, ip, args.site) for line, ip in sample_logs]
        if targets_list:
            events.extend(probe_network_targets(targets_list, site_code=args.site))
        ok, _, _ = _flush_events(
            args.server_url,
            args.site,
            events,
            retry_buffer,
            api_key=args.api_key,
            hmac_secret=args.hmac_secret,
            ca_bundle=args.ca_bundle,
            dry_run=args.dry_run,
        )
        return 0 if ok else 1

    bind_host, bind_port = _parse_listen_udp(args.listen_udp)
    interval_sec = max(int(args.interval), 1)
    stop_flag = {"stop": False}

    def _request_stop(_signum, _frame) -> None:
        stop_flag["stop"] = True

    if not args.once:
        signal.signal(signal.SIGTERM, _request_stop)
        signal.signal(signal.SIGINT, _request_stop)

    logger.info("Listening UDP Syslog on %s:%s (site=%s, interval=%ss)", bind_host, bind_port, args.site, interval_sec)
    while not stop_flag["stop"]:
        _, events = run_udp_collector_once(
            bind_host,
            bind_port,
            args.site,
            timeout_sec=min(float(interval_sec), 2.0) if args.once else float(interval_sec),
        )
        if targets_list:
            events.extend(probe_network_targets(targets_list, site_code=args.site))
        ok, _, _ = _flush_events(
            args.server_url,
            args.site,
            events,
            retry_buffer,
            api_key=args.api_key,
            hmac_secret=args.hmac_secret,
            ca_bundle=args.ca_bundle,
            dry_run=args.dry_run,
        )
        if args.once:
            return 0 if ok else 1

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
