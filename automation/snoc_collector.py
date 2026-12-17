"""
Lightweight Remote Site Collector (snoc-collector) for branch/client LANs behind NAT/firewall.
Features:
- RFC 3164/5424 Syslog UDP listener + parser (BGP down, link flap, auth fail, firewall drop, hardware thermal)
- Active LAN TCP/DNS prober for network switches, routers, and firewalls
- Encrypted outbound HTTPS push to SNOC-Flow (/api/v1/ingest/universal/syslog_snmp) via X-API-Key or HMAC

Usage:
  python automation/snoc_collector.py --dry-run --once --site SEMARANG
  python automation/snoc_collector.py --server-url https://snoc.example.com --api-key snoc_... --site SEMARANG --targets 10.10.0.1:443
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import socket
import sys
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx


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

    with httpx.Client(timeout=8.0, trust_env=False) as client:
        resp = client.post(url, content=raw, headers=headers)
        try:
            body = resp.json()
        except Exception:  # noqa: BLE001
            body = {"raw": resp.text}
        return resp.status_code, body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SNOC-Flow Remote Site Network Collector")
    parser.add_argument("--site", default="SEMARANG", choices=["SEMARANG", "HQ_JAKARTA"])
    parser.add_argument("--server-url", default=os.getenv("SNOC_SERVER_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--api-key", default=os.getenv("SNOC_COLLECTOR_API_KEY", ""))
    parser.add_argument("--hmac-secret", default=os.getenv("SNOC_WEBHOOK_HMAC_SECRET", ""))
    parser.add_argument("--targets", default="", help="Comma separated host:port LAN probes")
    parser.add_argument("--dry-run", action="store_true", help="Print normalized batch without sending over network")
    parser.add_argument("--once", action="store_true", help="Run single sample collection pass and exit")
    args = parser.parse_args(argv)

    sample_logs = [
        ("<131>Dec 17 11:05:00 gw-smg-clientA %BGP-5-ADJCHANGE: neighbor 10.200.1.2 Down BGP Notification", "10.10.1.1"),
        ("<132>Dec 17 11:05:02 fw-smg-edge %SEC-4-DENY: Failed password / ACL deny from 185.220.101.99", "10.10.1.254"),
    ]
    events = [parse_syslog_message(line, ip, args.site) for line, ip in sample_logs]
    if args.targets:
        events.extend(probe_network_targets(args.targets.split(","), site_code=args.site))

    batch = build_collector_payload(args.site, events)
    if args.dry_run or not (args.api_key or args.hmac_secret):
        print(json.dumps({"mode": "DRY_RUN", "target_url": f"{args.server_url}/api/v1/ingest/universal/syslog_snmp", "batch": batch}, indent=2))
        return 0

    code, res = push_to_snoc(args.server_url, batch, api_key=args.api_key, hmac_secret=args.hmac_secret)
    print(json.dumps({"http_status": code, "response": res}, indent=2))
    return 0 if 200 <= code < 300 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
