"""
Standalone Production-Pattern Middleware Connector:
Wazuh Webhook JSON -> HMAC-SHA256 Verification -> Redis/In-Memory SETNX Deduplication
-> CMDB & Runbook Enrichment -> Exponential Backoff Retry -> GLPI REST API (+ DLQ Fallback).

Run `--dry-run` locally without external Redis/RabbitMQ/GLPI to verify full pipeline behavior.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


@dataclass
class RetryConfig:
    max_attempts: int = 3
    base_delay_sec: float = 0.2


@dataclass
class ConnectorState:
    dedup_store: dict[str, tuple[str, float]] = field(default_factory=dict)
    tickets_created: dict[str, dict[str, Any]] = field(default_factory=dict)
    dlq: list[dict[str, Any]] = field(default_factory=list)


CMDB_DIRECTORY = {
    "app-cx-smg-01": {"owner": "App Reliability Team", "vlan": "VLAN-10-ClientA"},
    "gw-smg-clientA": {"owner": "Network Lead Semarang", "vlan": "VLAN-10-ClientA"},
    "db-cx-smg-02": {"owner": "DBA Operations", "vlan": "VLAN-20-ClientB"},
}

RUNBOOK_DIRECTORY = {
    "5712": "RB-002: SSH Brute-Force Triase + Allowlist Check",
    "100105": "RB-002B: Kompromi Sukses Pasca Brute-Force (Cabut Sesi & Reset)",
    "9501": "RB-001: CPU/Memory Saturation & SNOC Correlation Check",
}


def compute_hmac(raw_bytes: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()


def verify_hmac(raw_bytes: bytes, provided_sig: str, secret: str) -> bool:
    expected = compute_hmac(raw_bytes, secret)
    cleaned = provided_sig.replace("sha256=", "").strip()
    return hmac.compare_digest(expected, cleaned)


def make_dedup_key(host: str, rule_id: str, window_sec: int = 600, now_ts: Optional[float] = None) -> str:
    ts = now_ts if now_ts is not None else time.time()
    bucket = int(ts // window_sec)
    raw = f"{host.lower()}|{rule_id}|{bucket}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def setnx_dedup(state: ConnectorState, dedup_key: str, ticket_code: str, ttl_sec: int = 600, now_ts: Optional[float] = None) -> Optional[str]:
    """Simulate atomic Redis SETNX + TTL; returns existing ticket_code if duplicate."""
    ts = now_ts if now_ts is not None else time.time()
    existing = state.dedup_store.get(dedup_key)
    if existing and existing[1] > ts:
        return existing[0]
    state.dedup_store[dedup_key] = (ticket_code, ts + ttl_sec)
    return None


def enrich_alert(alert: dict[str, Any]) -> dict[str, Any]:
    host = alert["agent"]["name"]
    rule_id = str(alert["rule"]["id"])
    cmdb = CMDB_DIRECTORY.get(host, {"owner": "Site Operations Lead", "vlan": "VLAN-UNMAPPED"})
    runbook = RUNBOOK_DIRECTORY.get(rule_id, "RB-GEN: Standard SNOC Triage")
    return {
        "title": f"[{rule_id}] {alert['rule']['description']} on {host}",
        "host": host,
        "client_vlan": cmdb["vlan"],
        "asset_owner": cmdb["owner"],
        "runbook": runbook,
        "level": alert["rule"]["level"],
        "src_ip": alert.get("data", {}).get("srcip"),
    }


def post_with_backoff_to_glpi(
    payload: dict[str, Any],
    transport: Callable[[dict[str, Any]], str],
    retry: RetryConfig,
) -> tuple[bool, Optional[str], Optional[str]]:
    """Send ticket to GLPI REST API with bounded exponential backoff + jitter."""
    last_err = None
    for attempt in range(retry.max_attempts):
        try:
            ticket_code = transport(payload)
            return True, ticket_code, None
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
            if attempt < retry.max_attempts - 1:
                sleep_sec = retry.base_delay_sec * (2**attempt) + random.uniform(0, 0.05)
                time.sleep(sleep_sec)
    return False, None, last_err


def process_wazuh_event(
    raw_body: bytes,
    signature_header: str,
    hmac_secret: str,
    state: ConnectorState,
    transport: Callable[[dict[str, Any]], str],
    retry: Optional[RetryConfig] = None,
) -> dict[str, Any]:
    """Full reliability pipeline for a single Wazuh alert event."""
    if not verify_hmac(raw_body, signature_header, hmac_secret):
        return {"status": "REJECTED_INVALID_SIGNATURE"}

    alert = json.loads(raw_body.decode("utf-8"))
    enriched = enrich_alert(alert)
    rule_id = str(alert["rule"]["id"])
    dedup_key = make_dedup_key(enriched["host"], rule_id)

    existing_ticket = state.dedup_store.get(dedup_key)
    if existing_ticket and existing_ticket[1] > time.time():
        ticket_code = existing_ticket[0]
        state.tickets_created[ticket_code]["event_count"] += 1
        return {"status": "DEDUPLICATED_UPDATE", "ticket_code": ticket_code}

    cfg = retry or RetryConfig()
    ok, ticket_code, error_msg = post_with_backoff_to_glpi(enriched, transport, cfg)
    if not ok or not ticket_code:
        state.dlq.append({"dedup_key": dedup_key, "payload": enriched, "error": error_msg})
        return {"status": "ROUTED_TO_DLQ", "error": error_msg}

    setnx_dedup(state, dedup_key, ticket_code)
    state.tickets_created[ticket_code] = {**enriched, "event_count": 1}
    return {"status": "TICKET_CREATED", "ticket_code": ticket_code}


def run_dry_run_self_test() -> int:
    """Self-test simulating 15 burst SSH brute-force alerts + 1 transient API failure + DLQ fallback."""
    secret = os.environ.get("SNOC_WEBHOOK_HMAC_SECRET", "local-dry-run-ephemeral-hmac-key")
    state = ConnectorState()
    counter = {"n": 0, "flaky_calls": 0}

    def healthy_glpi_mock(_payload: dict[str, Any]) -> str:
        counter["n"] += 1
        return f"GLPI-2026-{counter['n']:04d}"

    sample_alert = {
        "agent": {"name": "app-cx-smg-01"},
        "rule": {"id": "5712", "level": 10, "description": "SSHD brute force trying to access server"},
        "data": {"srcip": "203.0.113.50"},
    }
    raw = json.dumps(sample_alert).encode("utf-8")
    sig = compute_hmac(raw, secret)

    outcomes = []
    for _ in range(15):
        outcomes.append(
            process_wazuh_event(raw, sig, secret, state, healthy_glpi_mock, RetryConfig(max_attempts=2, base_delay_sec=0.01))
        )

    bad_sig_result = process_wazuh_event(raw, "bad-signature", secret, state, healthy_glpi_mock)

    def failing_glpi_mock(_payload: dict[str, Any]) -> str:
        counter["flaky_calls"] += 1
        raise TimeoutError("GLPI API 504 Gateway Timeout")

    dlq_alert = {
        "agent": {"name": "db-cx-smg-02"},
        "rule": {"id": "100105", "level": 13, "description": "Critical SSH Compromise after Brute Force"},
        "data": {"srcip": "198.51.100.77"},
    }
    dlq_raw = json.dumps(dlq_alert).encode("utf-8")
    dlq_sig = compute_hmac(dlq_raw, secret)
    dlq_res = process_wazuh_event(
        dlq_raw, dlq_sig, secret, state, failing_glpi_mock, RetryConfig(max_attempts=3, base_delay_sec=0.01)
    )

    print("=== WAZUH -> GLPI CONNECTOR DRY-RUN VERIFICATION ===")
    print(f"Burst 15 alerts -> Tiket GLPI unik dibuat : {len(state.tickets_created)} (status pertama: {outcomes[0]['status']}, selanjutnya: {outcomes[-1]['status']})")
    print(f"Event terdeduplikasi ke tiket aktif      : {state.tickets_created['GLPI-2026-0001']['event_count']} events")
    print(f"Pengujian HMAC salah ditolak            : {bad_sig_result['status']}")
    print(f"Simulasi GLPI timeout (3x backoff)      : {dlq_res['status']} | DLQ count={len(state.dlq)}")

    assert len(state.tickets_created) == 1
    assert state.tickets_created["GLPI-2026-0001"]["event_count"] == 15
    assert bad_sig_result["status"] == "REJECTED_INVALID_SIGNATURE"
    assert dlq_res["status"] == "ROUTED_TO_DLQ" and len(state.dlq) == 1
    print("DRY-RUN SELF-TEST LULUS.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Wazuh -> RabbitMQ/Redis Dedup -> GLPI Connector")
    parser.add_argument("--dry-run", action="store_true", help="Jalankan simulasi pipeline lengkap tanpa dependency eksternal")
    args = parser.parse_args()
    if args.dry_run:
        return run_dry_run_self_test()
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
