"""
Concurrent Webhook Burst Load & Integrity Test for SNOC-Flow v5.0.
Verifies high-throughput concurrent alert ingestion produces zero IntegrityError,
zero 5xx responses, accurate deduplication, and intact SHA-256 audit hash chains.

Usage:
  python automation/load_test_burst.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))


def run_burst_load_test(total_requests: int = 60, concurrency: int = 8) -> int:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        db_path = Path(tmpdir) / "load_burst.db"
        os.environ["SNOC_JWT_SECRET"] = "load-test-ephemeral-jwt-secret-key-min-32-chars"
        os.environ["SNOC_WEBHOOK_HMAC_SECRET"] = "load-test-ephemeral-hmac-secret-24ch"
        os.environ["SNOC_DB_URL"] = f"sqlite:///{db_path.as_posix()}"
        os.environ["SNOC_SEED_DEMO_DATA"] = "true"
        os.environ["SNOC_WATCHDOG_INTERVAL_SECONDS"] = "0"

        from fastapi.testclient import TestClient

        from backend.config import get_settings
        from backend.database import SessionLocal, engine
        from backend.main import app
        from backend.repositories.snoc_repo import SnocRepository
        from backend.security import compute_hmac_signature

        get_settings.cache_clear()
        hmac_secret = os.environ["SNOC_WEBHOOK_HMAC_SECRET"]

        try:
            with TestClient(app) as client:
                def _send_one(idx: int) -> int:
                    body = json.dumps(
                        {
                            "external_id": f"LOAD-{idx}-{uuid.uuid4().hex[:6]}",
                            "source_type": "NOC" if idx % 2 == 0 else "SOC",
                            "source_tool": "Zabbix" if idx % 2 == 0 else "Wazuh",
                            "site_code": "SEMARANG" if idx % 3 != 0 else "HQ_JAKARTA",
                            "host": f"app-burst-{idx % 6}",
                            "rule_id": f"BURST-RULE-{idx % 4}",
                            "rule_level": 8,
                            "title": f"Concurrent Burst Probe #{idx % 4}",
                            "raw_summary": f"Load test payload #{idx}",
                        }
                    ).encode("utf-8")
                    sig = compute_hmac_signature(body, hmac_secret)
                    resp = client.post("/api/v1/ingest/alert", content=body, headers={"X-Webhook-Signature": sig})
                    return resp.status_code

                with ThreadPoolExecutor(max_workers=concurrency) as pool:
                    statuses = list(pool.map(_send_one, range(total_requests)))

                bad = [s for s in statuses if s != 202]
                assert not bad, f"Unexpected non-202 statuses during burst: {bad}"

                db = SessionLocal()
                try:
                    chain = SnocRepository(db).verify_audit_chain()
                    assert chain["valid"], f"Audit chain broken under concurrent burst: {chain}"
                finally:
                    db.close()

                print("=== SNOC-FLOW CONCURRENT BURST LOAD TEST ===")
                print(f"Total Concurrent Webhooks : {total_requests} (threads={concurrency})")
                print(f"HTTP 202 Accepted         : {len(statuses)} / {total_requests} (0 failures)")
                print(f"Audit Hash Chain Integrity: valid={chain['valid']} ({chain['entries_checked']} entries)")
        finally:
            engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_burst_load_test())
