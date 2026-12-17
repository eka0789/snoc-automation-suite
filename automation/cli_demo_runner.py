"""
CLI Demo Runner: Menjalankan seluruh 4 Case Problem NOC/SOC/SNOC secara end-to-end
melalui FastAPI TestClient menggunakan database SQLite terisolasi & secret uji sementara.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))


def run_cli_demo() -> int:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        db_path = Path(tmpdir) / "cli_demo.db"
        os.environ["SNOC_JWT_SECRET"] = "cli-demo-ephemeral-jwt-secret-key-min-32-chars"
        os.environ["SNOC_WEBHOOK_HMAC_SECRET"] = "cli-demo-ephemeral-hmac-secret-24ch"
        os.environ["SNOC_DB_URL"] = f"sqlite:///{db_path.as_posix()}"
        os.environ["SNOC_SEED_DEMO_DATA"] = "true"
        os.environ["SNOC_DEMO_PASSWORD"] = "SnocDemo!2026"

        from fastapi.testclient import TestClient

        from backend.config import get_settings
        from backend.database import engine
        from backend.main import app

        get_settings.cache_clear()

        try:
            with TestClient(app) as client:
                login_res = client.post(
                    "/api/v1/auth/login",
                    json={"email": "supervisor@transcosmos.local", "password": "SnocDemo!2026"},
                )
                assert login_res.status_code == 200, login_res.text
                csrf_token = login_res.cookies.get("snoc_csrf_token", "")
                if csrf_token:
                    client.headers["X-CSRF-Token"] = csrf_token

                print("=" * 72)
                print("SNOC-FLOW CLI AUTOMATION PROOF (PT TRANSCOSMOS INDONESIA CASE SUITE)")
                print("=" * 72)

                for case_id in [
                    "case1_alert_storm",
                    "case2_snoc_correlation",
                    "case3_guardrail_safety",
                    "case4_ops_audit_drift",
                    "case5_dlq_and_sla_watchdog",
                    "case6_full_v3_workflows_mute_ledger",
                    "case7_v4_fullstack_vm_devsecops",
                    "case8_v5_change_shadow_pir_queue",
                    "case9_v6_universal_connectors_cloud_network",
                ]:
                    res = client.post(f"/api/v1/simulator/run/{case_id}")
                    assert res.status_code == 200, res.text
                    data = res.json()
                    print(f"\n[{data['title']}]")
                    print(f"  Before (Manual)   : {data['before_manual']}")
                    print(f"  After  (Otomasi)  : {data['after_automated']}")

                summary = client.get("/api/v1/dashboard/summary").json()
                chain = client.get("/api/v1/ledger/verify-chain").json()
                print("\n" + "-" * 72)
                print("RINGKASAN KPI AKHIR PASCA-OTOMASI (v6.0):")
                print(f"  Total Alert Masuk          : {summary['total_alerts']}")
                print(f"  Alert Terdeduplikasi       : {summary['deduplicated_alerts']} ({summary['noise_reduction_pct']}% noise reduction)")
                print(f"  Alert Diredam Mute Window  : {summary['suppressed_maintenance_alerts']}")
                print(f"  Tiket Terbuka / P1-P2      : {summary['open_tickets']} terbuka / {summary['active_p1_p2']} P1-P2")
                print(f"  Korelasi Silang SNOC       : {summary['correlated_snoc_incidents']} insiden")
                print(f"  MTTD / MTTA / MTTR         : {summary['mttd_minutes']} / {summary['mtta_minutes']} / {summary['mttr_minutes']} menit")
                print(f"  SLA / OLA Compliance       : {summary['sla_compliance_pct']}% SLA / {summary['ola_compliance_pct']}% OLA")
                print(f"  Synthetic Monitors         : {summary['monitors_healthy']}/{summary['monitors_total']} healthy ({summary['monitors_down']} down)")
                print(f"  CVE Critical/High & CAPA   : {summary['vulns_critical_high']} CVE C/H ({summary['vulns_sla_breached']} SLA breach) | {summary['capa_open']} CAPA")
                print(f"  ITIL Changes / Shadow IT   : {summary['recent_changes_count']} changes | {summary['shadow_assets_unmanaged']} unmanaged Shadow IT")
                print(f"  Universal Connectors Aktif : {summary['connectors_active']} konektor terdaftar")
                print(f"  Allowlist Anti-Outage Save : {summary['blocked_allowlist_saves']} aksi berbahaya ditahan")
                print(f"  Menunggu Approval SPV      : {summary['pending_guardrails']} aksi")
                print(f"  Integritas RCA Hash Ledger : valid={chain['valid']} ({chain['entries_checked']} entri)")
                print(f"  Skor Kesiapan Audit ISO    : {summary['audit_readiness_pct']}%")
                print("=" * 72)
        finally:
            engine.dispose()

    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli_demo())
