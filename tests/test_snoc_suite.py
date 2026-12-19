"""
Comprehensive Integration & Negative Security Test Suite for SNOC-Flow.
Covers all 4 NOC/SOC/SNOC Case Problems + OWASP Auth/RBAC/Anti-IDOR/HMAC/RateLimit/Headers.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

TEST_JWT_SECRET = "test-suite-ephemeral-jwt-secret-key-min-32-chars"
TEST_HMAC_SECRET = "test-suite-ephemeral-hmac-secret-24ch"
TEST_DEMO_PASS = "SnocDemo!2026"


class SnocAutomationSuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        db_path = Path(cls._tmpdir.name) / "test_snoc.db"
        os.environ["SNOC_JWT_SECRET"] = TEST_JWT_SECRET
        os.environ["SNOC_WEBHOOK_HMAC_SECRET"] = TEST_HMAC_SECRET
        os.environ["SNOC_DB_URL"] = f"sqlite:///{db_path.as_posix()}"
        os.environ["SNOC_SEED_DEMO_DATA"] = "true"
        os.environ["SNOC_DEMO_PASSWORD"] = TEST_DEMO_PASS
        os.environ["SNOC_RATE_LIMIT_LOGIN_PER_MIN"] = "5"
        os.environ["SNOC_MAX_AUTO_ACTIONS_PER_HOUR"] = "5"
        os.environ["SNOC_WATCHDOG_INTERVAL_SECONDS"] = "0"
        os.environ["SNOC_EXECUTION_MODE"] = "DRY_RUN"

        from fastapi import HTTPException
        from fastapi.testclient import TestClient

        from backend.config import get_settings
        from backend.database import engine
        from backend.main import app
        from backend.security import compute_hmac_signature, login_rate_limiter, validate_outbound_url

        get_settings.cache_clear()
        cls.TestClient = TestClient
        cls.app = app
        cls.engine = engine
        cls.get_settings = staticmethod(get_settings)
        cls.HTTPException = HTTPException
        cls.validate_outbound_url = staticmethod(validate_outbound_url)
        cls.compute_hmac = staticmethod(compute_hmac_signature)
        cls.rate_limiter = login_rate_limiter

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.dispose()
        cls._tmpdir.cleanup()

    def setUp(self) -> None:
        self.rate_limiter.reset()

    def _login(self, client, email: str, password: str = TEST_DEMO_PASS, totp_code: str | None = None) -> dict:
        payload = {"email": email, "password": password}
        if totp_code:
            payload["totp_code"] = totp_code
        res = client.post("/api/v1/auth/login", json=payload)
        self.assertEqual(res.status_code, 200, res.text)
        csrf = res.cookies.get("snoc_csrf_token") or res.json().get("csrf_token")
        if csrf:
            client.headers["X-CSRF-Token"] = csrf
        return res.json()

    def test_01_security_headers_and_health(self) -> None:
        with self.TestClient(self.app) as client:
            res = client.get("/api/v1/health")
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json()["status"], "ok")
            self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(res.headers.get("x-frame-options"), "DENY")
            self.assertIn("script-src 'self'", res.headers.get("content-security-policy", ""))
            self.assertIn("object-src 'none'", res.headers.get("content-security-policy", ""))
            self.assertEqual(res.headers.get("referrer-policy"), "strict-origin-when-cross-origin")

            idx = client.get("/")
            self.assertEqual(idx.status_code, 200)
            self.assertIn("SNOC-Flow", idx.text)

    def test_02_negative_unauthenticated_and_bad_hmac(self) -> None:
        with self.TestClient(self.app) as client:
            for endpoint in [
                ("GET", "/api/v1/dashboard/summary"),
                ("GET", "/api/v1/tickets"),
                ("GET", "/api/v1/guardrails"),
                ("GET", "/api/v1/ops/assets"),
                ("GET", "/api/v1/audit-logs"),
                ("POST", "/api/v1/simulator/run/case1_alert_storm"),
            ]:
                method, url = endpoint
                resp = client.request(method, url)
                self.assertEqual(resp.status_code, 401, f"Expected 401 for {method} {url}, got {resp.status_code}")

            body = json.dumps(
                {
                    "external_id": "W-UNAUTH-1",
                    "source_type": "SOC",
                    "source_tool": "Wazuh",
                    "site_code": "SEMARANG",
                    "host": "app-cx-smg-01",
                    "rule_id": "WAZUH-5712",
                    "rule_level": 10,
                    "title": "Test Unauthorized Webhook",
                    "raw_summary": "Should be rejected",
                }
            ).encode("utf-8")
            missing_sig = client.post("/api/v1/ingest/alert", content=body)
            self.assertEqual(missing_sig.status_code, 401)
            bad_sig = client.post(
                "/api/v1/ingest/alert",
                content=body,
                headers={"X-Webhook-Signature": "deadbeef"},
            )
            self.assertEqual(bad_sig.status_code, 401)

    def test_03_negative_mass_assignment_and_rate_limit(self) -> None:
        with self.TestClient(self.app) as client:
            self._login(client, "supervisor@transcosmos.local")
            tickets = client.get("/api/v1/tickets").json()
            tid = tickets[0]["id"]
            # Extra unknown field in ticket update must fail with 422
            mass_assign = client.patch(
                f"/api/v1/tickets/{tid}/status",
                json={"status": "RESOLVED", "role": "MANAGER", "site_code": "ALL"},
            )
            self.assertEqual(mass_assign.status_code, 422)

            # Rate limiting login after 5 attempts from same IP+email
            self.rate_limiter.reset()
            for _ in range(5):
                r = client.post(
                    "/api/v1/auth/login",
                    json={"email": "victim@transcosmos.local", "password": "WrongPassword123!"},
                )
                self.assertEqual(r.status_code, 401)
            blocked = client.post(
                "/api/v1/auth/login",
                json={"email": "victim@transcosmos.local", "password": "WrongPassword123!"},
            )
            self.assertEqual(blocked.status_code, 429)

    def test_04_negative_rbac_and_cross_site_idor(self) -> None:
        with self.TestClient(self.app) as client_spv, self.TestClient(self.app) as client_l1, self.TestClient(
            self.app
        ) as client_hq:
            self._login(client_spv, "supervisor@transcosmos.local")
            self._login(client_l1, "l1.operator@transcosmos.local")
            self._login(client_hq, "hq.operator@transcosmos.local")

            # Supervisor runs Case 3 to create a PENDING_APPROVAL guardrail in SEMARANG
            sim3 = client_spv.post("/api/v1/simulator/run/case3_guardrail_safety")
            self.assertEqual(sim3.status_code, 200)

            smg_guardrails = client_spv.get("/api/v1/guardrails").json()
            pending = [g for g in smg_guardrails if g["status"] == "PENDING_APPROVAL"]
            self.assertTrue(pending)
            gid = pending[0]["id"]
            smg_ticket_id = pending[0]["ticket_id"]

            # L1 operator (same site) MUST get 403 when trying to approve guardrail or reset demo
            l1_approve = client_l1.post(
                f"/api/v1/guardrails/{gid}/decision",
                json={"decision": "APPROVE", "note": "L1 trying privilege escalation"},
            )
            self.assertEqual(l1_approve.status_code, 403)
            l1_reset = client_l1.post("/api/v1/simulator/reset")
            self.assertEqual(l1_reset.status_code, 403)

            # HQ_JAKARTA operator MUST get 403 when accessing SEMARANG ticket/handover/guardrail (anti-IDOR)
            idor_ticket = client_hq.get(f"/api/v1/tickets/{smg_ticket_id}")
            self.assertEqual(idor_ticket.status_code, 403)
            idor_patch = client_hq.patch(
                f"/api/v1/tickets/{smg_ticket_id}/status",
                json={"status": "RESOLVED"},
            )
            self.assertEqual(idor_patch.status_code, 403)
            idor_guardrail = client_hq.post(
                "/api/v1/guardrails/request",
                json={
                    "ticket_id": smg_ticket_id,
                    "action_type": "BLOCK_IP_FORTIGATE",
                    "target": "198.51.100.88",
                    "reason": "Cross site IDOR probe",
                    "ttl_hours": 2,
                },
            )
            self.assertEqual(idor_guardrail.status_code, 403)
            idor_handover = client_hq.post(
                "/api/v1/ops/handovers",
                json={
                    "site_code": "SEMARANG",
                    "shift_from": "PAGI",
                    "shift_to": "SIANG",
                    "active_incidents_summary": "Cross-site attempt",
                    "sla_risk_summary": "None",
                    "scheduled_changes": "None",
                    "watchlist_hosts": "None",
                },
            )
            self.assertEqual(idor_handover.status_code, 403)

    def test_05_case1_to_case4_automation_and_guardrail_lifecycle(self) -> None:
        with self.TestClient(self.app) as client:
            self._login(client, "supervisor@transcosmos.local")
            reset_res = client.post("/api/v1/simulator/reset")
            self.assertEqual(reset_res.status_code, 200)

            # Case 1: 25 burst alerts -> 2 deduplicated tickets
            c1 = client.post("/api/v1/simulator/run/case1_alert_storm")
            self.assertEqual(c1.status_code, 200)
            self.assertEqual(c1.json()["metrics"]["ingested"], 25)
            self.assertEqual(c1.json()["metrics"]["created_tickets"], 2)
            self.assertEqual(c1.json()["metrics"]["deduplicated"], 23)

            # Case 2: NOC + SOC cross-correlation -> P1 SNOC_CORRELATED
            c2 = client.post("/api/v1/simulator/run/case2_snoc_correlation")
            self.assertEqual(c2.status_code, 200)
            corr_tickets = client.get("/api/v1/tickets?category=SNOC_CORRELATED").json()
            self.assertTrue(len(corr_tickets) >= 1)
            self.assertEqual(corr_tickets[0]["severity"], "P1")

            # Case 3: Allowlist blocks Office NAT, attacker waits Supervisor Approve & Rollback
            c3 = client.post("/api/v1/simulator/run/case3_guardrail_safety")
            self.assertEqual(c3.status_code, 200)
            self.assertEqual(c3.json()["metrics"]["nat_status"], "BLOCKED_BY_ALLOWLIST")
            self.assertEqual(c3.json()["metrics"]["attacker_status"], "PENDING_APPROVAL")

            guardrails = client.get("/api/v1/guardrails").json()
            pending_attacker = [g for g in guardrails if g["target"] == "198.51.100.77" and g["status"] == "PENDING_APPROVAL"][0]

            approved = client.post(
                f"/api/v1/guardrails/{pending_attacker['id']}/decision",
                json={"decision": "APPROVE", "note": "IP penyerang terverifikasi di auth.log"},
            )
            self.assertEqual(approved.status_code, 200)
            self.assertEqual(approved.json()["status"], "APPROVED_EXECUTED")

            rolled_back = client.post(
                f"/api/v1/guardrails/{pending_attacker['id']}/decision",
                json={"decision": "ROLLBACK", "note": "Selesai masa isolasi dan divalidasi aman"},
            )
            self.assertEqual(rolled_back.status_code, 200)
            self.assertEqual(rolled_back.json()["status"], "ROLLED_BACK")

            # Case 4: Dead agent + SSH drift + handover draft & written confirmation
            c4 = client.post("/api/v1/simulator/run/case4_ops_audit_drift")
            self.assertEqual(c4.status_code, 200)
            handovers = client.get("/api/v1/ops/handovers").json()
            pending_ho = [h for h in handovers if h["status"] == "PENDING_CONFIRMATION"][0]
            confirmed = client.post(
                f"/api/v1/ops/handovers/{pending_ho['id']}/confirm",
                json={"note": "Shift malam menerima catatan watchlist"},
            )
            self.assertEqual(confirmed.status_code, 200)
            self.assertEqual(confirmed.json()["status"], "CONFIRMED")

            # Compliance markdown export & valid HMAC webhook check
            dl = client.get("/api/v1/ops/compliance-report/download")
            self.assertEqual(dl.status_code, 200)
            self.assertIn("attachment", dl.headers.get("content-disposition", ""))
            self.assertIn("Laporan Bukti Kepatuhan", dl.text)

            raw_webhook = json.dumps(
                {
                    "external_id": "WH-TEST-99",
                    "source_type": "SOC",
                    "source_tool": "Wazuh",
                    "site_code": "HQ_JAKARTA",
                    "host": "app-hq-01",
                    "src_ip": "192.0.2.55",
                    "rule_id": "WAZUH-5712",
                    "rule_level": 10,
                    "title": "Uji Webhook HMAC Valid",
                    "raw_summary": "Payload terautentikasi HMAC-SHA256.",
                }
            ).encode("utf-8")
            sig = self.compute_hmac(raw_webhook, TEST_HMAC_SECRET)
            wh_res = client.post("/api/v1/ingest/alert", content=raw_webhook, headers={"X-Webhook-Signature": sig})
            self.assertEqual(wh_res.status_code, 202)
            self.assertEqual(wh_res.json()["action"], "CREATED_TICKET")

    def test_06_refresh_token_rotation_and_reuse_detection(self) -> None:
        with self.TestClient(self.app) as client:
            self._login(client, "manager@transcosmos.local")
            old_refresh = client.cookies.get("snoc_refresh_token")
            self.assertTrue(old_refresh)

            r1 = client.post("/api/v1/auth/refresh")
            self.assertEqual(r1.status_code, 200)
            client.headers["X-CSRF-Token"] = r1.json().get("csrf_token", "")
            new_refresh = client.cookies.get("snoc_refresh_token")
            self.assertNotEqual(old_refresh, new_refresh)

            # Attempt to replay old rotated refresh token -> must return 401 reuse detection
            client.cookies.set("snoc_refresh_token", old_refresh)
            replay = client.post("/api/v1/auth/refresh")
            self.assertEqual(replay.status_code, 401)

    def test_07_case5_watchdog_dlq_chatops_and_prometheus(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as l1:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(l1, "l1.operator@transcosmos.local")

            spv.post("/api/v1/simulator/reset")
            c5 = spv.post("/api/v1/simulator/run/case5_dlq_and_sla_watchdog")
            self.assertEqual(c5.status_code, 200)
            metrics = c5.json()["metrics"]
            self.assertGreaterEqual(metrics["auto_reverted"], 1)
            self.assertGreaterEqual(metrics["sla_escalated"], 1)

            guardrails = spv.get("/api/v1/guardrails").json()
            self.assertTrue(any(g["status"] == "EXPIRED_AUTO_REVERTED" for g in guardrails))

            tickets = spv.get("/api/v1/tickets").json()
            self.assertTrue(any(t["sla_breached"] is True for t in tickets))

            notifs = spv.get("/api/v1/ops/notifications").json()
            self.assertTrue(any("[SLA BREACH]" in n["title"] and n["status"] == "DRY_RUN_LOGGED" for n in notifs))

            dlq_id = metrics["dlq_id"]
            # L1 cannot replay DLQ -> 403
            l1_replay = l1.post(f"/api/v1/ops/dlq/{dlq_id}/replay")
            self.assertEqual(l1_replay.status_code, 403)

            # Supervisor replays DLQ -> 200 REPLAYED
            spv_replay = spv.post(f"/api/v1/ops/dlq/{dlq_id}/replay")
            self.assertEqual(spv_replay.status_code, 200)
            self.assertEqual(spv_replay.json()["status"], "REPLAYED")

            # Prometheus /metrics endpoint exposes live gauges
            prom = spv.get("/metrics")
            self.assertEqual(prom.status_code, 200)
            self.assertIn("snoc_open_tickets", prom.text)
            self.assertIn("snoc_dlq_pending", prom.text)

    def test_08_manager_allowlist_crud_and_four_eyes(self) -> None:
        with self.TestClient(self.app) as mgr, self.TestClient(self.app) as spv, self.TestClient(self.app) as l1:
            self._login(mgr, "manager@transcosmos.local")
            self._login(spv, "supervisor@transcosmos.local")
            self._login(l1, "l1.operator@transcosmos.local")

            new_entry = {"entry_type": "IP", "value": "10.50.0.10", "description": "SIP Trunk Gateway Protected"}
            self.assertEqual(l1.post("/api/v1/allowlist", json=new_entry).status_code, 403)
            self.assertEqual(spv.post("/api/v1/allowlist", json=new_entry).status_code, 403)

            created = mgr.post("/api/v1/allowlist", json=new_entry)
            self.assertEqual(created.status_code, 201)
            entry_id = created.json()["id"]

            # Proposing guardrail against newly added Allowlist IP -> BLOCKED_BY_ALLOWLIST
            spv.post("/api/v1/simulator/run/case1_alert_storm")
            smg_ticket = spv.get("/api/v1/tickets").json()[0]
            blocked = spv.post(
                "/api/v1/guardrails/request",
                json={
                    "ticket_id": smg_ticket["id"],
                    "action_type": "BLOCK_IP_FORTIGATE",
                    "target": "10.50.0.10",
                    "reason": "Test proteksi allowlist dinamis",
                    "ttl_hours": 4,
                },
            )
            self.assertEqual(blocked.status_code, 201)
            self.assertEqual(blocked.json()["status"], "BLOCKED_BY_ALLOWLIST")

            self.assertEqual(mgr.delete(f"/api/v1/allowlist/{entry_id}").status_code, 200)

            # Enforce Four-Eyes Segregation of Duties temporarily
            os.environ["SNOC_ENFORCE_FOUR_EYES"] = "true"
            self.get_settings.cache_clear()
            try:
                proposal = spv.post(
                    "/api/v1/guardrails/request",
                    json={
                        "ticket_id": smg_ticket["id"],
                        "action_type": "BLOCK_IP_FORTIGATE",
                        "target": "198.51.100.222",
                        "reason": "Test Four Eyes approval separation",
                        "ttl_hours": 2,
                    },
                )
                self.assertEqual(proposal.status_code, 201)
                gid = proposal.json()["id"]

                self_approve = spv.post(
                    f"/api/v1/guardrails/{gid}/decision",
                    json={"decision": "APPROVE", "note": "Self approve attempt"},
                )
                self.assertEqual(self_approve.status_code, 403)

                mgr_approve = mgr.post(
                    f"/api/v1/guardrails/{gid}/decision",
                    json={"decision": "APPROVE", "note": "Second-pair approval by Manager"},
                )
                self.assertEqual(mgr_approve.status_code, 200)
            finally:
                os.environ["SNOC_ENFORCE_FOUR_EYES"] = "false"
                self.get_settings.cache_clear()

    def test_09_anti_ssrf_csrf_and_webhook_replay(self) -> None:
        # 1. Anti-SSRF URL validator blocks metadata/loopback/private targets
        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:8000/admin",
            "https://localhost/webhook",
            "http://example.com/non-https",
        ]:
            with self.assertRaises(self.HTTPException) as ctx:
                self.validate_outbound_url(bad_url)
            self.assertEqual(ctx.exception.status_code, 400)

        self.assertEqual(
            self.validate_outbound_url("https://hooks.slack.com/services/demo"),
            "https://hooks.slack.com/services/demo",
        )

        # 2. CSRF Origin verification rejects untrusted cross-origin state mutation
        with self.TestClient(self.app) as client:
            self._login(client, "supervisor@transcosmos.local")
            csrf_blocked = client.post(
                "/api/v1/simulator/run/case1_alert_storm",
                headers={"Origin": "https://evil.attacker.example"},
            )
            self.assertEqual(csrf_blocked.status_code, 403)

            # 3. Webhook timestamp replay protection (>300s stale rejected -> 401; fresh accepted -> 202)
            payload = json.dumps(
                {
                    "external_id": "WH-REPLAY-1",
                    "source_type": "SOC",
                    "source_tool": "Wazuh",
                    "site_code": "HQ_JAKARTA",
                    "host": "gw-hq-core",
                    "src_ip": "192.0.2.88",
                    "rule_id": "WAZUH-5712",
                    "rule_level": 10,
                    "title": "Test Webhook Replay Timestamp",
                    "raw_summary": "Payload uji timestamp HMAC.",
                }
            ).encode("utf-8")

            stale_ts = str(int(time.time()) - 900)
            stale_sig = self.compute_hmac(f"{stale_ts}.".encode("utf-8") + payload, TEST_HMAC_SECRET)
            stale_res = client.post(
                "/api/v1/ingest/alert",
                content=payload,
                headers={"X-Webhook-Timestamp": stale_ts, "X-Webhook-Signature": stale_sig},
            )
            self.assertEqual(stale_res.status_code, 401)

            fresh_ts = str(int(time.time()))
            fresh_sig = self.compute_hmac(f"{fresh_ts}.".encode("utf-8") + payload, TEST_HMAC_SECRET)
            fresh_res = client.post(
                "/api/v1/ingest/alert",
                content=payload,
                headers={"X-Webhook-Timestamp": fresh_ts, "X-Webhook-Signature": fresh_sig},
            )
            self.assertEqual(fresh_res.status_code, 202)

    def test_10_yaml_workflows_and_enrichment(self) -> None:
        with self.TestClient(self.app) as client:
            self._login(client, "supervisor@transcosmos.local")
            client.post("/api/v1/simulator/reset")

            wf_res = client.get("/api/v1/workflows")
            self.assertEqual(wf_res.status_code, 200)
            wf_ids = [w["id"] for w in wf_res.json()["workflows"]]
            self.assertIn("wf-soc-bruteforce-enrich", wf_ids)
            self.assertIn("wf-noc-perf-diagnostics", wf_ids)
            self.assertIn("wf-compliance-drift-remediation", wf_ids)

            c6 = client.post("/api/v1/simulator/run/case6_full_v3_workflows_mute_ledger")
            self.assertEqual(c6.status_code, 200)
            metrics = c6.json()["metrics"]
            self.assertEqual(metrics["muted_action"], "SUPPRESSED_BY_MAINTENANCE")

            # Verify SOC ticket received Threat Intel (96/100) & Historical Recall, plus NOC VoIP Read-Only Diagnostics
            tickets = client.get("/api/v1/tickets").json()
            soc_t = [t for t in tickets if t["ticket_code"] == metrics["soc_ticket"]][0]
            soc_enr = json.loads(soc_t["enrichment_json"])
            self.assertEqual(soc_enr["threat_intel"]["abuse_score"], 96)
            self.assertIsNotNone(soc_enr["historical_guidance"])

            noc_t = [t for t in tickets if t["ticket_code"] == metrics["noc_ticket"]][0]
            noc_enr = json.loads(noc_t["enrichment_json"])
            self.assertEqual(noc_enr["noc_diagnostics"]["mode"], "READ_ONLY_SAFE")

            # Verify YAML Playbook auto-proposed a guardrail for malicious IP 198.51.100.77
            guardrails = client.get("/api/v1/guardrails").json()
            self.assertTrue(
                any(g["target"] == "198.51.100.77" and "yaml-workflow" in g["requested_by"] for g in guardrails)
            )

    def test_11_maintenance_mute_window_and_rbac(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as l1, self.TestClient(self.app) as hq:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(l1, "l1.operator@transcosmos.local")
            self._login(hq, "hq.operator@transcosmos.local")

            # L1 cannot create Maintenance Window -> 403
            l1_mw = l1.post(
                "/api/v1/ops/maintenance",
                json={"site_code": "SEMARANG", "target_scope": "vdi-agent-042", "reason": "L1 unauthorized", "duration_minutes": 30},
            )
            self.assertEqual(l1_mw.status_code, 403)

            # Cross-site HQ user cannot create Maintenance Window for SEMARANG -> 403 (even if role were SPV, L1 check fires first -> 403)
            hq_mw = hq.post(
                "/api/v1/ops/maintenance",
                json={"site_code": "SEMARANG", "target_scope": "vdi-agent-042", "reason": "Cross site attempt", "duration_minutes": 30},
            )
            self.assertEqual(hq_mw.status_code, 403)

            # Supervisor creates active Mute Window for vdi-agent-042 -> webhook alert muted cleanly
            created = spv.post(
                "/api/v1/ops/maintenance",
                json={"site_code": "SEMARANG", "target_scope": "vdi-agent-042", "reason": "Patching Endpoint VDI", "duration_minutes": 30},
            )
            self.assertEqual(created.status_code, 201)
            win_id = created.json()["id"]

            muted_payload = json.dumps(
                {
                    "external_id": "WH-MUTE-1",
                    "source_type": "NOC",
                    "source_tool": "Zabbix",
                    "site_code": "SEMARANG",
                    "host": "vdi-agent-042",
                    "rule_id": "ZABBIX-CPU-95",
                    "rule_level": 9,
                    "title": "CPU Spike during VDI Maintenance",
                    "raw_summary": "Should be suppressed by active maintenance window",
                }
            ).encode("utf-8")
            sig = self.compute_hmac(muted_payload, TEST_HMAC_SECRET)
            wh = spv.post("/api/v1/ingest/alert", content=muted_payload, headers={"X-Webhook-Signature": sig})
            self.assertEqual(wh.status_code, 202)
            self.assertEqual(wh.json()["action"], "SUPPRESSED_BY_MAINTENANCE")

            # Stop maintenance window cleanly -> L1 rejected 403, Supervisor succeeds 200
            self.assertEqual(l1.delete(f"/api/v1/ops/maintenance/{win_id}").status_code, 403)
            stopped = spv.delete(f"/api/v1/ops/maintenance/{win_id}")
            self.assertEqual(stopped.status_code, 200)
            self.assertFalse(stopped.json()["is_active"])

    def test_12_append_only_ledger_chain_and_recall(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as hq:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(hq, "hq.operator@transcosmos.local")

            smg_tickets = spv.get("/api/v1/tickets").json()
            target_ticket = smg_tickets[0]

            # Cross-site HQ user cannot append RCA to SEMARANG ticket -> 403
            hq_post = hq.post(
                "/api/v1/ledger",
                json={
                    "ticket_id": target_ticket["id"],
                    "root_cause_5whys": "Cross site IDOR probe",
                    "resolution_action": "Should fail 403",
                    "preventive_capa": "Site isolation",
                },
            )
            self.assertEqual(hq_post.status_code, 403)

            # Supervisor appends valid RCA 5 Whys -> verify SHA-256 hash chain passes
            appended = spv.post(
                "/api/v1/ledger",
                json={
                    "ticket_id": target_ticket["id"],
                    "root_cause_5whys": "Traffic backup meluap ke antrean VoIP VLAN-30 saat jam operasi.",
                    "resolution_action": "Pindahkan job backup ke 01:00 WIB dan aktifkan QoS DSCP EF.",
                    "preventive_capa": "Rate-limit sinkronisasi non-bisnis pada FortiGate.",
                },
            )
            self.assertEqual(appended.status_code, 201)
            self.assertTrue(len(appended.json()["entry_hash"]) == 64)

            verify = spv.get("/api/v1/ledger/verify-chain")
            self.assertEqual(verify.status_code, 200)
            self.assertTrue(verify.json()["valid"])
            self.assertGreaterEqual(verify.json()["entries_checked"], 2)

    def test_13_csrf_double_submit_and_hsts_and_public_config(self) -> None:
        with self.TestClient(self.app) as client:
            cfg = client.get("/api/v1/system/public-config")
            self.assertEqual(cfg.status_code, 200)
            self.assertTrue(cfg.json()["demo_mode"])
            self.assertEqual(cfg.json()["csrf_header"], "X-CSRF-Token")

            self._login(client, "supervisor@transcosmos.local")
            saved_csrf = client.headers.pop("X-CSRF-Token", None)
            try:
                no_csrf = client.post("/api/v1/simulator/run/case1_alert_storm")
                self.assertEqual(no_csrf.status_code, 403)
                self.assertIn("CSRF", no_csrf.json()["error"])
            finally:
                if saved_csrf:
                    client.headers["X-CSRF-Token"] = saved_csrf

            with_csrf = client.post("/api/v1/simulator/run/case1_alert_storm")
            self.assertEqual(with_csrf.status_code, 200)

        # Verify HSTS and demo_mode=False when SNOC_APP_ENV=production & SNOC_SECURE_COOKIES=true
        prev_env = os.environ.get("SNOC_APP_ENV")
        prev_sec = os.environ.get("SNOC_SECURE_COOKIES")
        try:
            os.environ["SNOC_APP_ENV"] = "production"
            os.environ["SNOC_SECURE_COOKIES"] = "true"
            self.get_settings.cache_clear()
            with self.TestClient(self.app) as prod_client:
                h = prod_client.get("/api/v1/health")
                self.assertEqual(h.status_code, 200)
                self.assertIn("max-age=31536000", h.headers.get("strict-transport-security", ""))
                pcfg = prod_client.get("/api/v1/system/public-config")
                self.assertFalse(pcfg.json()["demo_mode"])
                self.assertEqual(prod_client.get("/api/docs").status_code, 404)
        finally:
            if prev_env is None:
                os.environ.pop("SNOC_APP_ENV", None)
            else:
                os.environ["SNOC_APP_ENV"] = prev_env
            if prev_sec is None:
                os.environ.pop("SNOC_SECURE_COOKIES", None)
            else:
                os.environ["SNOC_SECURE_COOKIES"] = prev_sec
            self.get_settings.cache_clear()

    def test_14_metrics_auth_and_per_source_webhook_hmac(self) -> None:
        prev_tok = os.environ.get("SNOC_METRICS_TOKEN")
        prev_map = os.environ.get("SNOC_WEBHOOK_SECRETS_JSON")
        try:
            os.environ["SNOC_METRICS_TOKEN"] = "prom-scrape-secret-token-2026"
            os.environ["SNOC_WEBHOOK_SECRETS_JSON"] = json.dumps({"wazuh": "wazuh-only-hmac-secret-24ch"})
            self.get_settings.cache_clear()

            with self.TestClient(self.app) as client:
                self.assertEqual(client.get("/metrics").status_code, 401)
                self.assertEqual(
                    client.get("/metrics", headers={"Authorization": "Bearer wrong-token"}).status_code,
                    401,
                )
                ok_metrics = client.get("/metrics", headers={"Authorization": "Bearer prom-scrape-secret-token-2026"})
                self.assertEqual(ok_metrics.status_code, 200)
                self.assertIn("snoc_alerts_total", ok_metrics.text)

                body = json.dumps(
                    {
                        "external_id": "WH-PERSRC-1",
                        "source_type": "SOC",
                        "source_tool": "Wazuh",
                        "site_code": "SEMARANG",
                        "host": "app-cx-smg-01",
                        "rule_id": "WAZUH-5712",
                        "rule_level": 10,
                        "title": "Per-source HMAC check",
                        "raw_summary": "Wazuh source secret verification",
                    }
                ).encode("utf-8")

                wrong_secret_sig = self.compute_hmac(body, TEST_HMAC_SECRET)
                rej = client.post(
                    "/api/v1/ingest/alert",
                    content=body,
                    headers={"X-Webhook-Source": "wazuh", "X-Webhook-Signature": wrong_secret_sig},
                )
                self.assertEqual(rej.status_code, 401)

                wazuh_sig = self.compute_hmac(body, "wazuh-only-hmac-secret-24ch")
                acc = client.post(
                    "/api/v1/ingest/alert",
                    content=body,
                    headers={"X-Webhook-Source": "wazuh", "X-Webhook-Signature": wazuh_sig},
                )
                self.assertEqual(acc.status_code, 202)
        finally:
            if prev_tok is None:
                os.environ.pop("SNOC_METRICS_TOKEN", None)
            else:
                os.environ["SNOC_METRICS_TOKEN"] = prev_tok
            if prev_map is None:
                os.environ.pop("SNOC_WEBHOOK_SECRETS_JSON", None)
            else:
                os.environ["SNOC_WEBHOOK_SECRETS_JSON"] = prev_map
            self.get_settings.cache_clear()

    def test_15_ssrf_internal_connector_allowlist_and_vendor_adapters(self) -> None:
        from unittest.mock import MagicMock, patch

        from backend.adapters.connectors import (
            FortiGateContainmentAdapter,
            GlpiAdapter,
            build_chatops_payload,
        )
        from backend.database import SessionLocal

        # Private IP blocked by default, allowed ONLY when explicitly allowlisted; metadata ALWAYS blocked
        with self.assertRaises(self.HTTPException):
            self.validate_outbound_url("https://10.10.20.5/apirest.php", allow_http_dev=False)

        safe_internal = self.validate_outbound_url(
            "https://10.10.20.5/apirest.php",
            allow_http_dev=False,
            allowed_internal_hosts={"10.10.20.5"},
        )
        self.assertEqual(safe_internal, "https://10.10.20.5/apirest.php")

        with self.assertRaises(self.HTTPException):
            self.validate_outbound_url(
                "https://169.254.169.254/latest/meta-data/",
                allow_http_dev=False,
                allowed_internal_hosts={"169.254.169.254"},
            )

        teams_card = build_chatops_payload("TEAMS", "#snoc", "SEMARANG", "P1", "Critical Alert", "Detail")
        self.assertEqual(teams_card["@type"], "MessageCard")
        slack_card = build_chatops_payload("SLACK", "#snoc", "SEMARANG", "P1", "Critical Alert", "Detail")
        self.assertEqual(slack_card["blocks"][0]["type"], "header")

        env_backup = {
            k: os.environ.get(k)
            for k in [
                "SNOC_EXECUTION_MODE",
                "SNOC_ALLOWED_CONNECTOR_HOSTS",
                "SNOC_GLPI_API_URL",
                "SNOC_GLPI_APP_TOKEN",
                "SNOC_GLPI_USER_TOKEN",
                "SNOC_FORTIGATE_API_URL",
                "SNOC_FORTIGATE_API_TOKEN",
            ]
        }
        try:
            os.environ["SNOC_EXECUTION_MODE"] = "LIVE"
            os.environ["SNOC_ALLOWED_CONNECTOR_HOSTS"] = "10.10.20.5,10.10.20.6"
            os.environ["SNOC_GLPI_API_URL"] = "https://10.10.20.5/apirest.php"
            os.environ["SNOC_GLPI_APP_TOKEN"] = "glpi-app-tok"
            os.environ["SNOC_GLPI_USER_TOKEN"] = "glpi-user-tok"
            os.environ["SNOC_FORTIGATE_API_URL"] = "https://10.10.20.6"
            os.environ["SNOC_FORTIGATE_API_TOKEN"] = "fgt-bearer-tok"
            self.get_settings.cache_clear()

            mock_http = MagicMock()
            mock_http.__enter__.return_value = mock_http

            resp_init = MagicMock(status_code=200)
            resp_init.json.return_value = {"session_token": "sess-xyz"}
            resp_ok = MagicMock(status_code=200)
            mock_http.get.side_effect = [resp_init, resp_ok]
            mock_http.post.return_value = resp_ok

            db = SessionLocal()
            try:
                with patch("backend.adapters.connectors.httpx.Client", return_value=mock_http):
                    glpi_res = GlpiAdapter.sync_ticket(
                        db, "SEMARANG", {"ticket_code": "INC-2026-9001", "title": "GLPI Live Test", "severity": "P1"}
                    )
                    self.assertEqual(glpi_res, "LIVE_SYNCED")
                    self.assertTrue(any("/initSession" in str(c.args[0]) for c in mock_http.get.call_args_list))
                    self.assertTrue(any("/Ticket" in str(c.args[0]) for c in mock_http.post.call_args_list))

                    mock_http.post.reset_mock()
                    fgt_res = FortiGateContainmentAdapter.dispatch(
                        db, "SEMARANG", "BLOCK_IP_FORTIGATE", "198.51.100.77", "EXECUTE", 4
                    )
                    self.assertEqual(fgt_res, "LIVE_EXECUTED")
                    post_urls = [str(c.args[0]) for c in mock_http.post.call_args_list]
                    self.assertTrue(any("/api/v2/cmdb/firewall/address" in u for u in post_urls))
                    self.assertTrue(any("/api/v2/cmdb/firewall/addrgrp/" in u for u in post_urls))
            finally:
                db.close()
        finally:
            for k, v in env_backup.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            self.get_settings.cache_clear()

    def test_16_password_change_mfa_totp_and_user_management(self) -> None:
        from backend.security import compute_totp

        with self.TestClient(self.app) as mgr, self.TestClient(self.app) as l1:
            self._login(mgr, "manager@transcosmos.local")
            self._login(l1, "l1.operator@transcosmos.local")

            # L1 cannot create users -> 403
            denied = l1.post(
                "/api/v1/auth/users",
                json={
                    "email": "unauth.create@transcosmos.local",
                    "full_name": "Unauthorized",
                    "password": "StrongUser!2026",
                    "role": "L1_OPERATOR",
                    "site_code": "SEMARANG",
                },
            )
            self.assertEqual(denied.status_code, 403)

            # Weak password rejected 422
            weak = mgr.post(
                "/api/v1/auth/users",
                json={
                    "email": "op.baru@transcosmos.local",
                    "full_name": "Operator Baru",
                    "password": "weakpass12",
                    "role": "L1_OPERATOR",
                    "site_code": "SEMARANG",
                },
            )
            self.assertEqual(weak.status_code, 422)

            # Manager creates user cleanly
            created = mgr.post(
                "/api/v1/auth/users",
                json={
                    "email": "op.baru@transcosmos.local",
                    "full_name": "Operator Baru",
                    "password": "StrongUser!2026",
                    "role": "L1_OPERATOR",
                    "site_code": "SEMARANG",
                },
            )
            self.assertEqual(created.status_code, 201)
            new_uid = created.json()["id"]

        with self.TestClient(self.app) as uclient:
            self._login(uclient, "op.baru@transcosmos.local", password="StrongUser!2026")
            cp = uclient.post(
                "/api/v1/auth/change-password",
                json={"current_password": "StrongUser!2026", "new_password": "EvenStronger#2026"},
            )
            self.assertEqual(cp.status_code, 200)

            # Setup and enable TOTP MFA
            mfa_init = uclient.post("/api/v1/auth/mfa/setup")
            self.assertEqual(mfa_init.status_code, 200)
            secret = mfa_init.json()["secret"]
            valid_code = compute_totp(secret)
            en = uclient.post("/api/v1/auth/mfa/enable", json={"totp_code": valid_code})
            self.assertEqual(en.status_code, 200)
            self.assertTrue(en.json()["mfa_enabled"])

        # Login without TOTP rejected 401; with valid TOTP succeeds 200
        with self.TestClient(self.app) as mfa_client:
            missing_totp = mfa_client.post(
                "/api/v1/auth/login",
                json={"email": "op.baru@transcosmos.local", "password": "EvenStronger#2026"},
            )
            self.assertEqual(missing_totp.status_code, 401)
            self.assertIn("MFA", missing_totp.json()["error"])

            ok_login = self._login(
                mfa_client,
                "op.baru@transcosmos.local",
                password="EvenStronger#2026",
                totp_code=compute_totp(secret),
            )
            self.assertTrue(ok_login["user"]["mfa_enabled"])

        # Manager deactivates created user -> login rejected
        with self.TestClient(self.app) as mgr2:
            self._login(mgr2, "manager@transcosmos.local")
            deact = mgr2.patch(f"/api/v1/auth/users/{new_uid}", json={"is_active": False})
            self.assertEqual(deact.status_code, 200)
            self.assertFalse(deact.json()["is_active"])

    def test_17_atomic_ticket_counter_and_distributed_lock_and_redis_rate_limiter(self) -> None:
        from backend.database import SessionLocal
        from backend.distributed import DistributedLock, RedisBackedRateLimiter, set_redis_client_for_test
        from backend.repositories.snoc_repo import SnocRepository

        # Atomic TicketCounter uniqueness check
        db = SessionLocal()
        try:
            repo = SnocRepository(db)
            c1 = repo.next_ticket_code()
            c2 = repo.next_ticket_code()
            self.assertNotEqual(c1, c2)
            db.commit()
        finally:
            db.close()

        # In-process mock Redis verifying RedisBackedRateLimiter + DistributedLock
        class _FakePipeline:
            def __init__(self, store: dict) -> None:
                self.store = store
                self.ops: list = []

            def zremrangebyscore(self, key: str, _min: float, cutoff: float):
                self.ops.append(("zremrangebyscore", key, cutoff))

            def zcard(self, key: str):
                self.ops.append(("zcard", key))

            def zadd(self, key: str, mapping: dict):
                self.ops.append(("zadd", key, mapping))

            def expire(self, key: str, ttl: int):
                self.ops.append(("expire", key, ttl))

            def execute(self):
                results = []
                for op in self.ops:
                    kind = op[0]
                    key = op[1]
                    if kind == "zremrangebyscore":
                        zset = self.store.setdefault(key, {})
                        for m in [k for k, sc in zset.items() if sc <= op[2]]:
                            del zset[m]
                        results.append(0)
                    elif kind == "zcard":
                        results.append(len(self.store.get(key, {})))
                    elif kind == "zadd":
                        zset = self.store.setdefault(key, {})
                        zset.update(op[2])
                        results.append(1)
                    elif kind == "expire":
                        results.append(True)
                return results

        class _FakeRedis:
            def __init__(self) -> None:
                self.kv: dict[str, str] = {}
                self.zsets: dict[str, dict] = {}

            def pipeline(self):
                return _FakePipeline(self.zsets)

            def zrem(self, key: str, member: str):
                self.zsets.get(key, {}).pop(member, None)

            def set(self, key: str, val: str, nx: bool = False, ex: int = 10):
                if nx and key in self.kv:
                    return False
                self.kv[key] = val
                return True

            def get(self, key: str):
                return self.kv.get(key)

            def delete(self, key: str):
                self.kv.pop(key, None)

        fake_redis = _FakeRedis()
        set_redis_client_for_test(fake_redis)
        try:
            rl = RedisBackedRateLimiter("test:rl:")
            rl.check("user1", limit=2, window_seconds=60)
            rl.check("user1", limit=2, window_seconds=60)
            with self.assertRaises(self.HTTPException) as ctx:
                rl.check("user1", limit=2, window_seconds=60)
            self.assertEqual(ctx.exception.status_code, 429)

            with DistributedLock("test:lock", ttl_seconds=30) as l1:
                self.assertTrue(l1.acquired)
                with DistributedLock("test:lock", ttl_seconds=30) as l2:
                    self.assertFalse(l2.acquired)
            with DistributedLock("test:lock", ttl_seconds=30) as l3:
                self.assertTrue(l3.acquired)
        finally:
            set_redis_client_for_test(None)

    def test_18_cli_admin_bootstrap_and_worker_once(self) -> None:
        from backend.cli import main as cli_main
        from backend.worker import main as worker_main

        rc_create = cli_main(
            [
                "create-admin",
                "--email",
                "cli.admin@transcosmos.local",
                "--name",
                "CLI Bootstrap Admin",
                "--password",
                "CliAdminStrong!2026",
                "--role",
                "MANAGER",
                "--site",
                "ALL",
            ]
        )
        self.assertEqual(rc_create, 0)

        rc_cfg = cli_main(["check-config"])
        self.assertEqual(rc_cfg, 0)

        rc_worker = worker_main(["--once"])
        self.assertEqual(rc_worker, 0)

    def test_19_universal_webhooks_alertmanager_grafana_sentinel_k8s_trivy(self) -> None:
        with self.TestClient(self.app) as client:
            providers_and_payloads = [
                (
                    "alertmanager",
                    {
                        "alerts": [
                            {
                                "fingerprint": "am-fp-001",
                                "status": "firing",
                                "labels": {"alertname": "HighDbLatency", "instance": "db-cx-smg-02:9187", "severity": "critical", "site_code": "SEMARANG"},
                                "annotations": {"summary": "Query latency PostgreSQL > 2500ms", "description": "Lock contention pada db-cx-smg-02"},
                            }
                        ]
                    },
                    "snoc_alerts",
                ),
                (
                    "grafana",
                    {
                        "alerts": [
                            {
                                "fingerprint": "gf-fp-002",
                                "title": "API Error Rate > 5% (5xx)",
                                "labels": {"host": "app-cx-smg-01", "severity": "high", "site_code": "SEMARANG"},
                                "annotations": {"description": "HTTP 502 meningkat pada gateway"},
                            }
                        ]
                    },
                    "snoc_alerts",
                ),
                (
                    "sentinel",
                    {
                        "SystemAlertId": "sent-991",
                        "AlertDisplayName": "Suspicious Cloud IAM Role Assumption",
                        "CompromisedEntity": "app-hq-01",
                        "Severity": "Critical",
                        "site_code": "HQ_JAKARTA",
                        "AttackerIP": "198.51.100.88",
                    },
                    "snoc_alerts",
                ),
                (
                    "kubernetes",
                    {
                        "uid": "k8s-pod-err-1",
                        "namespace": "snoc-prod",
                        "pod": "snoc-flow-api-7d9",
                        "reason": "CrashLoopBackOff",
                        "severity": "high",
                        "site_code": "SEMARANG",
                    },
                    "snoc_alerts",
                ),
                (
                    "trivy",
                    {
                        "ArtifactName": "app-cx-smg-01",
                        "site_code": "SEMARANG",
                        "Results": [
                            {
                                "Target": "python-image",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2026-8801",
                                        "PkgName": "cryptography",
                                        "InstalledVersion": "42.0.0",
                                        "FixedVersion": "43.0.1",
                                        "Severity": "CRITICAL",
                                        "CVSSScore": 9.4,
                                    }
                                ],
                            }
                        ],
                    },
                    "vulnerability_findings",
                ),
            ]

            for prov, payload, expected_kind in providers_and_payloads:
                raw = json.dumps(payload).encode("utf-8")
                unauth = client.post(f"/api/v1/ingest/universal/{prov}", content=raw)
                self.assertEqual(unauth.status_code, 401)
                sig = self.compute_hmac(raw, TEST_HMAC_SECRET)
                ok = client.post(
                    f"/api/v1/ingest/universal/{prov}",
                    content=raw,
                    headers={"X-Webhook-Signature": sig},
                )
                self.assertEqual(ok.status_code, 202, ok.text)
                self.assertEqual(ok.json()["kind"], expected_kind)

            bad_prov = json.dumps({"a": 1}).encode("utf-8")
            bad_sig = self.compute_hmac(bad_prov, TEST_HMAC_SECRET)
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/universal/unknown_tool",
                    content=bad_prov,
                    headers={"X-Webhook-Signature": bad_sig},
                ).status_code,
                404,
            )

    def test_20_synthetic_monitors_ssrf_and_probe_alerting(self) -> None:
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")

            # SSRF check: unlisted private IP & metadata must be rejected 400
            ssrf_meta = spv.post(
                "/api/v1/monitors",
                json={
                    "name": "Bad Metadata Probe",
                    "site_code": "SEMARANG",
                    "target_type": "HTTP",
                    "target_endpoint": "https://169.254.169.254/latest/meta-data/",
                    "host": "app-cx-smg-01",
                },
            )
            self.assertEqual(ssrf_meta.status_code, 400)

            ssrf_priv = spv.post(
                "/api/v1/monitors",
                json={
                    "name": "Unlisted Internal",
                    "site_code": "SEMARANG",
                    "target_type": "HTTP",
                    "target_endpoint": "https://10.99.99.99/health",
                    "host": "app-cx-smg-01",
                },
            )
            self.assertEqual(ssrf_priv.status_code, 400)

            # Explicit allowlist permits approved internal appliance HTTPS monitor
            prev_allow = os.environ.get("SNOC_ALLOWED_CONNECTOR_HOSTS")
            try:
                os.environ["SNOC_ALLOWED_CONNECTOR_HOSTS"] = "10.40.1.99"
                self.get_settings.cache_clear()
                created = spv.post(
                    "/api/v1/monitors",
                    json={
                        "name": "CRM Billing API Semarang",
                        "site_code": "SEMARANG",
                        "target_type": "HTTP",
                        "target_endpoint": "https://10.40.1.99/api/health",
                        "host": "app-cx-smg-01",
                    },
                )
                self.assertEqual(created.status_code, 201, created.text)
                mon_id = created.json()["id"]

                run_fail = spv.post(f"/api/v1/monitors/run?simulate_failure_id={mon_id}")
                self.assertEqual(run_fail.status_code, 200)
                self.assertGreaterEqual(run_fail.json()["failures_detected"], 1)
                self.assertGreaterEqual(len(run_fail.json()["tickets_triggered"]), 1)
            finally:
                if prev_allow is None:
                    os.environ.pop("SNOC_ALLOWED_CONNECTOR_HOSTS", None)
                else:
                    os.environ["SNOC_ALLOWED_CONNECTOR_HOSTS"] = prev_allow
                self.get_settings.cache_clear()

    def test_21_vulnerability_lifecycle_manager_risk_accept_and_sla_watchdog(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")

            # Supervisor ingests HIGH CVE + deduplicates identical CVE
            v1 = spv.post(
                "/api/v1/vulnerabilities",
                json={
                    "cve_id": "CVE-2026-4410",
                    "site_code": "SEMARANG",
                    "asset_host": "app-cx-smg-01",
                    "scanner_source": "OPENVAS",
                    "target_layer": "APPLICATION",
                    "package_or_resource": "nginx@1.24",
                    "severity": "HIGH",
                    "cvss_score": 8.2,
                },
            )
            self.assertEqual(v1.status_code, 201)
            vid = v1.json()["id"]

            # Supervisor CANNOT approve RISK_ACCEPTED -> 403
            denied_ra = spv.patch(
                f"/api/v1/vulnerabilities/{vid}",
                json={"status": "RISK_ACCEPTED", "remediation_note": "Supervisor attempt"},
            )
            self.assertEqual(denied_ra.status_code, 403)

            # Manager CAN approve RISK_ACCEPTED -> 200 with risk_approved_by recorded
            ok_ra = mgr.patch(
                f"/api/v1/vulnerabilities/{vid}",
                json={"status": "RISK_ACCEPTED", "remediation_note": "WAF virtual patch aktif sampai weekend"},
            )
            self.assertEqual(ok_ra.status_code, 200)
            self.assertEqual(ok_ra.json()["risk_approved_by"], "manager@transcosmos.local")

            # Manager closes CVE
            closed = mgr.patch(
                f"/api/v1/vulnerabilities/{vid}",
                json={"status": "VERIFIED_CLOSED", "remediation_note": "Upgraded to 1.27"},
            )
            self.assertEqual(closed.status_code, 200)
            self.assertIsNotNone(closed.json()["closed_at"])

    def test_22_mtta_mttr_ola_capa_roster_and_case7_simulator(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")
            c7 = spv.post("/api/v1/simulator/run/case7_v4_fullstack_vm_devsecops")
            self.assertEqual(c7.status_code, 200, c7.text)
            self.assertGreaterEqual(c7.json()["metrics"]["vuln_sla_escalated"], 1)
            capa_id = c7.json()["metrics"]["capa_id"]

            # Supervisor cannot close CAPA; Manager closure requires verification evidence
            denied_capa = spv.patch(
                f"/api/v1/capa/{capa_id}",
                json={"status": "CLOSED", "verification_evidence": "Supervisor attempt"},
            )
            self.assertEqual(denied_capa.status_code, 403)

            closed_capa = mgr.patch(
                f"/api/v1/capa/{capa_id}",
                json={"status": "CLOSED", "verification_evidence": "Trivy scan pipeline lulus 0 Critical CVE"},
            )
            self.assertEqual(closed_capa.status_code, 200)
            self.assertEqual(closed_capa.json()["status"], "CLOSED")

            # Shift Escalation Roster upsert & list
            roster_up = spv.post(
                "/api/v1/ops/roster",
                json={
                    "site_code": "SEMARANG",
                    "shift_name": "MALAM",
                    "l1_lead": "Tono (23:00-07:00)",
                    "l2_specialist": "Bagus (SOC/Firewall L2)",
                    "supervisor_oncall": "Eka Prasetyo",
                    "escalation_channel": "#snoc-semarang-night",
                },
            )
            self.assertEqual(roster_up.status_code, 201)
            roster_list = spv.get("/api/v1/ops/roster").json()
            self.assertGreaterEqual(len(roster_list), 3)

            # Summary carries MTTD/MTTA/MTTR, SLA/OLA, monitors, vulns, capa
            summary = spv.get("/api/v1/dashboard/summary").json()
            for key in [
                "mttd_minutes",
                "mtta_minutes",
                "mttr_minutes",
                "sla_compliance_pct",
                "ola_compliance_pct",
                "monitors_total",
                "vulns_open",
                "capa_open",
            ]:
                self.assertIn(key, summary)

            # Compliance report carries NIST CSF 2.0 + ISO 9001 CAPA sections
            rep = spv.get("/api/v1/ops/compliance-report").json()
            self.assertIn("NIST CSF 2.0", rep["markdown_report"])
            self.assertIn("MTTD / MTTA / MTTR", rep["markdown_report"])
            self.assertIn("ISO 9001 CAPA", rep["markdown_report"])

    def test_23_audit_integrity_chain_and_append_only_trigger(self) -> None:
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")
            verify = spv.get("/api/v1/ops/audit-integrity")
            self.assertEqual(verify.status_code, 200)
            self.assertTrue(verify.json()["valid"], verify.json())
            self.assertGreaterEqual(verify.json()["entries_checked"], 1)

            from sqlalchemy import text
            with self.engine.begin() as conn:
                audit_id = conn.execute(text("SELECT id FROM audit_logs LIMIT 1")).scalar()
                with self.assertRaises(Exception):
                    conn.execute(
                        text("UPDATE audit_logs SET outcome='FORGED' WHERE id=:id"),
                        {"id": audit_id},
                    )

    def test_24_multi_audit_transaction_chain_and_no_silent_rehash(self) -> None:
        from sqlalchemy import text

        from backend.cli import main as cli_main
        from backend.database import init_db

        # Within one live app session, run multi-audit workflows and confirm zero broken chain
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")
            c5 = spv.post("/api/v1/simulator/run/case5_dlq_and_sla_watchdog")
            self.assertEqual(c5.status_code, 200)
            c7 = spv.post("/api/v1/simulator/run/case7_v4_fullstack_vm_devsecops")
            self.assertEqual(c7.status_code, 200)

            integrity_before = spv.get("/api/v1/ops/audit-integrity")
            self.assertEqual(integrity_before.status_code, 200)
            self.assertTrue(integrity_before.json()["valid"], integrity_before.json())
            head_before = integrity_before.json()["head_hash"]

            # Re-running init_db() must NOT re-hash existing entries or drop append-only triggers
            init_db()
            integrity_after = spv.get("/api/v1/ops/audit-integrity")
            self.assertTrue(integrity_after.json()["valid"])
            self.assertEqual(integrity_after.json()["head_hash"], head_before)

        with self.engine.begin() as conn:
            with self.assertRaises(Exception):
                conn.execute(text("DELETE FROM audit_logs WHERE id=1"))

        self.assertEqual(cli_main(["verify-audit"]), 0)

    def test_25_change_management_and_change_aware_correlation(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")

            # Supervisor cannot immediately deploy a HIGH risk change -> 403
            denied = spv.post(
                "/api/v1/changes",
                json={
                    "site_code": "SEMARANG",
                    "title": "Risky Core Switch BGP Edit",
                    "change_type": "NETWORK_CONFIG",
                    "target_host": "gw-smg-clientA",
                    "commit_or_ref": "cr-bgp-01",
                    "rollback_plan": "Restore BGP neighbor template",
                    "risk_level": "HIGH",
                    "deploy_immediately": True,
                },
            )
            self.assertEqual(denied.status_code, 403)

            # Supervisor creates PLANNED HIGH change, Manager deploys -> alerts correlate automatically
            planned = spv.post(
                "/api/v1/changes",
                json={
                    "site_code": "SEMARANG",
                    "title": "Upgrade App Worker Pool",
                    "change_type": "APP_DEPLOY",
                    "target_host": "app-cx-smg-01",
                    "client_vlan": "VLAN-10-ClientA",
                    "commit_or_ref": "sha-v5-hotfix",
                    "rollback_plan": "kubectl rollout undo deployment/snoc-flow-api",
                    "risk_level": "HIGH",
                    "deploy_immediately": False,
                },
            )
            self.assertEqual(planned.status_code, 201)
            cid = planned.json()["id"]
            ccode = planned.json()["change_code"]

            self.assertEqual(spv.patch(f"/api/v1/changes/{cid}", json={"status": "DEPLOYED"}).status_code, 403)
            dep = mgr.patch(f"/api/v1/changes/{cid}", json={"status": "DEPLOYED"})
            self.assertEqual(dep.status_code, 200)
            self.assertEqual(dep.json()["status"], "DEPLOYED")

            # Ingest fresh alert on target_host -> must attach suspected_change
            alert_body = json.dumps(
                {
                    "external_id": f"CHG-ALERT-{int(time.time())}",
                    "source_type": "NOC",
                    "source_tool": "Zabbix",
                    "site_code": "SEMARANG",
                    "host": "app-cx-smg-01",
                    "rule_id": f"CHG-TEST-RULE-{int(time.time())}",
                    "rule_level": 11,
                    "title": "Latency Spike Post Deploy",
                    "raw_summary": "p99 latency naik 3x",
                }
            ).encode("utf-8")
            sig = self.compute_hmac(alert_body, TEST_HMAC_SECRET)
            ing = spv.post("/api/v1/ingest/alert", content=alert_body, headers={"X-Webhook-Signature": sig})
            self.assertEqual(ing.status_code, 202)
            enrich = ing.json().get("enrichment", {})
            self.assertIsNotNone(enrich.get("suspected_change"))
            self.assertEqual(enrich["suspected_change"]["change_code"], ccode)

            # Machine HMAC ingest/change endpoint
            ci_body = json.dumps(
                {
                    "site_code": "HQ_JAKARTA",
                    "title": "CI Deploy Pipeline #402",
                    "change_type": "APP_DEPLOY",
                    "target_host": "app-hq-01",
                    "commit_or_ref": "gh-run-402",
                    "rollback_plan": "Redeploy previous tag",
                    "risk_level": "LOW",
                    "deploy_immediately": True,
                }
            ).encode("utf-8")
            ci_sig = self.compute_hmac(ci_body, TEST_HMAC_SECRET)
            ci_res = spv.post("/api/v1/ingest/change", content=ci_body, headers={"X-Webhook-Signature": ci_sig})
            self.assertEqual(ci_res.status_code, 201)

    def test_26_shadow_it_detection_cmdb_sync_and_onboard(self) -> None:
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")
            unknown_host = f"rogue-vm-{int(time.time())}"
            body = json.dumps(
                {
                    "external_id": f"SHD-{int(time.time())}",
                    "source_type": "SOC",
                    "source_tool": "Wazuh",
                    "site_code": "SEMARANG",
                    "host": unknown_host,
                    "src_ip": "10.40.77.19",
                    "rule_id": f"SHD-RULE-{int(time.time())}",
                    "rule_level": 8,
                    "title": "Telemetry from Unmanaged Host",
                    "raw_summary": "Host tidak terdaftar di CMDB",
                }
            ).encode("utf-8")
            sig = self.compute_hmac(body, TEST_HMAC_SECRET)
            self.assertEqual(spv.post("/api/v1/ingest/alert", content=body, headers={"X-Webhook-Signature": sig}).status_code, 202)

            shadows = spv.get("/api/v1/ops/shadow-assets").json()
            match = [s for s in shadows if s["hostname"] == unknown_host]
            self.assertTrue(match)
            self.assertEqual(match[0]["status"], "UNMANAGED")

            onboarded = spv.post(
                f"/api/v1/ops/shadow-assets/{match[0]['id']}/onboard",
                json={"client_vlan": "VLAN-10-ClientA", "asset_owner": "Infra Team", "criticality": "HIGH"},
            )
            self.assertEqual(onboarded.status_code, 200)
            self.assertEqual(onboarded.json()["hostname"], unknown_host)

            sync_res = spv.post(
                "/api/v1/cmdb/sync",
                json={
                    "source_tool": "Wazuh Discovery",
                    "assets": [
                        {
                            "hostname": f"synced-host-{int(time.time())}",
                            "ip_address": "10.40.3.12",
                            "site_code": "SEMARANG",
                            "client_vlan": "VLAN-10-ClientA",
                            "asset_owner": "Cloud Ops",
                            "criticality": "MEDIUM",
                        }
                    ],
                },
            )
            self.assertEqual(sync_res.status_code, 200)
            self.assertGreaterEqual(sync_res.json()["created"], 1)

    def test_27_post_incident_report_pir_and_site_idor(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as hq:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(hq, "hq.operator@transcosmos.local")

            smg_tickets = spv.get("/api/v1/tickets").json()
            tid = smg_tickets[0]["id"]

            # Cross-site HQ user cannot view/download Semarang PIR -> 403
            self.assertEqual(hq.get(f"/api/v1/tickets/{tid}/pir").status_code, 403)
            self.assertEqual(hq.get(f"/api/v1/tickets/{tid}/pir/download").status_code, 403)

            pir = spv.get(f"/api/v1/tickets/{tid}/pir")
            self.assertEqual(pir.status_code, 200)
            self.assertIn("Post-Incident Report (PIR)", pir.json()["markdown_report"])
            self.assertIn("Root Cause Analysis", pir.json()["markdown_report"])

            dl = spv.get(f"/api/v1/tickets/{tid}/pir/download")
            self.assertEqual(dl.status_code, 200)
            self.assertIn("attachment; filename=\"PIR-", dl.headers.get("content-disposition", ""))

    def test_28_scoped_api_keys_worm_archive_and_sso_mapping(self) -> None:
        from backend.cli import main as cli_main
        from backend.services.enterprise_service import map_sso_groups_to_role

        prev_tok = os.environ.get("SNOC_METRICS_TOKEN")
        try:
            os.environ["SNOC_METRICS_TOKEN"] = "prom-secret-v5-2026"
            self.get_settings.cache_clear()

            with self.TestClient(self.app) as mgr, self.TestClient(self.app) as l1:
                self._login(mgr, "manager@transcosmos.local")
                self._login(l1, "l1.operator@transcosmos.local")

                # L1 cannot create API key or export WORM archive -> 403
                self.assertEqual(
                    l1.post("/api/v1/auth/api-keys", json={"name": "Nope", "scopes": ["read:metrics"]}).status_code,
                    403,
                )
                self.assertEqual(l1.get("/api/v1/ops/audit-archive/export").status_code, 403)

                # Manager creates scoped read:metrics API key
                created = mgr.post(
                    "/api/v1/auth/api-keys",
                    json={"name": "Prometheus Scraper", "scopes": ["read:metrics"], "site_code": "ALL", "expires_days": 30},
                )
                self.assertEqual(created.status_code, 201)
                key_id = created.json()["api_key"]["id"]
                raw_key = created.json()["plaintext_token"]

                # Scoped key accesses /metrics successfully
                m_ok = mgr.get("/metrics", headers={"X-API-Key": raw_key})
                self.assertEqual(m_ok.status_code, 200)
                self.assertIn("snoc_shadow_assets_unmanaged", m_ok.text)
                self.assertIn("snoc_ingest_queue_depth", m_ok.text)

                # Wrong scope cannot access /api/v1/ingest/change -> 401
                self.assertEqual(
                    mgr.post("/api/v1/ingest/change", content=b"{}", headers={"X-API-Key": raw_key}).status_code,
                    401,
                )

                # Revoking key immediately blocks /metrics -> 401
                rev = mgr.delete(f"/api/v1/auth/api-keys/{key_id}")
                self.assertEqual(rev.status_code, 200)
                self.assertEqual(mgr.get("/metrics", headers={"X-API-Key": raw_key}).status_code, 401)

                # WORM archive export succeeds and matches valid hash chain
                worm = mgr.get("/api/v1/ops/audit-archive/export")
                self.assertEqual(worm.status_code, 200)
                self.assertTrue(worm.json()["chain_valid"])
                self.assertGreaterEqual(worm.json()["records_count"], 1)
                self.assertEqual(len(worm.json()["archive_sha256"]), 64)

                # SSO providers endpoint + group mapping helper
                sso = mgr.get("/api/v1/auth/sso/providers")
                self.assertEqual(sso.status_code, 200)
                self.assertEqual(map_sso_groups_to_role(["SNOC-L1", "SNOC-Supervisors"]), "SUPERVISOR")
                self.assertEqual(map_sso_groups_to_role(["SNOC-Managers"]), "MANAGER")
                self.assertEqual(map_sso_groups_to_role(["UnmappedGroup"]), "L1_OPERATOR")
        finally:
            if prev_tok is None:
                os.environ.pop("SNOC_METRICS_TOKEN", None)
            else:
                os.environ["SNOC_METRICS_TOKEN"] = prev_tok
            self.get_settings.cache_clear()

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as worm_dir:
            self.assertEqual(cli_main(["export-audit-worm", "--out-dir", worm_dir]), 0)

    def test_29_sse_stream_async_queue_and_case8_simulator(self) -> None:
        from backend.services.ingest_queue import clear_local_queue_for_test

        clear_local_queue_for_test()
        with self.TestClient(self.app) as anon, self.TestClient(self.app) as spv:
            self.assertEqual(anon.get("/api/v1/events/stream?once=true").status_code, 401)

            self._login(spv, "supervisor@transcosmos.local")
            sse = spv.get("/api/v1/events/stream?once=true")
            self.assertEqual(sse.status_code, 200)
            self.assertIn("text/event-stream", sse.headers.get("content-type", ""))
            self.assertIn("event: connected", sse.text)

            # Enqueue async alert via HMAC, then drain cleanly
            q_body = json.dumps(
                {
                    "external_id": f"ASYNC-{int(time.time())}",
                    "source_type": "NOC",
                    "source_tool": "Prometheus",
                    "site_code": "SEMARANG",
                    "host": "app-cx-smg-01",
                    "rule_id": "ZABBIX-CPU-95",
                    "rule_level": 10,
                    "title": "Async Queue Burst Alert",
                    "raw_summary": "Buffered through async queue",
                }
            ).encode("utf-8")
            q_sig = self.compute_hmac(q_body, TEST_HMAC_SECRET)
            enq = anon.post("/api/v1/ingest/alert/async", content=q_body, headers={"X-Webhook-Signature": q_sig})
            self.assertEqual(enq.status_code, 202)
            self.assertTrue(enq.json()["queued"])

            dr = spv.post("/api/v1/ops/queue/drain")
            self.assertEqual(dr.status_code, 200)
            self.assertGreaterEqual(dr.json()["processed"], 1)

            c8 = spv.post("/api/v1/simulator/run/case8_v5_change_shadow_pir_queue")
            self.assertEqual(c8.status_code, 200, c8.text)
            self.assertGreaterEqual(c8.json()["metrics"]["queue_processed"], 1)
            self.assertTrue(c8.json()["metrics"]["change_code"].startswith("CHG-"))

    def test_30_connector_registry_encryption_rbac_ssrf_and_test(self) -> None:
        from sqlalchemy import text

        plain_secret = "cf-super-secret-token-v6"
        with self.TestClient(self.app) as anon, self.TestClient(self.app) as l1, self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr:
            self.assertEqual(anon.get("/api/v1/connectors").status_code, 401)
            self._login(l1, "l1.operator@transcosmos.local")
            self._login(spv, "supervisor@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")

            # L1 cannot register or test connectors
            self.assertEqual(
                l1.post(
                    "/api/v1/connectors",
                    json={
                        "slug": "l1-denied-conn",
                        "name": "L1 Denied",
                        "category": "CUSTOM_WEBHOOK",
                        "vendor_driver": "GENERIC_WEBHOOK",
                        "direction": "INBOUND",
                        "site_code": "SEMARANG",
                    },
                ).status_code,
                403,
            )

            # Supervisor cannot register cross-site or ALL-site connector, and SSRF loopback must fail
            self.assertEqual(
                spv.post(
                    "/api/v1/connectors",
                    json={
                        "slug": "spv-all-denied",
                        "name": "Global Connector",
                        "category": "CLOUD_PROVIDER",
                        "vendor_driver": "AWS_CLOUD",
                        "direction": "INBOUND",
                        "site_code": "ALL",
                    },
                ).status_code,
                403,
            )
            self.assertEqual(
                mgr.post(
                    "/api/v1/connectors",
                    json={
                        "slug": "ssrf-bad-conn",
                        "name": "SSRF Metadata Probe",
                        "category": "CLOUD_PROVIDER",
                        "vendor_driver": "GENERIC_WEBHOOK",
                        "direction": "OUTBOUND",
                        "site_code": "ALL",
                        "endpoint_url": "https://169.254.169.254/latest/meta-data",
                    },
                ).status_code,
                400,
            )

            # Manager creates encrypted Cloudflare WAF connector -> secret never leaked in API & encrypted in DB
            created = mgr.post(
                "/api/v1/connectors",
                json={
                    "slug": "cf-branch-edge",
                    "name": "Cloudflare Branch Edge",
                    "category": "CLOUD_PROVIDER",
                    "vendor_driver": "CLOUDFLARE_WAF",
                    "direction": "BIDIRECTIONAL",
                    "site_code": "SEMARANG",
                    "endpoint_url": "https://api.cloudflare.com",
                    "auth_type": "BEARER",
                    "secret_value": plain_secret,
                    "mapping": {"zone_id": "zone-smg-01"},
                },
            )
            self.assertEqual(created.status_code, 201, created.text)
            body = created.json()
            self.assertTrue(body["has_secret"])
            self.assertNotIn("secret_encrypted", body)
            self.assertNotIn(plain_secret, json.dumps(body))

            with self.engine.connect() as conn:
                raw_enc = conn.execute(
                    text("SELECT secret_encrypted FROM connector_endpoints WHERE slug='cf-branch-edge'")
                ).scalar_one()
            self.assertTrue(raw_enc)
            self.assertNotEqual(raw_enc, plain_secret)
            self.assertNotIn(plain_secret, raw_enc)

            tested = spv.post(f"/api/v1/connectors/{body['id']}/test")
            self.assertEqual(tested.status_code, 200)
            self.assertEqual(tested.json()["last_health_status"], "DRY_RUN_OK")

            self.assertEqual(spv.delete(f"/api/v1/connectors/{body['id']}").status_code, 403)
            self.assertEqual(mgr.delete(f"/api/v1/connectors/{body['id']}").status_code, 200)

    def test_31_cloud_normalizers_aws_azure_gcp_cloudflare_and_syslog(self) -> None:
        import base64

        with self.TestClient(self.app) as anon:
            gcp_inner = json.dumps(
                {
                    "site_code": "HQ_JAKARTA",
                    "incident": {
                        "incident_id": f"gcp-inc-{int(time.time())}",
                        "policy_name": "GKE High CPU & Pod OOM",
                        "severity": "critical",
                        "resource": {"labels": {"instance_id": "app-hq-01"}},
                        "summary": "Node pool GKE mendekati kapasitas CPU 98%",
                    },
                }
            ).encode("utf-8")
            pubsub_envelope = {"message": {"data": base64.b64encode(gcp_inner).decode("ascii")}}

            samples = [
                (
                    "aws",
                    {
                        "Type": "Notification",
                        "MessageId": f"aws-msg-{int(time.time())}",
                        "site_code": "SEMARANG",
                        "Message": json.dumps(
                            {
                                "detail-type": "GuardDuty Finding",
                                "detail": {
                                    "id": f"gd-test-{int(time.time())}",
                                    "type": "Recon:IAMUser/MaliciousIPCaller",
                                    "severity": 8.0,
                                    "title": "AWS GuardDuty Malicious IP Recon",
                                    "resource": {"instanceDetails": {"instanceId": "app-cx-smg-01"}},
                                },
                            }
                        ),
                    },
                ),
                (
                    "azure",
                    {
                        "site_code": "HQ_JAKARTA",
                        "data": {
                            "essentials": {
                                "alertId": f"/subscriptions/1/alerts/az-{int(time.time())}",
                                "alertRule": "Azure NSG Brute Force",
                                "severity": "Sev1",
                                "signalType": "Security",
                                "alertTargetIDs": ["/subscriptions/1/vms/app-hq-01"],
                            }
                        },
                    },
                ),
                ("gcp", pubsub_envelope),
                (
                    "cloudflare",
                    {
                        "id": f"cf-test-{int(time.time())}",
                        "site_code": "SEMARANG",
                        "alert_type": "dos_attack_l7",
                        "severity": "critical",
                        "data": {"zone_name": "portal-cx.transcosmos.co.id", "client_ip": "198.51.100.88"},
                    },
                ),
                (
                    "syslog_snmp",
                    {
                        "site_code": "SEMARANG",
                        "events": [
                            {
                                "host": "gw-smg-clientA",
                                "src_ip": "10.10.1.1",
                                "rule_id": "NET-BGP-NEIGHBOR-DOWN",
                                "severity": "critical",
                                "title": "BGP Peer 10.200.1.2 Down",
                            }
                        ],
                    },
                ),
            ]
            for provider, payload in samples:
                raw = json.dumps(payload).encode("utf-8")
                sig = self.compute_hmac(raw, TEST_HMAC_SECRET)
                res = anon.post(
                    f"/api/v1/ingest/universal/{provider}",
                    content=raw,
                    headers={"X-Webhook-Signature": sig},
                )
                self.assertEqual(res.status_code, 202, f"{provider} failed: {res.text}")
                self.assertGreaterEqual(res.json()["processed"], 1)

    def test_32_dynamic_custom_connector_jsonpath_cloud_cmdb_and_itsm_sync(self) -> None:
        with self.TestClient(self.app) as anon, self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")
            self.assertEqual(spv.post("/api/v1/simulator/reset").status_code, 200)

            # Create dynamic JSONPath connector for any arbitrary webhook tool (e.g., Uptime Kuma / New Relic)
            c_res = spv.post(
                "/api/v1/connectors",
                json={
                    "slug": "uptime-kuma-smg",
                    "name": "Uptime Kuma Monitor",
                    "category": "CUSTOM_WEBHOOK",
                    "vendor_driver": "GENERIC_WEBHOOK",
                    "direction": "INBOUND",
                    "site_code": "SEMARANG",
                    "auth_type": "HMAC",
                    "mapping": {
                        "host": "$.monitor.hostname",
                        "title": "$.msg",
                        "severity": "$.priority",
                        "rule_id": "$.monitor.code",
                        "source_type": "NOC",
                    },
                },
            )
            self.assertEqual(c_res.status_code, 201, c_res.text)

            # Provision scoped API key covering ingest:alert + sync:cmdb
            ak = mgr.post(
                "/api/v1/auth/api-keys",
                json={
                    "name": "Cloud & Custom Collector Key",
                    "scopes": ["ingest:alert", "sync:cmdb"],
                    "site_code": "ALL",
                    "expires_days": 30,
                },
            )
            self.assertEqual(ak.status_code, 201)
            token = ak.json()["plaintext_token"]

            # Push custom nested JSON payload -> JSONPath extracts host & title!
            custom_payload = {
                "monitor": {"hostname": "db-cx-smg-02", "code": "KUMA-DB-LATENCY"},
                "priority": "critical",
                "msg": "Uptime Kuma: PostgreSQL Query > 3000ms",
            }
            dyn_ing = anon.post(
                "/api/v1/ingest/connector/uptime-kuma-smg",
                json=custom_payload,
                headers={"X-API-Key": token},
            )
            self.assertEqual(dyn_ing.status_code, 202, dyn_ing.text)
            ticket_code = dyn_ing.json()["result"]["ticket_code"]
            self.assertTrue(ticket_code.startswith("INC-"))

            # Bidirectional ITSM sync marks the ticket RESOLVED
            itsm = anon.post(
                "/api/v1/ingest/itsm-sync",
                json={
                    "ticket_code": ticket_code,
                    "external_system": "JIRA",
                    "external_id": "SNOC-991",
                    "external_status": "DONE",
                    "note": "Closed by DBA via Jira workflow",
                },
                headers={"X-API-Key": token},
            )
            self.assertEqual(itsm.status_code, 200, itsm.text)
            self.assertEqual(itsm.json()["status"], "RESOLVED")

            # Cloud CMDB auto-discovery sync
            cmdb = anon.post(
                "/api/v1/ingest/cloud-cmdb/aws",
                json={
                    "resources": [
                        {
                            "resource_id": "i-0a9b8c7d6e",
                            "name": "aws-edge-gw-smg",
                            "private_ip": "10.90.1.12",
                            "site_code": "SEMARANG",
                            "client_vlan": "VPC-EDGE",
                            "owner": "Cloud Infra",
                            "criticality": "HIGH",
                        }
                    ]
                },
                headers={"X-API-Key": token},
            )
            self.assertEqual(cmdb.status_code, 200, cmdb.text)
            self.assertEqual(cmdb.json()["created"] + cmdb.json()["updated"], 1)

    def test_33_multivendor_guardrail_and_dns_icmp_monitors(self) -> None:
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")
            tickets = spv.get("/api/v1/tickets").json()
            self.assertTrue(tickets)
            tid = tickets[0]["id"]

            for action_type in ("BLOCK_IP_MIKROTIK", "BLOCK_IP_CLOUDFLARE_WAF", "ISOLATE_CLOUD_INSTANCE"):
                req = spv.post(
                    "/api/v1/guardrails/request",
                    json={
                        "ticket_id": tid,
                        "action_type": action_type,
                        "target": "198.51.100.55",
                        "reason": f"Uji guardrail multi-vendor {action_type}",
                        "ttl_hours": 4,
                    },
                )
                self.assertEqual(req.status_code, 201, req.text)
                gid = req.json()["id"]
                dec = spv.post(
                    f"/api/v1/guardrails/{gid}/decision",
                    json={"decision": "APPROVE", "note": "Eksekusi DRY_RUN multi-vendor OK"},
                )
                self.assertEqual(dec.status_code, 200, dec.text)
                self.assertEqual(dec.json()["status"], "APPROVED_EXECUTED")

            # DNS & ICMP_PING monitors (anti-SSRF rejects localhost)
            self.assertEqual(
                spv.post(
                    "/api/v1/monitors",
                    json={
                        "name": "Bad Loopback Ping",
                        "site_code": "SEMARANG",
                        "target_type": "ICMP_PING",
                        "target_endpoint": "127.0.0.1",
                        "host": "gw-smg-clientA",
                    },
                ).status_code,
                400,
            )
            for mtype, ep in (("DNS", "api.transcosmos.co.id"), ("ICMP_PING", "10.10.1.1")):
                m = spv.post(
                    "/api/v1/monitors",
                    json={
                        "name": f"Probe {mtype}",
                        "site_code": "SEMARANG",
                        "target_type": mtype,
                        "target_endpoint": ep,
                        "host": "gw-smg-clientA",
                    },
                )
                self.assertEqual(m.status_code, 201, m.text)

    def test_34_remote_site_collector_parser_and_case9_simulator(self) -> None:
        from automation.snoc_collector import main as collector_main
        from automation.snoc_collector import parse_syslog_message

        bgp_ev = parse_syslog_message(
            "<131>Dec 17 11:05:00 gw-smg-clientA %BGP-5-ADJCHANGE: neighbor 10.200.1.2 Down",
            "10.10.1.1",
            "SEMARANG",
        )
        self.assertEqual(bgp_ev["rule_id"], "NET-BGP-NEIGHBOR-DOWN")
        self.assertEqual(bgp_ev["source_type"], "NOC")

        sec_ev = parse_syslog_message(
            "<132>Dec 17 11:05:02 fw-smg-edge %SEC-4-DENY: Failed password from 185.220.101.99",
            "10.10.1.254",
            "SEMARANG",
        )
        self.assertEqual(sec_ev["rule_id"], "NET-FIREWALL-AUTH-DENY")
        self.assertEqual(sec_ev["source_type"], "SOC")

        self.assertEqual(collector_main(["--dry-run", "--once", "--site", "SEMARANG"]), 0)

        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")
            c9 = spv.post("/api/v1/simulator/run/case9_v6_universal_connectors_cloud_network")
            self.assertEqual(c9.status_code, 200, c9.text)
            metrics = c9.json()["metrics"]
            self.assertGreaterEqual(metrics["cloud_cmdb_synced"], 1)
            self.assertTrue(metrics["aws_ticket"])
            self.assertTrue(metrics["cloudflare_ticket"])
            self.assertTrue(metrics["dynamic_connector_ticket"].startswith("INC-"))
            self.assertTrue(metrics["syslog_ticket"].startswith("INC-"))

    def test_35_bilingual_i18n_assets_and_key_parity(self) -> None:
        import re
        import subprocess
        from pathlib import Path

        root_dir = Path(__file__).resolve().parent.parent
        html_text = (root_dir / "frontend" / "index.html").read_text(encoding="utf-8")
        i18n_text = (root_dir / "frontend" / "js" / "i18n.js").read_text(encoding="utf-8")

        with self.TestClient(self.app) as anon:
            idx_resp = anon.get("/")
            self.assertEqual(idx_resp.status_code, 200)
            self.assertIn("/static/js/i18n.js", idx_resp.text)
            self.assertIn('data-lang="id"', idx_resp.text)
            self.assertIn('data-lang="en"', idx_resp.text)

            js_resp = anon.get("/static/js/i18n.js")
            self.assertEqual(js_resp.status_code, 200)
            self.assertIn("DICTIONARIES", js_resp.text)

        # Verify syntax and 100% key parity between ID and EN dictionaries + HTML keys
        node_script = (
            "const fs = require('fs'); const vm = require('vm');"
            "const sandbox = { window: {}, document: { documentElement: { setAttribute(){} }, querySelectorAll(){ return []; } }, localStorage: { getItem(){ return null; }, setItem(){} } };"
            f"vm.runInNewContext(fs.readFileSync({json.dumps(str(root_dir / 'frontend' / 'js' / 'i18n.js'))}, 'utf8'), sandbox);"
            "const d = sandbox.window.SnocI18n.DICTIONARIES;"
            "const idKeys = new Set(Object.keys(d.id)); const enKeys = new Set(Object.keys(d.en));"
            "const missingEn = [...idKeys].filter(k => !enKeys.has(k));"
            "const missingId = [...enKeys].filter(k => !idKeys.has(k));"
            "if (missingEn.length || missingId.length) { console.error({missingEn, missingId}); process.exit(2); }"
            "console.log(JSON.stringify({idCount: idKeys.size, enCount: enKeys.size, keys: [...idKeys]}));"
        )
        proc = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
        parsed = json.loads(proc.stdout.strip())
        dict_keys = set(parsed["keys"])
        self.assertGreaterEqual(parsed["idCount"], 150)

        html_keys = set(re.findall(r'data-i18n(?:-placeholder|-aria-label)?="([^"]+)"', html_text))
        missing_html_keys = sorted(html_keys - dict_keys)
        self.assertEqual(missing_html_keys, [], f"Missing i18n keys referenced by index.html: {missing_html_keys}")

    def test_36_v7_analytics_overview_and_cmdb_topology_isolation(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")

            an_spv = spv.get("/api/v1/analytics/overview")
            self.assertEqual(an_spv.status_code, 200, an_spv.text)
            data = an_spv.json()
            self.assertEqual(data["site_scope"], "SEMARANG")
            self.assertIn("dedup_comparison", data)
            self.assertIn("by_domain", data)
            self.assertIn("by_severity", data)
            self.assertIn("sla_metrics", data)

            # Semarang supervisor cannot query HQ_JAKARTA analytics or topology -> 403 IDOR
            self.assertEqual(spv.get("/api/v1/analytics/overview?site=HQ_JAKARTA").status_code, 403)
            self.assertEqual(spv.get("/api/v1/ops/topology?site=HQ_JAKARTA").status_code, 403)

            topo_mgr = mgr.get("/api/v1/ops/topology")
            self.assertEqual(topo_mgr.status_code, 200, topo_mgr.text)
            tp = topo_mgr.json()
            self.assertGreaterEqual(tp["node_count"], 4)
            self.assertGreaterEqual(tp["edge_count"], 2)
            layers = {n["layer"] for n in tp["nodes"]}
            self.assertTrue({"GATEWAY", "APP", "DATABASE"}.issubset(layers))

    def test_37_v7_live_yaml_editor_dry_run_and_rbac(self) -> None:
        from pathlib import Path

        wf_path = Path(__file__).resolve().parent.parent / "workflows" / "snoc_playbooks.yml"
        original_yaml = wf_path.read_text(encoding="utf-8")
        try:
            with self.TestClient(self.app) as l1, self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr:
                self._login(l1, "l1.operator@transcosmos.local")
                self._login(spv, "supervisor@transcosmos.local")
                self._login(mgr, "manager@transcosmos.local")

                # L1 & Supervisor cannot edit live YAML playbooks -> 403
                self.assertEqual(l1.put("/api/v1/workflows", json={"raw_yaml": original_yaml}).status_code, 403)
                self.assertEqual(spv.put("/api/v1/workflows", json={"raw_yaml": original_yaml}).status_code, 403)
                self.assertEqual(l1.post("/api/v1/workflows/dry-run", json={"alert": {
                    "source_type": "SOC", "source_tool": "Wazuh", "site_code": "SEMARANG",
                    "host": "app-cx-smg-01", "rule_id": "WAZUH-100105", "rule_level": 13,
                    "title": "Test", "raw_summary": "Test log",
                }}).status_code, 403)

                # Invalid YAML or disallowed step fails 422
                bad = mgr.put("/api/v1/workflows", json={"raw_yaml": "workflows:\n  - id: bad\n    name: Bad\n    trigger: {}\n    steps: [rm_rf]\n"})
                self.assertEqual(bad.status_code, 422)

                # Dry-run succeeds for Supervisor without modifying file
                dry = spv.post(
                    "/api/v1/workflows/dry-run",
                    json={
                        "alert": {
                            "source_type": "SOC",
                            "source_tool": "Wazuh",
                            "site_code": "SEMARANG",
                            "host": "app-cx-smg-01",
                            "src_ip": "198.51.100.77",
                            "rule_id": "WAZUH-100105",
                            "rule_level": 13,
                            "title": "SSH brute-force",
                            "raw_summary": "Failed password from 198.51.100.77",
                        }
                    },
                )
                self.assertEqual(dry.status_code, 200, dry.text)
                self.assertTrue(dry.json()["dry_run"])
                self.assertIn("wf-soc-bruteforce-enrich", dry.json()["matched_workflows"])

                # Manager save valid YAML succeeds & writes audit log
                saved = mgr.put("/api/v1/workflows", json={"raw_yaml": original_yaml})
                self.assertEqual(saved.status_code, 200, saved.text)
                self.assertEqual(saved.json()["status"], "saved")
        finally:
            wf_path.write_text(original_yaml, encoding="utf-8")

    def test_38_v7_escalation_policy_crud_and_watchdog_tiering(self) -> None:
        from datetime import timedelta
        from backend.database import SessionLocal
        from backend.models import Ticket

        with self.TestClient(self.app) as l1, self.TestClient(self.app) as mgr:
            self._login(l1, "l1.operator@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")

            # L1 cannot create policy -> 403
            self.assertEqual(
                l1.post(
                    "/api/v1/ops/escalation-policies",
                    json={"name": "Unauthorized", "site_code": "SEMARANG", "severity": "P1"},
                ).status_code,
                403,
            )

            # Invalid threshold order (t1 > t2) -> 422
            bad_order = mgr.post(
                "/api/v1/ops/escalation-policies",
                json={"name": "Bad", "site_code": "SEMARANG", "severity": "P1", "tier1_minutes": 20, "tier2_minutes": 10, "tier3_minutes": 30},
            )
            self.assertEqual(bad_order.status_code, 422)

            created = mgr.post(
                "/api/v1/ops/escalation-policies",
                json={
                    "name": "Semarang P1 Immediate Escalation",
                    "site_code": "SEMARANG",
                    "severity": "P1",
                    "tier1_minutes": 1,
                    "tier2_minutes": 2,
                    "tier3_minutes": 3,
                    "notify_channels": "TEAMS,TELEGRAM",
                },
            )
            self.assertEqual(created.status_code, 201, created.text)
            pid = created.json()["id"]

            # Backdate one OPEN P1 ticket at SEMARANG so watchdog escalates it to Tier 3
            db = SessionLocal()
            try:
                t = db.query(Ticket).filter(Ticket.site_code == "SEMARANG", Ticket.severity == "P1", Ticket.status == "OPEN").first()
                if not t:
                    t = Ticket(
                        ticket_code="INC-2026-9901",
                        site_code="SEMARANG",
                        client_vlan="VLAN-10-ClientA",
                        host="app-cx-smg-01",
                        title="Simulated Unacked P1",
                        category="SNOC_CORRELATED",
                        severity="P1",
                        status="OPEN",
                        dedup_key="test-esc-p1",
                        event_count=1,
                        asset_owner="App Lead",
                        runbook_ref="RB-SNOC-01",
                        sla_minutes=15,
                    )
                    db.add(t)
                    db.flush()
                t.created_at = t.created_at - timedelta(minutes=10)
                t.escalation_level = 0
                t_code = t.ticket_code
                db.commit()
            finally:
                db.close()

            wd = mgr.post("/api/v1/ops/watchdog/run")
            self.assertEqual(wd.status_code, 200, wd.text)
            self.assertGreaterEqual(wd.json()["tier_escalations_triggered"], 1)
            self.assertTrue(any(e["ticket_code"] == t_code and e["tier"] == 3 for e in wd.json()["tier_escalations"]))

            self.assertEqual(mgr.delete(f"/api/v1/ops/escalation-policies/{pid}").status_code, 200)

    def test_39_v7_advisory_copilot_and_cross_site_idor(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as hq:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(hq, "hq.operator@transcosmos.local")

            # Seed correlated ticket in SEMARANG
            spv.post("/api/v1/simulator/run/case2_snoc_correlation")
            tlist = spv.get("/api/v1/tickets").json()
            self.assertGreaterEqual(len(tlist), 1)
            tid = tlist[0]["id"]

            # Cross-site HQ user blocked from SEMARANG copilot -> 403
            self.assertEqual(hq.post(f"/api/v1/tickets/{tid}/copilot-triage").status_code, 403)

            res = spv.post(f"/api/v1/tickets/{tid}/copilot-triage")
            self.assertEqual(res.status_code, 200, res.text)
            body = res.json()
            self.assertTrue(body["advisory_only"])
            self.assertFalse(body["auto_block_executed"])
            self.assertEqual(body["ticket_id"], tid)
            self.assertGreaterEqual(len(body["recommended_steps"]), 2)

    def test_40_v7_active_sessions_revoke_and_oidc_exchange(self) -> None:
        from datetime import datetime, timezone
        import jwt as pyjwt

        with self.TestClient(self.app) as spv, self.TestClient(self.app) as mgr, self.TestClient(self.app) as anon:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(mgr, "manager@transcosmos.local")

            self.assertEqual(spv.get("/api/v1/auth/sessions").status_code, 403)
            sessions = mgr.get("/api/v1/auth/sessions")
            self.assertEqual(sessions.status_code, 200, sessions.text)
            self.assertTrue(any(s["email"] == "supervisor@transcosmos.local" for s in sessions.json()))

            spv_id = next(s["user_id"] for s in sessions.json() if s["email"] == "supervisor@transcosmos.local")
            rev = mgr.post(f"/api/v1/auth/users/{spv_id}/revoke-sessions")
            self.assertEqual(rev.status_code, 200, rev.text)

            # Supervisor refresh fails after manager revoked all sessions
            self.assertEqual(spv.post("/api/v1/auth/refresh").status_code, 401)

            # OIDC disabled -> fail closed 503
            self.assertEqual(anon.post("/api/v1/auth/oidc/exchange", json={"id_token": "dummy.jwt.token.value"}).status_code, 503)

            # When OIDC enabled, valid signed token maps group -> role & authenticates user
            prev = (os.environ.get("SNOC_OIDC_ENABLED"), os.environ.get("SNOC_OIDC_ISSUER_URL"), os.environ.get("SNOC_OIDC_CLIENT_ID"))
            try:
                os.environ["SNOC_OIDC_ENABLED"] = "true"
                os.environ["SNOC_OIDC_ISSUER_URL"] = "https://sso.transcosmos.local"
                os.environ["SNOC_OIDC_CLIENT_ID"] = "snoc-flow-client"
                self.get_settings.cache_clear()

                tok = pyjwt.encode(
                    {
                        "email": "sso.analyst@transcosmos.local",
                        "name": "SSO Analyst",
                        "groups": ["SNOC-Supervisors"],
                        "site_code": "SEMARANG",
                        "iss": "https://sso.transcosmos.local",
                        "aud": "snoc-flow-client",
                        "exp": int(datetime.now(timezone.utc).timestamp()) + 300,
                    },
                    os.environ["SNOC_JWT_SECRET"],
                    algorithm="HS256",
                )
                ok = anon.post("/api/v1/auth/oidc/exchange", json={"id_token": tok})
                self.assertEqual(ok.status_code, 200, ok.text)
                self.assertEqual(ok.json()["user"]["role"], "SUPERVISOR")
            finally:
                for key, val in zip(("SNOC_OIDC_ENABLED", "SNOC_OIDC_ISSUER_URL", "SNOC_OIDC_CLIENT_ID"), prev):
                    if val is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = val
                self.get_settings.cache_clear()

    def test_41_v7_monitoring_assets_and_ci_config_valid(self) -> None:
        from pathlib import Path
        import yaml

        root_dir = Path(__file__).resolve().parent.parent
        prom = yaml.safe_load((root_dir / "deploy" / "monitoring" / "prometheus-alerts.yml").read_text(encoding="utf-8"))
        self.assertIn("groups", prom)
        self.assertGreaterEqual(len(prom["groups"][0]["rules"]), 5)

        graf = json.loads((root_dir / "deploy" / "monitoring" / "grafana-snoc-dashboard.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(graf["panels"]), 8)

        ci = yaml.safe_load((root_dir / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
        self.assertIn("postgres-redis-integration", ci["jobs"])
        with self.TestClient(self.app) as anon:
            metrics_resp = anon.get("/metrics")
            self.assertEqual(metrics_resp.status_code, 200)
            self.assertIn("snoc_monitors_down", metrics_resp.text)

    def test_42_v71_monitor_tcp_ssl_ssrf_and_cmdb_allowlist(self) -> None:
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")

            # Unlisted private/link-local hosts rejected for TCP & SSL probes (SSRF protection)
            bad_tcp = spv.post(
                "/api/v1/monitors",
                json={
                    "name": "SSRF Private DB Probe",
                    "site_code": "SEMARANG",
                    "target_type": "TCP",
                    "target_endpoint": "10.99.99.99:5432",
                    "host": "ssrf-db-private",
                    "timeout_ms": 2000,
                },
            )
            self.assertEqual(bad_tcp.status_code, 400, bad_tcp.text)

            bad_ssl = spv.post(
                "/api/v1/monitors",
                json={
                    "name": "SSRF Metadata Probe",
                    "site_code": "SEMARANG",
                    "target_type": "SSL",
                    "target_endpoint": "169.254.169.254:443",
                    "host": "ssrf-metadata",
                    "timeout_ms": 2000,
                },
            )
            self.assertEqual(bad_ssl.status_code, 400, bad_ssl.text)

            # Registered CMDB asset IP in SEMARANG is dynamically allowlisted
            assets = spv.get("/api/v1/ops/assets", params={"site": "SEMARANG"}).json()
            self.assertGreaterEqual(len(assets), 1)
            cmdb_ip = assets[0]["ip_address"]
            good_tcp = spv.post(
                "/api/v1/monitors",
                json={
                    "name": "CMDB Registered SSH Probe",
                    "site_code": "SEMARANG",
                    "target_type": "TCP",
                    "target_endpoint": f"{cmdb_ip}:22",
                    "host": assets[0]["hostname"],
                    "timeout_ms": 2000,
                },
            )
            self.assertEqual(good_tcp.status_code, 201, good_tcp.text)
            self.assertEqual(good_tcp.json()["target_type"], "TCP")
            self.assertEqual(good_tcp.json()["target_endpoint"], f"{cmdb_ip}:22")

    def test_43_v71_csv_exports_site_isolation_and_formula_neutralization(self) -> None:
        with self.TestClient(self.app) as anon, self.TestClient(self.app) as spv, self.TestClient(self.app) as hq:
            for ep in ("/api/v1/export/tickets.csv", "/api/v1/export/assets.csv", "/api/v1/export/vulnerabilities.csv"):
                self.assertEqual(anon.get(ep).status_code, 401)

            self._login(spv, "supervisor@transcosmos.local")
            self._login(hq, "hq.operator@transcosmos.local")

            formula_title = "=cmd|' /C calc'!A0"
            payload = {
                "external_id": f"CSV-FORMULA-{int(time.time())}",
                "source_type": "NOC",
                "source_tool": "Zabbix",
                "site_code": "SEMARANG",
                "host": "smg-app-01",
                "rule_id": f"CSV-INJ-{int(time.time())}",
                "rule_level": 10,
                "title": formula_title,
                "raw_summary": "Formula injection regression test",
            }
            raw_body = json.dumps(payload).encode("utf-8")
            sig = self.compute_hmac(raw_body, TEST_HMAC_SECRET)
            ing = spv.post(
                "/api/v1/ingest/alert",
                content=raw_body,
                headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
            )
            self.assertEqual(ing.status_code, 202, ing.text)

            t_csv = spv.get("/api/v1/export/tickets.csv")
            self.assertEqual(t_csv.status_code, 200)
            self.assertIn("text/csv", t_csv.headers.get("content-type", ""))
            self.assertIn("'=cmd|", t_csv.text)
            self.assertNotIn(",=cmd|", t_csv.text)

            # Site isolation: HQ operator cannot see SEMARANG rows in CSV export
            hq_csv = hq.get("/api/v1/export/tickets.csv", params={"site": "SEMARANG"})
            self.assertEqual(hq_csv.status_code, 200)
            self.assertNotIn("'=cmd|", hq_csv.text)
            self.assertNotIn(",SEMARANG,", hq_csv.text)

            a_csv = spv.get("/api/v1/export/assets.csv")
            v_csv = spv.get("/api/v1/export/vulnerabilities.csv")
            self.assertEqual(a_csv.status_code, 200)
            self.assertEqual(v_csv.status_code, 200)
            self.assertIn("hostname,ip_address,site_code", a_csv.text)
            self.assertIn("cve_id,site_code,asset_host", v_csv.text)

    def test_44_v71_smtp_fanout_dry_run_and_live_dlq_handling(self) -> None:
        from unittest.mock import MagicMock, patch
        from backend.adapters.connectors import ChatOpsNotifierAdapter
        from backend.database import SessionLocal
        from backend.models import DeadLetterEvent, NotificationLog

        env_keys = (
            "SNOC_EXECUTION_MODE",
            "SNOC_CHATOPS_WEBHOOK_URL",
            "SNOC_SMTP_HOST",
            "SNOC_SMTP_PORT",
            "SNOC_SMTP_USE_TLS",
            "SNOC_SMTP_TO_EMAILS",
            "SNOC_ALLOWED_CONNECTOR_HOSTS",
        )
        prev = {k: os.environ.get(k) for k in env_keys}
        try:
            os.environ["SNOC_EXECUTION_MODE"] = "LIVE"
            os.environ["SNOC_CHATOPS_WEBHOOK_URL"] = "https://hooks.example.test/snoc"
            os.environ["SNOC_SMTP_HOST"] = "smtp.example.test"
            os.environ["SNOC_SMTP_PORT"] = "587"
            os.environ["SNOC_SMTP_USE_TLS"] = "true"
            os.environ["SNOC_SMTP_TO_EMAILS"] = "noc@example.test,soc@example.test"
            os.environ["SNOC_ALLOWED_CONNECTOR_HOSTS"] = "hooks.example.test,smtp.example.test"
            self.get_settings.cache_clear()

            mock_resp = MagicMock()
            mock_resp.raise_for_status.return_value = None
            mock_http = MagicMock()
            mock_http.__enter__.return_value = mock_http
            mock_http.post.return_value = mock_resp

            mock_smtp = MagicMock()
            mock_smtp.__enter__.return_value = mock_smtp

            db = SessionLocal()
            try:
                before_logs = db.query(NotificationLog).count()
                with (
                    patch("backend.adapters.connectors.httpx.Client", return_value=mock_http),
                    patch("backend.adapters.connectors.smtplib.SMTP", return_value=mock_smtp),
                ):
                    status_ok = ChatOpsNotifierAdapter.notify(
                        db,
                        site_code="SEMARANG",
                        severity="HIGH",
                        title="v71 Multi-Channel Fan-Out Test",
                        summary="Verify Teams webhook + SMTP relay fan-out",
                    )
                    db.commit()
                self.assertEqual(status_ok, "SENT")
                self.assertEqual(db.query(NotificationLog).count(), before_logs + 2)
                latest_channels = {
                    row.channel: row.status
                    for row in db.query(NotificationLog).order_by(NotificationLog.id.desc()).limit(2).all()
                }
                self.assertEqual(latest_channels.get("#snoc-war-room"), "SENT")
                self.assertEqual(latest_channels.get("smtp:2_rcpt"), "SENT")
                mock_smtp.starttls.assert_called_once()
                mock_smtp.send_message.assert_called_once()

                # When SMTP raises, failure is logged and recorded in DLQ
                before_dlq = db.query(DeadLetterEvent).count()
                with (
                    patch("backend.adapters.connectors.httpx.Client", return_value=mock_http),
                    patch("backend.adapters.connectors.smtplib.SMTP", side_effect=OSError("SMTP unreachable")),
                ):
                    status_partial = ChatOpsNotifierAdapter.notify(
                        db,
                        site_code="SEMARANG",
                        severity="CRITICAL",
                        title="v71 SMTP Failure DLQ Test",
                        summary="Verify SMTP failure isolation into DLQ",
                    )
                    db.commit()
                self.assertEqual(status_partial, "PARTIAL_DLQ")
                self.assertEqual(db.query(DeadLetterEvent).count(), before_dlq + 1)
            finally:
                db.close()
        finally:
            for k, val in prev.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val
            self.get_settings.cache_clear()

    def test_45_v71_oidc_production_requires_jwks_and_rs256_path(self) -> None:
        from datetime import datetime, timezone
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch
        import jwt as pyjwt
        from cryptography.hazmat.primitives.asymmetric import rsa

        env_keys = (
            "SNOC_APP_ENV",
            "SNOC_OIDC_ENABLED",
            "SNOC_OIDC_ISSUER_URL",
            "SNOC_OIDC_CLIENT_ID",
            "SNOC_OIDC_JWKS_URL",
            "SNOC_ALLOWED_CONNECTOR_HOSTS",
        )
        prev = {k: os.environ.get(k) for k in env_keys}
        try:
            os.environ["SNOC_APP_ENV"] = "production"
            os.environ["SNOC_OIDC_ENABLED"] = "true"
            os.environ["SNOC_OIDC_ISSUER_URL"] = "https://idp.example.test"
            os.environ["SNOC_OIDC_CLIENT_ID"] = "snoc-flow-prod"
            os.environ["SNOC_OIDC_JWKS_URL"] = ""
            os.environ["SNOC_ALLOWED_CONNECTOR_HOSTS"] = "idp.example.test"
            self.get_settings.cache_clear()

            hs_tok = pyjwt.encode(
                {
                    "email": "prod.sso@transcosmos.local",
                    "name": "Prod SSO",
                    "groups": ["SNOC-Supervisors"],
                    "site_code": "SEMARANG",
                    "iss": "https://idp.example.test",
                    "aud": "snoc-flow-prod",
                    "exp": int(datetime.now(timezone.utc).timestamp()) + 300,
                },
                os.environ["SNOC_JWT_SECRET"],
                algorithm="HS256",
            )
            with self.TestClient(self.app) as anon:
                fail_resp = anon.post("/api/v1/auth/oidc/exchange", json={"id_token": hs_tok})
                self.assertEqual(fail_resp.status_code, 503, fail_resp.text)

                # Configure JWKS URL -> RS256 signed JWT authenticates cleanly
                os.environ["SNOC_OIDC_JWKS_URL"] = "https://idp.example.test/.well-known/jwks.json"
                self.get_settings.cache_clear()

                priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                rs_tok = pyjwt.encode(
                    {
                        "email": "prod.sso@transcosmos.local",
                        "name": "Prod SSO RS256",
                        "groups": ["SNOC-Supervisors"],
                        "site_code": "SEMARANG",
                        "iss": "https://idp.example.test",
                        "aud": "snoc-flow-prod",
                        "exp": int(datetime.now(timezone.utc).timestamp()) + 300,
                    },
                    priv_key,
                    algorithm="RS256",
                    headers={"kid": "test-rsa-key-1"},
                )

                mock_jwk_client = MagicMock()
                mock_jwk_client.get_signing_key_from_jwt.return_value = SimpleNamespace(key=priv_key.public_key())
                with patch("jwt.PyJWKClient", return_value=mock_jwk_client) as jwk_cls:
                    ok_resp = anon.post("/api/v1/auth/oidc/exchange", json={"id_token": rs_tok})
                    self.assertEqual(ok_resp.status_code, 200, ok_resp.text)
                    self.assertEqual(ok_resp.json()["user"]["role"], "SUPERVISOR")
                    jwk_cls.assert_called_once()
                    mock_jwk_client.get_signing_key_from_jwt.assert_called_once_with(rs_tok)
        finally:
            for k, val in prev.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val
            self.get_settings.cache_clear()

    def test_46_v72_readiness_endpoint_and_redis_pubsub_sse_bridge(self) -> None:
        import asyncio
        from unittest.mock import MagicMock
        from backend.distributed import set_redis_client_for_test
        from backend.events import EventHub, SSE_REDIS_CHANNEL

        with self.TestClient(self.app) as client:
            h = client.get("/api/v1/health")
            self.assertEqual(h.status_code, 200)
            self.assertEqual(h.json()["version"], "8.0.0")

            # Unconfigured Redis -> 200 ready with database=ok, redis=not_configured
            set_redis_client_for_test(None)
            r1 = client.get("/api/v1/ready")
            self.assertEqual(r1.status_code, 200, r1.text)
            self.assertEqual(r1.json()["status"], "ready")
            self.assertEqual(r1.json()["database"], "ok")

            # Healthy Redis -> 200 ready with redis=ok
            good_redis = MagicMock()
            good_redis.ping.return_value = True
            set_redis_client_for_test(good_redis)
            try:
                r2 = client.get("/api/v1/ready")
                self.assertEqual(r2.status_code, 200, r2.text)
                self.assertEqual(r2.json()["redis"], "ok")

                # Failing Redis -> 503 not_ready
                bad_redis = MagicMock()
                bad_redis.ping.side_effect = ConnectionError("Redis down")
                set_redis_client_for_test(bad_redis)
                r3 = client.get("/api/v1/ready")
                self.assertEqual(r3.status_code, 503, r3.text)
                self.assertEqual(r3.json()["status"], "not_ready")
                self.assertEqual(r3.json()["redis"], "error")
            finally:
                set_redis_client_for_test(None)

        # Redis Pub/Sub cross-worker SSE isolation & fan-out
        hub_a = EventHub()
        hub_b = EventHub()
        pub_redis = MagicMock()
        set_redis_client_for_test(pub_redis)
        try:
            async def _exercise_sse():
                q_smg, _ = hub_b.subscribe("SEMARANG")
                q_hq, _ = hub_b.subscribe("HQ_JAKARTA")
                hub_a.publish("incident_created", "SEMARANG", {"ticket": "INC-720"})
                pub_redis.publish.assert_called_once()
                chan, raw_msg = pub_redis.publish.call_args[0]
                self.assertEqual(chan, SSE_REDIS_CHANNEL)
                delivered = hub_b.handle_redis_message(raw_msg)
                self.assertEqual(delivered, 1)
                self.assertEqual(hub_a.handle_redis_message(raw_msg), 0)
                await asyncio.sleep(0.05)
                ev = q_smg.get_nowait()
                self.assertEqual(ev["data"]["ticket"], "INC-720")
                self.assertTrue(q_hq.empty())

            asyncio.run(_exercise_sse())
        finally:
            set_redis_client_for_test(None)

    def test_47_v72_collector_real_udp_syslog_listener_and_retry_buffer(self) -> None:
        import socket
        import threading
        from unittest.mock import patch
        from automation.snoc_collector import (
            CollectorRetryBuffer,
            _flush_events,
            parse_syslog_message,
            run_udp_collector_once,
        )

        # Bounded FIFO retry buffer
        buf = CollectorRetryBuffer(max_items=2)
        buf.enqueue([{"id": 1}, {"id": 2}, {"id": 3}])
        self.assertEqual(len(buf), 2)
        self.assertEqual([x["id"] for x in buf.drain_all()], [2, 3])
        self.assertEqual(len(buf), 0)

        # Reserve free UDP loopback port, run collector listener, send real UDP syslog packet
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tmp:
            tmp.bind(("127.0.0.1", 0))
            udp_port = int(tmp.getsockname()[1])

        captured: dict = {}

        def _recv_worker() -> None:
            p, evs = run_udp_collector_once("127.0.0.1", udp_port, "SEMARANG", timeout_sec=0.8, max_packets=5)
            captured["port"] = p
            captured["events"] = evs

        t = threading.Thread(target=_recv_worker)
        t.start()
        time.sleep(0.12)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(
                b"<131>Dec 18 15:40:00 cisco-core-smg %BGP-5-ADJCHANGE: neighbor 10.20.1.2 Down",
                ("127.0.0.1", udp_port),
            )
        t.join(timeout=3.0)
        self.assertEqual(captured.get("port"), udp_port)
        self.assertEqual(len(captured.get("events", [])), 1)
        self.assertEqual(captured["events"][0]["rule_id"], "NET-BGP-NEIGHBOR-DOWN")

        # Flush failure -> re-buffers; subsequent success -> drains cleanly
        ev = parse_syslog_message("sw-smg-01 link down", "10.10.1.5", "SEMARANG")
        with patch("automation.snoc_collector.push_to_snoc", return_value=(503, {"error": "unavailable"})):
            ok_fail, code_fail, _ = _flush_events("http://127.0.0.1:8000", "SEMARANG", [ev], buf, api_key="snoc_test")
            self.assertFalse(ok_fail)
            self.assertEqual(code_fail, 503)
            self.assertEqual(len(buf), 1)

        with patch("automation.snoc_collector.push_to_snoc", return_value=(202, {"accepted": 1})):
            ok_pass, code_pass, _ = _flush_events("http://127.0.0.1:8000", "SEMARANG", [], buf, api_key="snoc_test")
            self.assertTrue(ok_pass)
            self.assertEqual(code_pass, 202)
            self.assertEqual(len(buf), 0)

    def test_48_v72_watchdog_live_synthetic_probes_and_real_dlq_replay(self) -> None:
        from unittest.mock import MagicMock, patch
        from backend.database import SessionLocal
        from backend.models import DeadLetterEvent
        from backend.services.watchdog_service import replay_dlq_event, run_watchdog_cycle
        from backend.repositories.snoc_repo import SnocRepository

        # Verify watchdog auto-runs synthetic probes when run_probes=True
        db = SessionLocal()
        try:
            res = run_watchdog_cycle(db, request_id="test48-wd", run_probes=True)
            self.assertGreaterEqual(res["monitors_checked"], 1)
            self.assertIn("monitor_failures", res)
        finally:
            db.close()

        # Verify real DLQ replay re-dispatches SMTP and returns 502 on failure -> 200 REPLAYED on recovery
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")
            env_keys = ("SNOC_EXECUTION_MODE", "SNOC_SMTP_HOST", "SNOC_SMTP_TO_EMAILS", "SNOC_ALLOWED_CONNECTOR_HOSTS")
            prev = {k: os.environ.get(k) for k in env_keys}
            try:
                os.environ["SNOC_EXECUTION_MODE"] = "LIVE"
                os.environ["SNOC_SMTP_HOST"] = "smtp.example.test"
                os.environ["SNOC_SMTP_TO_EMAILS"] = "oncall@example.test"
                os.environ["SNOC_ALLOWED_CONNECTOR_HOSTS"] = "smtp.example.test"
                self.get_settings.cache_clear()

                db = SessionLocal()
                try:
                    dlq = SnocRepository(db).create_dlq_event(
                        event_type="SMTP_EMAIL_NOTIFY",
                        site_code="SEMARANG",
                        target_system="SMTP Relay",
                        payload={"severity": "CRITICAL", "title": "Replay Test", "summary": "Verify replay dispatch"},
                        error_message="Initial timeout",
                    )
                    db.commit()
                    dlq_id = dlq.id
                finally:
                    db.close()

                with patch("backend.adapters.connectors.smtplib.SMTP", side_effect=OSError("Still unreachable")):
                    fail_rep = spv.post(f"/api/v1/ops/dlq/{dlq_id}/replay")
                    self.assertEqual(fail_rep.status_code, 502, fail_rep.text)

                mock_smtp = MagicMock()
                mock_smtp.__enter__.return_value = mock_smtp
                with patch("backend.adapters.connectors.smtplib.SMTP", return_value=mock_smtp):
                    ok_rep = spv.post(f"/api/v1/ops/dlq/{dlq_id}/replay")
                    self.assertEqual(ok_rep.status_code, 200, ok_rep.text)
                    self.assertEqual(ok_rep.json()["status"], "REPLAYED")
                    mock_smtp.send_message.assert_called_once()
            finally:
                for k, val in prev.items():
                    if val is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = val
                self.get_settings.cache_clear()

    def test_49_v72_prod_manifests_nginx_k8s_and_cli_strict_prod(self) -> None:
        from types import SimpleNamespace
        import yaml
        from backend.cli import build_parser, cmd_check_config

        root_dir = Path(__file__).resolve().parent.parent
        compose = yaml.safe_load((root_dir / "docker-compose.prod.yml").read_text(encoding="utf-8"))
        self.assertNotIn("rabbitmq", compose["services"])
        self.assertIn("SNOC_CONNECTOR_ENC_KEY", compose["services"]["snoc-flow"]["environment"])
        self.assertIn("SNOC_OIDC_JWKS_URL", compose["services"]["snoc-flow"]["environment"])
        self.assertIn("SNOC_SMTP_HOST", compose["services"]["snoc-watchdog"]["environment"])

        nginx_conf = (root_dir / "deploy" / "nginx" / "snoc-flow.conf").read_text(encoding="utf-8")
        self.assertIn("location = /api/v1/events/stream", nginx_conf)
        self.assertIn("proxy_buffering off;", nginx_conf)
        self.assertIn("location /api/v1/ingest/", nginx_conf)

        k8s_docs = list(yaml.safe_load_all((root_dir / "deploy" / "k8s" / "deployment.yaml").read_text(encoding="utf-8")))
        api_container = k8s_docs[0]["spec"]["template"]["spec"]["containers"][0]
        self.assertTrue(api_container["image"].endswith(":8.0.0"))
        self.assertEqual(api_container["readinessProbe"]["httpGet"]["path"], "/api/v1/ready")
        self.assertTrue(any(vm["mountPath"] == "/data/workflows" for vm in api_container["volumeMounts"]))

        netpol = yaml.safe_load((root_dir / "deploy" / "k8s" / "networkpolicy.yaml").read_text(encoding="utf-8"))
        egress_ports = {p["port"] for rule in netpol["spec"]["egress"] for p in rule.get("ports", [])}
        self.assertTrue({587, 465}.issubset(egress_ports))

        self.assertTrue((root_dir / "requirements.lock").exists())

        # CLI check-readiness alias & strict-prod catches missing OIDC JWKS / Fernet key
        parsed = build_parser().parse_args(["check-readiness", "--strict-prod"])
        self.assertEqual(parsed.command, "check-readiness")

        env_keys = ("SNOC_APP_ENV", "SNOC_OIDC_ENABLED", "SNOC_OIDC_JWKS_URL", "SNOC_CONNECTOR_ENC_KEY")
        prev = {k: os.environ.get(k) for k in env_keys}
        try:
            os.environ["SNOC_APP_ENV"] = "production"
            os.environ["SNOC_OIDC_ENABLED"] = "true"
            os.environ["SNOC_OIDC_JWKS_URL"] = ""
            os.environ["SNOC_CONNECTOR_ENC_KEY"] = ""
            self.get_settings.cache_clear()
            exit_code = cmd_check_config(SimpleNamespace(strict_prod=True))
            self.assertEqual(exit_code, 2)
        finally:
            for k, val in prev.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val
            self.get_settings.cache_clear()

    def test_50_v8_mitre_mapping_coverage_matrix_and_playbooks(self) -> None:
        from backend.services.workflow_engine import load_workflows

        wfs = {w["id"] for w in load_workflows()}
        for expected in ("wf-soc-phishing-email", "wf-soc-malware-ransomware", "wf-soc-owasp-web-exploit"):
            self.assertIn(expected, wfs)

        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")
            health = spv.get("/api/v1/health").json()
            self.assertEqual(health["version"], "8.0.0")

            # Ingest phishing & OWASP SQLi -> confirm auto MITRE tags
            for rule_id, expected_tech in (("WAZUH-PHISH-001", "T1566"), ("WAF-OWASP-SQLI", "T1190")):
                body = json.dumps({
                    "external_id": f"V8-MITRE-{rule_id}-{int(time.time())}",
                    "source_type": "SOC",
                    "source_tool": "Wazuh",
                    "site_code": "SEMARANG",
                    "host": "portal-cx.transcosmos.co.id",
                    "src_ip": "185.220.101.44",
                    "rule_id": rule_id,
                    "rule_level": 11,
                    "title": f"Test {rule_id}",
                    "raw_summary": f"MITRE auto-mapping verification for {rule_id}",
                }).encode("utf-8")
                sig = self.compute_hmac(body, TEST_HMAC_SECRET)
                ing = spv.post("/api/v1/ingest/alert", content=body, headers={"X-Webhook-Signature": sig})
                self.assertEqual(ing.status_code, 202, ing.text)

            mat = spv.get("/api/v1/soc/mitre-matrix")
            self.assertEqual(mat.status_code, 200, mat.text)
            tech_map = {m["technique_id"]: m["total_hits"] for m in mat.json()["matrix"]}
            self.assertGreaterEqual(tech_map.get("T1566", 0), 1)
            self.assertGreaterEqual(tech_map.get("T1190", 0), 1)

    def test_51_v8_triage_disposition_false_positive_and_rule_tuning(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as hq:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(hq, "hq.operator@transcosmos.local")

            tickets = spv.get("/api/v1/tickets", params={"site": "SEMARANG"}).json()
            self.assertGreaterEqual(len(tickets), 1)
            tid = tickets[0]["id"]

            # Cross-site HQ user cannot update SEMARANG triage -> 403
            self.assertEqual(
                hq.patch(f"/api/v1/tickets/{tid}/triage", json={"triage_disposition": "FALSE_POSITIVE"}).status_code,
                403,
            )

            # SSRF blocked on private war_room_url
            bad_wr = spv.patch(
                f"/api/v1/tickets/{tid}/triage",
                json={"triage_disposition": "TRUE_POSITIVE", "war_room_url": "https://169.254.169.254/latest"},
            )
            self.assertEqual(bad_wr.status_code, 400, bad_wr.text)

            # Valid FALSE_POSITIVE + tuning note triggers tuning recommendation
            ok_tr = spv.patch(
                f"/api/v1/tickets/{tid}/triage",
                json={
                    "triage_disposition": "FALSE_POSITIVE",
                    "tuning_note": "Scheduled internal scanner traffic",
                    "war_room_url": "https://meet.jit.si/snoc-incident-warroom",
                },
            )
            self.assertEqual(ok_tr.status_code, 200, ok_tr.text)
            self.assertEqual(ok_tr.json()["triage_disposition"], "FALSE_POSITIVE")

            tune = spv.get("/api/v1/soc/rule-tuning")
            self.assertEqual(tune.status_code, 200, tune.text)
            self.assertGreaterEqual(tune.json()["rules_needing_tuning"], 1)

            pir = spv.get(f"/api/v1/tickets/{tid}/pir")
            self.assertEqual(pir.status_code, 200, pir.text)
            self.assertIn("MITRE ATT&CK", pir.json()["markdown_report"])
            self.assertIn("FALSE_POSITIVE", pir.json()["markdown_report"])

    def test_52_v8_public_asset_defacement_drift_ssrf_and_accept_baseline(self) -> None:
        with self.TestClient(self.app) as spv:
            self._login(spv, "supervisor@transcosmos.local")

            # SSRF metadata URL rejected
            bad_pub = spv.post(
                "/api/v1/soc/public-assets",
                json={
                    "name": "Bad Metadata Asset",
                    "site_code": "SEMARANG",
                    "url": "https://169.254.169.254/latest/meta-data/",
                    "domain": "169.254.169.254",
                },
            )
            self.assertEqual(bad_pub.status_code, 400, bad_pub.text)

            assets = spv.get("/api/v1/soc/public-assets", params={"site": "SEMARANG"}).json()
            self.assertGreaterEqual(len(assets), 1)
            aid = assets[0]["id"]

            scan = spv.post("/api/v1/soc/public-assets/scan", json={"site_code": "SEMARANG", "simulate_drift_id": aid})
            self.assertEqual(scan.status_code, 200, scan.text)
            self.assertEqual(scan.json()["drifts_detected"], 1)

            acc = spv.post(f"/api/v1/soc/public-assets/{aid}/accept-baseline")
            self.assertEqual(acc.status_code, 200, acc.text)
            self.assertEqual(acc.json()["last_status"], "BASELINE_OK")

    def test_53_v8_threat_hunting_raw_alerts_and_purple_team_detection_test(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as l1:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(l1, "l1.operator@transcosmos.local")

            # Raw IOC search finds phishing alerts by MITRE technique T1566
            hunt = spv.get("/api/v1/soc/hunt/alerts", params={"mitre": "T1566"})
            self.assertEqual(hunt.status_code, 200, hunt.text)
            self.assertGreaterEqual(len(hunt.json()), 1)
            self.assertEqual(hunt.json()[0]["mitre_technique_id"], "T1566")

            # L1 cannot run purple team detection test -> 403
            self.assertEqual(l1.post("/api/v1/soc/detection-test", json={}).status_code, 403)

            pt = spv.post("/api/v1/soc/detection-test", json={})
            self.assertEqual(pt.status_code, 200, pt.text)
            self.assertEqual(pt.json()["total_hypotheses"], 5)
            self.assertEqual(pt.json()["passed"], 5, pt.text)

    def test_54_v8_monthly_soc_report_json_and_markdown_download(self) -> None:
        with self.TestClient(self.app) as anon, self.TestClient(self.app) as mgr:
            self.assertEqual(anon.get("/api/v1/soc/reports/monthly").status_code, 401)
            self._login(mgr, "manager@transcosmos.local")

            rep = mgr.get("/api/v1/soc/reports/monthly")
            self.assertEqual(rep.status_code, 200, rep.text)
            self.assertIn("total_alerts", rep.json()["metrics"])
            self.assertIn("fp_rate_pct", rep.json()["metrics"])

            md = mgr.get("/api/v1/soc/reports/monthly", params={"format": "markdown"})
            self.assertEqual(md.status_code, 200)
            self.assertIn("text/markdown", md.headers.get("content-type", ""))
            self.assertIn("Monthly IT Security & SNOC Executive Report", md.text)

    def test_55_v8_call_tree_service_requests_maintenance_notify_and_case10(self) -> None:
        with self.TestClient(self.app) as spv, self.TestClient(self.app) as l1:
            self._login(spv, "supervisor@transcosmos.local")
            self._login(l1, "l1.operator@transcosmos.local")

            # Call-tree create & delete
            ct = spv.post(
                "/api/v1/soc/call-tree",
                json={
                    "site_code": "SEMARANG",
                    "priority_order": 3,
                    "full_name": "Test On-Call Lead",
                    "role_title": "L3 Incident Commander",
                    "phone": "+62-811-9999-001",
                    "email": "ic@transcosmos.local",
                    "notify_method": "PHONE_AND_EMAIL",
                },
            )
            self.assertEqual(ct.status_code, 201, ct.text)
            self.assertEqual(spv.delete(f"/api/v1/soc/call-tree/{ct.json()['id']}").status_code, 200)

            # Service Request queue SLA check
            sr = l1.post(
                "/api/v1/soc/service-requests",
                json={
                    "site_code": "SEMARANG",
                    "request_type": "RULE_CREATION",
                    "title": "New Wazuh rule for S3 bucket exposure",
                    "description": "Create custom detection rule with MITRE persistence tag.",
                },
            )
            self.assertEqual(sr.status_code, 201, sr.text)
            self.assertEqual(sr.json()["first_response_sla_hours"], 1)
            self.assertEqual(sr.json()["completion_sla_hours"], 420)
            self.assertEqual(
                l1.patch(f"/api/v1/soc/service-requests/{sr.json()['id']}", json={"status": "COMPLETED"}).status_code,
                403,
            )
            done_sr = spv.patch(
                f"/api/v1/soc/service-requests/{sr.json()['id']}",
                json={"status": "COMPLETED", "assigned_to": "supervisor@transcosmos.local"},
            )
            self.assertEqual(done_sr.status_code, 200, done_sr.text)
            self.assertEqual(done_sr.json()["status"], "COMPLETED")

            # Maintenance Window emits ChatOps notice
            before_n = len(spv.get("/api/v1/ops/notifications").json())
            mw = spv.post(
                "/api/v1/ops/maintenance",
                json={
                    "site_code": "SEMARANG",
                    "target_scope": "app-cx-smg-01",
                    "reason": "Kernel security patching window",
                    "duration_minutes": 30,
                },
            )
            self.assertEqual(mw.status_code, 201, mw.text)
            notifs = spv.get("/api/v1/ops/notifications").json()
            self.assertGreaterEqual(len(notifs), before_n)
            self.assertTrue(any("MAINTENANCE NOTICE" in n["title"] for n in notifs))
            spv.delete(f"/api/v1/ops/maintenance/{mw.json()['id']}")

            # Case 10 E2E simulator
            c10 = spv.post("/api/v1/simulator/run/case10_v8_soc_maturity_phishing_owasp_defacement")
            self.assertEqual(c10.status_code, 200, c10.text)
            self.assertIsNotNone(c10.json()["metrics"]["phishing_ticket"])
            self.assertIsNotNone(c10.json()["metrics"]["owasp_sqli_ticket"])


if __name__ == "__main__":
    unittest.main()
