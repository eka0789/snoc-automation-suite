"""Interactive 4 Case Problem Simulator (Manual vs Automated SNOC live proof)."""

from datetime import timedelta
import uuid

from fastapi import HTTPException, status
from sqlalchemy import delete
from sqlalchemy.orm import Session

from backend.models import (
    Alert,
    Asset,
    AuditLog,
    CapaAction,
    ChangeRecord,
    DeadLetterEvent,
    DecisionLedgerEntry,
    EscalationContact,
    GuardrailAction,
    MaintenanceWindow,
    NotificationLog,
    PublicAssetMonitor,
    SecurityServiceRequest,
    ShadowAssetFinding,
    ShiftHandover,
    ShiftRosterEntry,
    SyntheticMonitor,
    Ticket,
    User,
    VulnerabilityFinding,
    utc_now,
)
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    CapaCreateIn,
    ChangeCreateIn,
    CloudCmdbItemIn,
    GuardrailRequestIn,
    MaintenanceCreateIn,
    VulnerabilityIn,
    WebhookAlertIn,
)
from backend.seed import seed_demo_data
from backend.services.connector_service import (
    ingest_via_dynamic_connector,
    sync_cloud_cmdb_inventory,
    test_connector_health,
)
from backend.services.enterprise_service import create_change_record
from backend.services.ingest_queue import drain_ingest_queue, enqueue_alert_payload
from backend.services.ledger_service import create_maintenance_window
from backend.services.monitor_service import run_synthetic_probes
from backend.services.pir_service import generate_ticket_pir
from backend.services.snoc_engine import ingest_alert, request_guardrail_action
from backend.services.vuln_service import create_capa_action, ingest_vulnerability
from backend.services.watchdog_service import run_watchdog_cycle
from backend.services.webhook_normalizer import (
    normalize_aws_payload,
    normalize_cloudflare_payload,
    normalize_syslog_snmp_payload,
)


def _simulate_case1_alert_storm(db: Session, user: User, request_id: str) -> dict:
    """Case 1: 25 rapid burst alerts deduplicate cleanly into 2 enriched GLPI tickets (92% noise cut)."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    target_web = "app-cx-smg-01" if site == "SEMARANG" else "app-hq-01"
    target_gw = "gw-smg-clientA" if site == "SEMARANG" else "gw-hq-core"

    results = []
    for idx in range(20):
        res = ingest_alert(
            db,
            WebhookAlertIn(
                external_id=f"SIM-C1-SOC-{uuid.uuid4().hex[:6]}-{idx}",
                source_type="SOC",
                source_tool="Wazuh",
                site_code=site,
                host=target_web,
                src_ip="203.0.113.50",
                rule_id="WAZUH-5712",
                rule_level=10,
                title="SSH Brute-Force Terdeteksi dari 203.0.113.50",
                raw_summary=f"Percobaan login SSH gagal berulang #{idx + 1} ke akun deploy",
            ),
            request_id=request_id,
            actor_email=user.email,
        )
        results.append(res)

    for idx in range(5):
        res = ingest_alert(
            db,
            WebhookAlertIn(
                external_id=f"SIM-C1-NOC-{uuid.uuid4().hex[:6]}-{idx}",
                source_type="NOC",
                source_tool="Zabbix",
                site_code=site,
                host=target_gw,
                src_ip=None,
                rule_id="ZABBIX-VOIP-JITTER",
                rule_level=9,
                title="VoIP Jitter > 45ms pada Trunk SIP Klien A",
                raw_summary=f"Sampel jitter QoS {48 + idx}ms pada antrean VLAN-30-VoIP",
            ),
            request_id=request_id,
            actor_email=user.email,
        )
        results.append(res)

    created = sum(1 for r in results if r["action"] == "CREATED_TICKET")
    deduped = sum(1 for r in results if r["action"] == "DEDUPLICATED")
    return {
        "case_id": "case1_alert_storm",
        "title": "Simulasi 1 — Badai 25 Alert Masuk Beruntun",
        "before_manual": "L1 menerima 25 notifikasi terpisah dan berisiko membuat 25 tiket kembar di GLPI (~45 menit triase manual).",
        "after_automated": f"25 alert otomatis dikompresi menjadi {created} tiket unik ({deduped} alert digabung ke tiket aktif + tautan Runbook & Asset Owner).",
        "metrics": {"ingested": 25, "created_tickets": created, "deduplicated": deduped},
    }


def _simulate_case2_snoc_correlation(db: Session, user: User, request_id: str) -> dict:
    """Case 2: NOC anomaly + SOC brute-force success on same host escalate into 1 correlated P1 SNOC incident."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    host = "app-cx-smg-01" if site == "SEMARANG" else "app-hq-01"

    r1 = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C2-NOC-{uuid.uuid4().hex[:6]}",
            source_type="NOC",
            source_tool="Zabbix",
            site_code=site,
            host=host,
            src_ip=None,
            rule_id="ZABBIX-CPU-95",
            rule_level=9,
            title="Lonjakan CPU 98% & Thread API Penuh",
            raw_summary="CPU host bertahan >95% selama 10 menit disertai lonjakan koneksi keluar.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )
    r2 = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C2-SOC-{uuid.uuid4().hex[:6]}",
            source_type="SOC",
            source_tool="Wazuh",
            site_code=site,
            host=host,
            src_ip="198.51.100.77",
            rule_id="WAZUH-100105",
            rule_level=13,
            title="Login SSH Sukses Setelah Brute-Force (T1110)",
            raw_summary="User deploy berhasil login dari 198.51.100.77 setelah 35x gagal dan menjalankan sudo useradd.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )
    return {
        "case_id": "case2_snoc_correlation",
        "title": "Simulasi 2 — Korelasi Silang NOC (CPU 98%) + SOC (Kompromi SSH)",
        "before_manual": "NOC mengira hanya aplikasi lambat dan hendak me-restart server; SOC terlambat tahu ada login sukses mencurigakan.",
        "after_automated": f"SNOC Engine mengorelasikan kedua sinyal dalam jendela 15 menit menjadi Tiket P1 {r2['ticket_code']} (Kategori: SNOC_CORRELATED) agar server TIDAK asal di-restart.",
        "metrics": {"correlated_ticket": r2["ticket_code"], "noc_initial": r1["ticket_code"]},
    }


def _simulate_case3_guardrail_safety(db: Session, user: User, request_id: str) -> dict:
    """Case 3: Auto-block stops Office NAT via Allowlist while real attacker waits Supervisor approval."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    repo = SnocRepository(db)
    tickets = repo.list_tickets(site_scope=user.site_code, requested_site=site)
    if not tickets:
        ingest_alert(
            db,
            WebhookAlertIn(
                external_id=f"SIM-C3-BASE-{uuid.uuid4().hex[:6]}",
                source_type="SOC",
                source_tool="Wazuh",
                site_code=site,
                host="gw-smg-clientA" if site == "SEMARANG" else "gw-hq-core",
                src_ip="198.51.100.77",
                rule_id="WAZUH-100105",
                rule_level=12,
                title="Permintaan Isolasi Gateway Klien A",
                raw_summary="Aktivitas C2 dan upaya brute-force terdeteksi pada perimeter.",
            ),
            request_id=request_id,
            actor_email=user.email,
        )
        tickets = repo.list_tickets(site_scope=user.site_code, requested_site=site)

    ref_ticket = tickets[0]
    nat_guard = request_guardrail_action(
        db,
        GuardrailRequestIn(
            ticket_id=ref_ticket.id,
            action_type="BLOCK_IP_FORTIGATE",
            target="103.10.20.1",
            reason="Simulasi kesalahan operator/auto-SOAR mencoba blokir IP NAT Kantor Semarang",
            ttl_hours=4,
        ),
        user=user,
        request_id=request_id,
    )
    attacker_guard = request_guardrail_action(
        db,
        GuardrailRequestIn(
            ticket_id=ref_ticket.id,
            action_type="BLOCK_IP_FORTIGATE",
            target="198.51.100.77",
            reason="IP penyerang eksternal terbukti akses WebShell & SSH brute-force berhasil",
            ttl_hours=12,
        ),
        user=user,
        request_id=request_id,
    )
    return {
        "case_id": "case3_guardrail_safety",
        "title": "Simulasi 3 — Guardrail Anti-Outage Allowlist & Approval Supervisor",
        "before_manual": "Otomasi mentah memblokir IP NAT kantor -> 150 agen site Semarang langsung terputus total.",
        "after_automated": f"Permintaan blokir 103.10.20.1 otomatis DITOLAK guardrail ({nat_guard.status}), sementara IP penyerang 198.51.100.77 masuk antrean {attacker_guard.status} dengan TTL 12 jam.",
        "metrics": {"nat_status": nat_guard.status, "attacker_status": attacker_guard.status},
    }


def _simulate_case4_ops_audit_drift(db: Session, user: User, request_id: str) -> dict:
    """Case 4: Detect dead Wazuh agent + Ansible SSH drift and draft written 5-point handover."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    repo = SnocRepository(db)

    vdi_host = "vdi-agent-042" if site == "SEMARANG" else "app-hq-01"
    db_host = "db-cx-smg-02" if site == "SEMARANG" else "gw-hq-core"

    vdi_asset = repo.get_asset_by_host(vdi_host)
    if vdi_asset:
        vdi_asset.agent_status = "OFFLINE"
    db_asset = repo.get_asset_by_host(db_host)
    if db_asset:
        db_asset.drift_status = "DRIFT_DETECTED"
    db.commit()

    r_agent = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C4-AGENT-{uuid.uuid4().hex[:6]}",
            source_type="SOC",
            source_tool="Wazuh",
            site_code=site,
            host=vdi_host,
            src_ip=None,
            rule_id="WAZUH-AGENT-OFFLINE",
            rule_level=9,
            title=f"Agen Keamanan {vdi_host} Offline / Heartbeat Terhenti",
            raw_summary="Tidak ada telemetry agen > 15 menit; cek potensi tamper EDR/Wazuh atau USB policy.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )
    r_drift = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C4-DRIFT-{uuid.uuid4().hex[:6]}",
            source_type="NOC",
            source_tool="Ansible",
            site_code=site,
            host=db_host,
            src_ip=None,
            rule_id="ANSIBLE-DRIFT-SSH",
            rule_level=6,
            title=f"Configuration Drift: PermitRootLogin aktif di {db_host}",
            raw_summary="Hasil Ansible --check menemukan penyimpangan baseline CIS Benchmark ISO 27001 A.8.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )

    draft_handover = ShiftHandover(
        site_code=site,
        shift_from="SIANG",
        shift_to="MALAM",
        created_by=user.email,
        active_incidents_summary=f"Pantau tiket {r_agent['ticket_code']} (agen offline) & {r_drift['ticket_code']} (SSH drift).",
        sla_risk_summary="Tiket P2 agen endpoint wajib validasi < 30 menit agar kepatuhan klien BPO tetap terjaga.",
        scheduled_changes="Jendela remediasi Ansible --check -> apply pukul 23:00 WIB pasca persetujuan CAB.",
        watchlist_hosts=f"{vdi_host}, {db_host}",
        status="PENDING_CONFIRMATION",
    )
    db.add(draft_handover)
    db.commit()

    return {
        "case_id": "case4_ops_audit_drift",
        "title": "Simulasi 4 — Deteksi Agen Mati, Hardening Drift & Auto-Handover",
        "before_manual": "Agen mati dan konfigurasi SSH root baru ketahuan berbulan-bulan kemudian saat audit ISO 27001 / pasca-insiden.",
        "after_automated": f"Terdeteksi real-time menjadi {r_agent['ticket_code']} & {r_drift['ticket_code']}, ditambah draf log Handover Shift 5-poin yang menunggu konfirmasi tertulis shift malam.",
        "metrics": {"agent_ticket": r_agent["ticket_code"], "drift_ticket": r_drift["ticket_code"]},
    }


def _simulate_case5_dlq_and_sla_watchdog(db: Session, user: User, request_id: str) -> dict:
    """Case 5: Demonstrate autonomous TTL auto-revert, SLA breach escalation, and DLQ replay."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    repo = SnocRepository(db)
    now = utc_now()

    overdue_code = f"INC-{now.year}-9{uuid.uuid4().hex[:3].upper()}"
    overdue_ticket = Ticket(
        ticket_code=overdue_code,
        site_code=site,
        client_vlan="VLAN-10-ClientA",
        host="app-cx-smg-01" if site == "SEMARANG" else "app-hq-01",
        title="Simulasi Tiket P2 Melampaui Batas SLA 30 Menit",
        category="NOC",
        severity="P2",
        status="OPEN",
        dedup_key=f"sim-c5-{uuid.uuid4().hex[:8]}",
        event_count=2,
        asset_owner="App Reliability Team",
        runbook_ref="RB-001: Triase CPU/Memory Spike & Correlation Check",
        sla_minutes=30,
        sla_breached=False,
        created_at=now - timedelta(minutes=45),
        updated_at=now - timedelta(minutes=45),
    )
    db.add(overdue_ticket)
    db.flush()

    expired_guard = GuardrailAction(
        ticket_id=overdue_ticket.id,
        site_code=site,
        action_type="BLOCK_IP_FORTIGATE",
        target="203.0.113.200",
        reason="Blokir sementara TTL 1 jam yang sudah habis waktunya",
        ttl_hours=1,
        status="APPROVED_EXECUTED",
        requested_by=user.email,
        decided_by=user.email,
        decision_note="Auto-expire simulation fixture",
        expires_at=now - timedelta(minutes=5),
    )
    db.add(expired_guard)

    dlq_item = repo.create_dlq_event(
        event_type="GLPI_TICKET_SYNC",
        site_code=site,
        target_system="GLPI REST API",
        payload={"ticket_code": overdue_code, "host": overdue_ticket.host, "severity": "P2"},
        error_message="HTTP 504 Gateway Timeout saat sinkronisasi ke GLPI (ditampung ke DLQ)",
    )
    db.commit()

    watchdog_summary = run_watchdog_cycle(db, request_id=request_id, actor_email="snoc-watchdog@transcosmos.local")
    return {
        "case_id": "case5_dlq_and_sla_watchdog",
        "title": "Simulasi 5 — Watchdog Otonom (TTL Auto-Expire, SLA Breach & DLQ Replay)",
        "before_manual": "Blokir firewall tertinggal permanen lupa dibuka, tiket P2 diam-diam lewat SLA, dan alert saat GLPI down hilang permanen.",
        "after_automated": (
            f"Watchdog otomatis mencabut {watchdog_summary['auto_reverted_guardrails']} blokir TTL habis, "
            f"mengeskalasi {watchdog_summary['sla_escalated_tickets']} tiket lewat SLA ke ChatOps, dan menampung gagal sync #{dlq_item.id} di DLQ untuk Replay 1-Klik."
        ),
        "metrics": {
            "auto_reverted": watchdog_summary["auto_reverted_guardrails"],
            "sla_escalated": watchdog_summary["sla_escalated_tickets"],
            "dlq_id": dlq_item.id,
        },
    }


def _simulate_case6_full_v3_workflows_mute_ledger(db: Session, user: User, request_id: str) -> dict:
    """Case 6: Maintenance Mute + YAML Workflows (Threat Intel SOC + Read-Only NOC Diag) + RCA Ledger Recall."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    mute_host = "db-cx-smg-02" if site == "SEMARANG" else "gw-hq-core"
    soc_host = "app-cx-smg-01" if site == "SEMARANG" else "app-hq-01"
    voip_host = "gw-smg-clientA" if site == "SEMARANG" else "gw-hq-core"

    # 1. Create 30-min Maintenance Window for mute_host and verify alert suppression
    win = create_maintenance_window(
        db,
        MaintenanceCreateIn(
            site_code=site,
            target_scope=mute_host,
            reason="Patching bulanan PostgreSQL / Gateway terotorisasi CAB",
            duration_minutes=30,
        ),
        user=user,
        request_id=request_id,
    )
    muted_res = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C6-MUTE-{uuid.uuid4().hex[:6]}",
            source_type="NOC",
            source_tool="Zabbix",
            site_code=site,
            host=mute_host,
            rule_id="ZABBIX-CPU-95",
            rule_level=9,
            title="CPU Spike saat Restart Patching Terjadwal",
            raw_summary="Diredam otomatis karena sedang dalam Maintenance Window aktif.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )

    # 2. High-severity SOC alert -> YAML Playbook enriches Threat Intel (96/100) + recalls RCA Ledger + auto-proposes Guardrail
    soc_res = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C6-TI-{uuid.uuid4().hex[:6]}",
            source_type="SOC",
            source_tool="Wazuh",
            site_code=site,
            host=soc_host,
            src_ip="198.51.100.77",
            rule_id="WAZUH-5712",
            rule_level=12,
            title="Upaya Intrusi SSH Berbahaya dari IP Threat Intel Tinggi",
            raw_summary="Simulasi YAML Playbook: IP 198.51.100.77 memicu Threat Intel + Historical Ledger Recall.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )

    # 3. NOC VoIP alert -> YAML Playbook attaches Read-Only Diagnostics
    noc_res = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C6-DIAG-{uuid.uuid4().hex[:6]}",
            source_type="NOC",
            source_tool="Zabbix",
            site_code=site,
            host=voip_host,
            rule_id="ZABBIX-VOIP-JITTER",
            rule_level=8,
            title="Anomali Jitter VoIP Trunk dengan Snapshot Diagnostik Otomatis",
            raw_summary="YAML Playbook mengambil metrik read-only MOS/QoS sebelum triase L1.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )

    return {
        "case_id": "case6_full_v3_workflows_mute_ledger",
        "title": "Simulasi 6 — YAML Playbook, Mute Window, Threat Intel & RCA Ledger",
        "before_manual": "Alert saat patching tetap membangunkan L1, L2 harus cek reputasi IP & diagnosa server manual, dan histori RCA sering terlupakan.",
        "after_automated": (
            f"Alert patching pada {mute_host} diredam ({muted_res['action']}); "
            f"alert SOC pada {soc_host} diperkaya Threat Intel (96/100) + usulan Guardrail otomatis; "
            f"tiket NOC {noc_res['ticket_code']} langsung dilampiri snapshot diagnostik read-only."
        ),
        "metrics": {
            "maintenance_window_id": win.id,
            "muted_action": muted_res["action"],
            "soc_ticket": soc_res.get("ticket_code"),
            "noc_ticket": noc_res.get("ticket_code"),
        },
    }


def _simulate_case7_v4_fullstack_vm_devsecops(db: Session, user: User, request_id: str) -> dict:
    """Case 7 (v4.0): Full-Stack Synthetic App/SSL probe + K8s alert + Critical CVE + Watchdog SLA + ISO 9001 CAPA."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    app_host = "app-cx-smg-01" if site == "SEMARANG" else "app-hq-01"

    # 1. Synthetic monitor probe failure simulation (App/SSL)
    repo = SnocRepository(db)
    site_mons = repo.list_enabled_monitors(site)
    fail_mon_id = site_mons[0].id if site_mons else None
    probe_res = run_synthetic_probes(
        db,
        site_scope=site,
        request_id=request_id,
        actor_email=user.email,
        force_simulate_failure_id=fail_mon_id,
    )

    # 2. Critical CVE finding from Trivy container scanner -> auto-opens SOC ticket + SLA deadline
    cve_code = f"CVE-2026-{uuid.uuid4().hex[:4].upper()}"
    vuln, _ = ingest_vulnerability(
        db,
        VulnerabilityIn(
            cve_id=cve_code,
            site_code=site,
            asset_host=app_host,
            scanner_source="TRIVY",
            target_layer="CONTAINER",
            package_or_resource="libssl3@3.0.14",
            severity="CRITICAL",
            cvss_score=9.8,
            owner_team="DevSecOps & Platform Ops",
            remediation_note="Perlu upgrade image container segera (target SLA <= 3 hari).",
        ),
        actor_email=user.email,
        actor_role=user.role,
        request_id=request_id,
    )

    # 3. Simulate one overdue CVE SLA caught by Watchdog + register ISO 9001 CAPA
    vuln_overdue, _ = ingest_vulnerability(
        db,
        VulnerabilityIn(
            cve_id=f"CVE-2025-OD{uuid.uuid4().hex[:3].upper()}",
            site_code=site,
            asset_host=app_host,
            scanner_source="CHECKOV_IAC",
            target_layer="IAC_CLOUD",
            package_or_resource="deploy/terraform/sg_ingress",
            severity="HIGH",
            cvss_score=8.1,
            owner_team="Cloud Infra Team",
        ),
        actor_email=user.email,
        actor_role=user.role,
        request_id=request_id,
        trigger_alert_for_critical=False,
    )
    vuln_overdue.sla_due_at = utc_now() - timedelta(days=2)
    db.commit()

    wd_res = run_watchdog_cycle(db, request_id=f"{request_id}-wd", actor_email=user.email)
    capa = create_capa_action(
        db,
        CapaCreateIn(
            site_code=site,
            title=f"CAPA Patching {cve_code} & hardening pipeline Trivy/Checkov",
            owner_team="DevSecOps & SNOC",
            pic_email=user.email,
            due_days=3,
        ),
        user,
        request_id,
    )

    return {
        "case_id": "case7_v4_fullstack_vm_devsecops",
        "title": "Simulasi 7 (v4.0) — Full-Stack Synthetic, CVE Trivy, K8s & ISO 9001 CAPA",
        "before_manual": "Aplikasi/SSL mati baru sadar setelah agen komplain, temuan CVE di container tercecer di Excel, dan tidak ada batas SLA patching & CAPA.",
        "after_automated": (
            f"Probe sintetis mendeteksi gangguan aplikasi ({len(probe_res['tickets_triggered'])} tiket); "
            f"Trivy mencatat {vuln.cve_id} (CVSS {vuln.cvss_score}) + tiket otomatis; "
            f"Watchdog mengeskalasi {wd_res['vuln_sla_escalated']} CVE lewat SLA & CAPA #{capa.id} dibuka."
        ),
        "metrics": {
            "monitors_checked": probe_res["monitors_checked"],
            "synthetic_tickets": probe_res["tickets_triggered"],
            "critical_cve": vuln.cve_id,
            "vuln_sla_escalated": wd_res["vuln_sla_escalated"],
            "capa_id": capa.id,
        },
    }


def _simulate_case8_v5_change_shadow_pir_queue(db: Session, user: User, request_id: str) -> dict:
    """Case 8 (v5.0): Change-Aware Correlation + Shadow IT Discovery + Async Queue + 1-Click PIR."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    app_host = "app-cx-smg-01" if site == "SEMARANG" else "app-hq-01"
    shadow_host = f"shadow-dev-{uuid.uuid4().hex[:4]}"

    # 1. Deploy application release via ITIL Change record
    chg = create_change_record(
        db,
        ChangeCreateIn(
            site_code=site,
            title="Deploy Hotfix CRM Worker Pool v5.0",
            change_type="APP_DEPLOY",
            target_host=app_host,
            client_vlan="VLAN-10-ClientA" if site == "SEMARANG" else "VLAN-HQ-Core",
            commit_or_ref=f"deploy-{uuid.uuid4().hex[:6]}",
            rollback_plan="kubectl rollout undo deployment/snoc-flow-api",
            risk_level="MEDIUM",
            deploy_immediately=True,
        ),
        actor_email=user.email,
        actor_role=user.role,
        site_scope=user.site_code,
        request_id=request_id,
    )

    # 2. Enqueue burst alert into Async Queue & drain cleanly -> correlates with deployed change!
    enqueue_alert_payload(
        WebhookAlertIn(
            external_id=f"SIM-C8-CHG-{uuid.uuid4().hex[:6]}",
            source_type="NOC",
            source_tool="Prometheus Alertmanager",
            site_code=site,
            host=app_host,
            rule_id="SYNTH-HTTP-DOWN",
            rule_level=12,
            title="HTTP 502 Spike Pasca Deploy Hotfix",
            raw_summary="Error rate naik tajam 5 menit setelah rollout aplikasi.",
        ).model_dump(),
        source_label="sim-c8",
    )
    drain_res = drain_ingest_queue(db, max_items=10, request_id=f"{request_id}-q")

    # 3. Ingest alert from unregistered host -> Shadow IT Unmanaged Asset finding
    shadow_res = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C8-SHD-{uuid.uuid4().hex[:6]}",
            source_type="SOC",
            source_tool="Wazuh",
            site_code=site,
            host=shadow_host,
            src_ip="10.40.88.99",
            rule_id="WAZUH-5712",
            rule_level=9,
            title=f"Aktivitas mencurigakan dari aset tak terdaftar {shadow_host}",
            raw_summary="Host belum terdaftar di CMDB namun mengirim paket anomali.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )

    # 4. Generate 1-Click Post-Incident Report (PIR)
    target_tid = None
    repo = SnocRepository(db)
    for t in repo.list_tickets(site):
        if t.host == app_host:
            target_tid = t.id
            break
    pir_code = "-"
    if target_tid:
        pir = generate_ticket_pir(db, target_tid, user)
        pir_code = pir["ticket_code"]

    return {
        "case_id": "case8_v5_change_shadow_pir_queue",
        "title": "Simulasi 8 (v5.0) — Change Correlation, Shadow IT, Async Queue & 1-Click PIR",
        "before_manual": "Insiden pasca-deploy memakan waktu 1 jam mencari siapa yang baru ubah server, VM liar tak terdeteksi, dan laporan PIR disusun manual 2 hari.",
        "after_automated": (
            f"Change {chg.change_code} otomatis tertaut sebagai Suspected Change; "
            f"antrean asinkron memproses {drain_res['processed']} alert; "
            f"Shadow IT '{shadow_host}' tercatat; PIR {pir_code} siap unduh 1-klik."
        ),
        "metrics": {
            "change_code": chg.change_code,
            "queue_processed": drain_res["processed"],
            "shadow_host": shadow_host,
            "shadow_ticket": shadow_res.get("ticket_code"),
            "pir_ticket_code": pir_code,
        },
    }


def _simulate_case9_v6_universal_connectors_cloud_network(db: Session, user: User, request_id: str) -> dict:
    """Case 9 (v6.0): Multi-Cloud (AWS/Cloudflare), Dynamic Webhook JSONPath, Syslog/SNMP LAN & Cloud CMDB Sync."""
    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    repo = SnocRepository(db)

    # 1. Sync Cloud CMDB resources (EC2 / Cloudflare / VPC)
    cmdb_res = sync_cloud_cmdb_inventory(
        db,
        provider="AWS",
        resources=[
            CloudCmdbItemIn(
                resource_id=f"aws-cx-api-{site.lower()}",
                name="app-cx-smg-01" if site == "SEMARANG" else "app-hq-01",
                private_ip="10.80.10.15",
                public_ip="54.169.10.22",
                site_code=site,
                client_vlan="VPC-CX-PROD",
                owner="Cloud Infrastructure Ops",
                criticality="CRITICAL",
            )
        ],
        actor_email=user.email,
        actor_role=user.role,
        site_scope=user.site_code,
        request_id=request_id,
    )

    # 2. Ingest AWS GuardDuty & Cloudflare WAF DDoS alert + Syslog BGP/Link flap
    aws_alerts = normalize_aws_payload(
        {
            "site_code": site,
            "detail-type": "GuardDuty Finding",
            "detail": {
                "id": f"gd-{uuid.uuid4().hex[:6]}",
                "type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
                "severity": 8.0,
                "title": "AWS GuardDuty: Akses API mencurigakan ke instance CX",
                "description": "Panggilan IAM terdeteksi dari IP eksternal berbahaya.",
                "resource": {"instanceDetails": {"instanceId": "app-cx-smg-01" if site == "SEMARANG" else "app-hq-01"}},
                "service": {"action": {"networkConnectionAction": {"remoteIpDetails": {"ipAddressV4": "203.0.113.77"}}}},
            },
        }
    )
    aws_ing = ingest_alert(db, aws_alerts[0], request_id=request_id, actor_email="aws-guardduty@transcosmos.local")

    cf_alerts = normalize_cloudflare_payload(
        {
            "id": f"cf-{uuid.uuid4().hex[:6]}",
            "site_code": site,
            "alert_type": "dos_attack_l7",
            "severity": "critical",
            "data": {"zone_name": "portal-cx.transcosmos.co.id", "client_ip": "198.51.100.44", "action": "managed_challenge"},
        }
    )
    cf_ing = ingest_alert(db, cf_alerts[0], request_id=request_id, actor_email="cloudflare-edge@transcosmos.local")

    # 3. Dynamic JSONPath webhook ingest (custom PRTG / SNMP) + Syslog collector batch
    conn = repo.get_connector_by_slug("custom-prtg-smg")
    dyn_ticket = "-"
    if conn and conn.is_enabled:
        dyn_res = ingest_via_dynamic_connector(
            db,
            "custom-prtg-smg",
            {
                "site_code": site,
                "device": {"name": "gw-smg-clientA" if site == "SEMARANG" else "gw-hq-core", "ip": "10.10.1.1"},
                "sensor": {
                    "code": "PRTG-BGP-LOSS",
                    "priority": "critical",
                    "message": f"Packet loss 42% pada trunk uplink ({site})",
                },
            },
            actor_email="webhook:custom-prtg-smg",
            request_id=request_id,
        )
        dyn_ticket = dyn_res["result"].get("ticket_code", "-")
        test_connector_health(db, conn.id, user, f"{request_id}-test")

    sys_alerts = normalize_syslog_snmp_payload(
        {
            "site_code": site,
            "host": "sw-dist-smg-01" if site == "SEMARANG" else "gw-hq-core",
            "rule_id": "NET-INTERFACE-DOWN",
            "severity": "high",
            "title": "SNMP LinkDown GigabitEthernet1/0/24",
            "raw_summary": "Syslog/SNMP collector mendeteksi interface trunk down.",
        }
    )
    sys_ing = ingest_alert(db, sys_alerts[0], request_id=request_id, actor_email="snoc-collector@transcosmos.local")

    # 4. Propose multi-vendor containment (Cloudflare WAF IP block)
    guard_id = None
    target_tid = cf_ing.get("ticket_id") or aws_ing.get("ticket_id")
    if target_tid:
        g_action = request_guardrail_action(
            db,
            GuardrailRequestIn(
                ticket_id=target_tid,
                action_type="BLOCK_IP_CLOUDFLARE_WAF",
                target="198.51.100.44",
                reason="Blokir sumber L7 DDoS pada Cloudflare WAF edge secara aman",
                ttl_hours=4,
            ),
            user,
            request_id,
        )
        guard_id = g_action.id

    cmdb_synced_count = int(cmdb_res.get("created", 0)) + int(cmdb_res.get("updated", 0))
    return {
        "case_id": "case9_v6_universal_connectors_cloud_network",
        "title": "Simulasi 9 (v6.0) — Universal Connectors, Multi-Cloud (AWS/CF), Syslog & Multi-Vendor Guardrail",
        "before_manual": "Monitoring router LAN, firewall cabang, WAF Cloudflare, dan AWS GuardDuty terpisah konsol tanpa CMDB terpadu maupun mapper otomatis.",
        "after_automated": (
            f"AWS CMDB sinkron ({cmdb_synced_count} aset); GuardDuty & Cloudflare dinormalisasi; "
            f"Custom PRTG JSONPath ({dyn_ticket}) + Syslog/SNMP ({sys_ing.get('ticket_code')}) terkorelasi; "
            f"Guardrail Cloudflare WAF #{guard_id or '-'} siap approval."
        ),
        "metrics": {
            "cloud_cmdb_synced": cmdb_synced_count,
            "aws_ticket": aws_ing.get("ticket_code"),
            "cloudflare_ticket": cf_ing.get("ticket_code"),
            "dynamic_connector_ticket": dyn_ticket,
            "syslog_ticket": sys_ing.get("ticket_code"),
            "guardrail_id": guard_id,
        },
    }


def _simulate_case10_v8_soc_maturity_phishing_owasp_defacement(db: Session, user: User, request_id: str) -> dict:
    """Case 10 (v8.0): Phishing, Malware/Ransomware, OWASP SQLi, Public Web Defacement, and TP/FP Tuning."""
    from backend.services.soc_maturity_service import scan_public_asset_monitors

    site = "SEMARANG" if user.site_code in {"SEMARANG", "ALL"} else user.site_code
    phish = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C10-PHISH-{uuid.uuid4().hex[:6]}",
            source_type="SOC",
            source_tool="Wazuh",
            site_code=site,
            host="mail-gw-smg-01" if site == "SEMARANG" else "app-hq-01",
            src_ip="185.220.101.44",
            rule_id="WAZUH-PHISH-001",
            rule_level=11,
            title="Phishing & DMARC Spoofing Terdeteksi pada Email Gateway",
            raw_summary="Email executive spoofing membawa lampiran macro mencurigakan ke tim finance.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )
    sqli = ingest_alert(
        db,
        WebhookAlertIn(
            external_id=f"SIM-C10-SQLI-{uuid.uuid4().hex[:6]}",
            source_type="SOC",
            source_tool="Cloudflare WAF",
            site_code=site,
            host="portal-cx.transcosmos.co.id",
            src_ip="203.0.113.99",
            rule_id="WAF-OWASP-SQLI",
            rule_level=12,
            title="OWASP A03 SQL Injection Attempt Diblokir WAF",
            raw_summary="Payload UNION SELECT password terdeteksi pada endpoint /login.",
        ),
        request_id=request_id,
        actor_email=user.email,
    )
    pub = db.query(PublicAssetMonitor).filter(PublicAssetMonitor.site_code == site).first()
    drift_res = scan_public_asset_monitors(
        db,
        user,
        request_id,
        requested_site=site,
        simulate_drift_id=pub.id if pub else None,
    )
    return {
        "case_id": "case10_v8_soc_maturity_phishing_owasp_defacement",
        "title": "Simulasi 10 (v8.0) — Phishing (T1566), OWASP SQLi (T1190) & Public Defacement Drift (T1491)",
        "before_manual": "Alert phishing, WAF SQLi, dan perubahan konten web publik tidak dipetakan ke MITRE ATT&CK maupun terhubung ke laporan bulanan SOC.",
        "after_automated": (
            f"Tiket phishing ({phish.get('ticket_code')}) & OWASP SQLi ({sqli.get('ticket_code')}) otomatis berlabel MITRE + playbook aktif; "
            f"Public Asset Monitor mendeteksi {drift_res['drifts_detected']} drift defacement ({', '.join(drift_res['tickets_triggered']) or '-'})."
        ),
        "metrics": {
            "phishing_ticket": phish.get("ticket_code"),
            "owasp_sqli_ticket": sqli.get("ticket_code"),
            "public_drifts": drift_res["drifts_detected"],
        },
    }


SIMULATORS = {
    "case1_alert_storm": _simulate_case1_alert_storm,
    "case2_snoc_correlation": _simulate_case2_snoc_correlation,
    "case3_guardrail_safety": _simulate_case3_guardrail_safety,
    "case4_ops_audit_drift": _simulate_case4_ops_audit_drift,
    "case5_dlq_and_sla_watchdog": _simulate_case5_dlq_and_sla_watchdog,
    "case6_full_v3_workflows_mute_ledger": _simulate_case6_full_v3_workflows_mute_ledger,
    "case7_v4_fullstack_vm_devsecops": _simulate_case7_v4_fullstack_vm_devsecops,
    "case8_v5_change_shadow_pir_queue": _simulate_case8_v5_change_shadow_pir_queue,
    "case9_v6_universal_connectors_cloud_network": _simulate_case9_v6_universal_connectors_cloud_network,
    "case10_v8_soc_maturity_phishing_owasp_defacement": _simulate_case10_v8_soc_maturity_phishing_owasp_defacement,
}


def run_simulation(db: Session, case_id: str, user: User, request_id: str) -> dict:
    """Execute one of the 8 named NOC/SOC/SNOC case problem simulations."""
    handler = SIMULATORS.get(case_id)
    if not handler:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Skenario simulasi tidak dikenali")
    return handler(db, user, request_id)


def reset_demo_environment(db: Session, user: User, request_id: str) -> dict:
    """Reset transactional demo tables back to deterministic initial state (Supervisor/Manager only)."""
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya Supervisor/Manager yang boleh mereset demo")

    db.execute(delete(SecurityServiceRequest))
    db.execute(delete(EscalationContact))
    db.execute(delete(PublicAssetMonitor))
    db.execute(delete(ShadowAssetFinding))
    db.execute(delete(ChangeRecord))
    db.execute(delete(CapaAction))
    db.execute(delete(VulnerabilityFinding))
    db.execute(delete(SyntheticMonitor))
    db.execute(delete(ShiftRosterEntry))
    db.execute(delete(DecisionLedgerEntry))
    db.execute(delete(MaintenanceWindow))
    db.execute(delete(DeadLetterEvent))
    db.execute(delete(NotificationLog))
    db.execute(delete(GuardrailAction))
    db.execute(delete(Alert))
    db.execute(delete(Ticket))
    db.execute(delete(ShiftHandover))
    db.commit()

    for asset in db.query(Asset).all():
        asset.agent_status = "ONLINE"
        asset.drift_status = "COMPLIANT"
        asset.last_heartbeat_at = utc_now()
    db.commit()

    seed_demo_data(db, force_operational_reseed=True)
    repo = SnocRepository(db)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="DEMO_RESET",
        resource_type="SYSTEM",
        resource_id="SNOC-DEMO",
        outcome="SUCCESS",
        details={},
    )
    db.commit()
    return {"status": "reset_complete"}
