"""Deterministic initial seeding for PT Transcosmos Indonesia Semarang & HQ Jakarta demo environment."""

import hashlib
import json
import os
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import (
    Alert,
    AllowlistEntry,
    Asset,
    AuditLog,
    CapaAction,
    ChangeRecord,
    ConnectorEndpoint,
    DecisionLedgerEntry,
    EscalationContact,
    EscalationPolicy,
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
from backend.security import hash_password
from backend.services.ledger_service import compute_ledger_entry_hash


def seed_demo_data(db: Session, force_operational_reseed: bool = False) -> None:
    """Populate realistic multi-site BPO baseline data idempotently."""
    demo_pw = os.environ.get("SNOC_DEMO_PASSWORD", "SnocDemo!2026")

    if db.scalar(select(func.count(User.id))) == 0:
        pw_hash = hash_password(demo_pw)
        db.add_all(
            [
                User(
                    email="supervisor@transcosmos.local",
                    full_name="Eka Prasetyo (Supervisor Semarang)",
                    password_hash=pw_hash,
                    role="SUPERVISOR",
                    site_code="SEMARANG",
                ),
                User(
                    email="l1.operator@transcosmos.local",
                    full_name="Raka Pratama (L1 Operator Semarang)",
                    password_hash=pw_hash,
                    role="L1_OPERATOR",
                    site_code="SEMARANG",
                ),
                User(
                    email="manager@transcosmos.local",
                    full_name="Andi Wijaya (IT Ops & Security Manager)",
                    password_hash=pw_hash,
                    role="MANAGER",
                    site_code="ALL",
                ),
                User(
                    email="hq.operator@transcosmos.local",
                    full_name="Bima Nugroho (L1 Operator HQ Jakarta)",
                    password_hash=pw_hash,
                    role="L1_OPERATOR",
                    site_code="HQ_JAKARTA",
                ),
            ]
        )
        db.flush()

    if db.scalar(select(func.count(AllowlistEntry.id))) == 0:
        db.add_all(
            [
                AllowlistEntry(
                    entry_type="IP",
                    value="103.10.20.1",
                    description="Public NAT Gateway Kantor Semarang (150+ Agen)",
                ),
                AllowlistEntry(
                    entry_type="IP",
                    value="10.10.0.1",
                    description="IPsec Tunnel Peer HQ Jakarta",
                ),
                AllowlistEntry(
                    entry_type="IP",
                    value="10.40.0.10",
                    description="Wazuh & Zabbix Central Collector",
                ),
                AllowlistEntry(
                    entry_type="HOST",
                    value="dc-ad-smg-01",
                    description="Primary Domain Controller / PDC Emulator Semarang",
                ),
            ]
        )
        db.flush()

    if db.scalar(select(func.count(Asset.id))) == 0:
        now = utc_now()
        db.add_all(
            [
                Asset(
                    hostname="gw-smg-clientA",
                    ip_address="10.10.1.1",
                    site_code="SEMARANG",
                    client_vlan="VLAN-30-VoIP",
                    asset_owner="Network Lead Semarang",
                    criticality="CRITICAL",
                    agent_status="ONLINE",
                    last_heartbeat_at=now,
                    drift_status="COMPLIANT",
                    backup_last_restore_ok=True,
                ),
                Asset(
                    hostname="app-cx-smg-01",
                    ip_address="10.40.1.25",
                    site_code="SEMARANG",
                    client_vlan="VLAN-10-ClientA",
                    asset_owner="App Reliability Team",
                    criticality="CRITICAL",
                    agent_status="ONLINE",
                    last_heartbeat_at=now,
                    drift_status="COMPLIANT",
                    backup_last_restore_ok=True,
                ),
                Asset(
                    hostname="db-cx-smg-02",
                    ip_address="10.40.2.30",
                    site_code="SEMARANG",
                    client_vlan="VLAN-20-ClientB",
                    asset_owner="DBA Operations",
                    criticality="CRITICAL",
                    agent_status="ONLINE",
                    last_heartbeat_at=now,
                    drift_status="COMPLIANT",
                    backup_last_restore_ok=True,
                ),
                Asset(
                    hostname="vdi-agent-042",
                    ip_address="10.20.5.42",
                    site_code="SEMARANG",
                    client_vlan="VLAN-20-ClientB",
                    asset_owner="Endpoint BPO Team",
                    criticality="HIGH",
                    agent_status="ONLINE",
                    last_heartbeat_at=now,
                    drift_status="COMPLIANT",
                    backup_last_restore_ok=True,
                ),
                Asset(
                    hostname="app-hq-01",
                    ip_address="172.16.10.15",
                    site_code="HQ_JAKARTA",
                    client_vlan="VLAN-HQ-Core",
                    asset_owner="HQ Platform Lead",
                    criticality="CRITICAL",
                    agent_status="ONLINE",
                    last_heartbeat_at=now,
                    drift_status="COMPLIANT",
                    backup_last_restore_ok=True,
                ),
                Asset(
                    hostname="gw-hq-core",
                    ip_address="172.16.0.1",
                    site_code="HQ_JAKARTA",
                    client_vlan="VLAN-HQ-Core",
                    asset_owner="HQ Network Lead",
                    criticality="CRITICAL",
                    agent_status="ONLINE",
                    last_heartbeat_at=now,
                    drift_status="COMPLIANT",
                    backup_last_restore_ok=True,
                ),
            ]
        )
        db.flush()

    if force_operational_reseed or db.scalar(select(func.count(Ticket.id))) == 0:
        now = utc_now()
        t1 = Ticket(
            ticket_code="INC-2026-0001",
            site_code="SEMARANG",
            client_vlan="VLAN-10-ClientA",
            host="gw-smg-clientA",
            title="Baseline Check: Tunnel IPsec HQ <-> Semarang Stabil",
            category="NOC",
            severity="P3",
            status="RESOLVED",
            dedup_key="seed-dedup-0001",
            event_count=3,
            asset_owner="Network Lead Semarang",
            runbook_ref="RB-004: Firewall / IPsec Phase 1 vs 2 & SD-WAN Failover",
            sla_minutes=120,
            mitre_tactic="Impact",
            mitre_technique_id="T1498",
            triage_disposition="TRUE_POSITIVE",
            acknowledged_by="l1.operator@transcosmos.local",
            acknowledged_at=now - timedelta(hours=3),
            resolved_at=now - timedelta(hours=2),
        )
        t2 = Ticket(
            ticket_code="INC-2026-0002",
            site_code="HQ_JAKARTA",
            client_vlan="VLAN-HQ-Core",
            host="gw-hq-core",
            title="HQ Baseline: Verifikasi Sertifikat SSL-VPN + MFA",
            category="SOC",
            severity="P3",
            status="OPEN",
            dedup_key="seed-dedup-0002",
            event_count=1,
            asset_owner="HQ Network Lead",
            runbook_ref="RB-004: Firewall / IPsec Phase 1 vs 2 & SD-WAN Failover",
            sla_minutes=120,
            mitre_tactic="Credential Access",
            mitre_technique_id="T1110",
            triage_disposition="PENDING",
        )
        db.add_all([t1, t2])
        db.flush()

        db.add_all(
            [
                Alert(
                    external_id="SEED-001",
                    source_type="NOC",
                    source_tool="Zabbix",
                    site_code="SEMARANG",
                    host="gw-smg-clientA",
                    rule_id="FORTI-VPN-DOWN",
                    rule_level=5,
                    title="Flapping latency singkat pada link cadangan",
                    raw_summary="SD-WAN failover test berhasil dalam < 2 detik.",
                    dedup_key="seed-dedup-0001",
                    ticket_id=t1.id,
                    is_duplicate=False,
                ),
                Alert(
                    external_id="SEED-002",
                    source_type="NOC",
                    source_tool="Zabbix",
                    site_code="SEMARANG",
                    host="gw-smg-clientA",
                    rule_id="FORTI-VPN-DOWN",
                    rule_level=5,
                    title="Flapping latency singkat pada link cadangan",
                    raw_summary="Sampel lanjutan terdeduplikasi otomatis.",
                    dedup_key="seed-dedup-0001",
                    ticket_id=t1.id,
                    is_duplicate=True,
                ),
                Alert(
                    external_id="SEED-003",
                    source_type="SOC",
                    source_tool="Wazuh",
                    site_code="HQ_JAKARTA",
                    host="gw-hq-core",
                    rule_id="WAZUH-5712",
                    rule_level=6,
                    title="Pemeriksaan rutin port scanning eksternal (diblokir perimeter)",
                    raw_summary="Implicit deny menjatuhkan paket pemindaian port.",
                    dedup_key="seed-dedup-0002",
                    ticket_id=t2.id,
                    is_duplicate=False,
                ),
            ]
        )

        db.add(
            ShiftHandover(
                site_code="SEMARANG",
                shift_from="PAGI",
                shift_to="SIANG",
                created_by="l1.operator@transcosmos.local",
                active_incidents_summary="Tidak ada P1/P2 terbuka; INC-2026-0001 sudah RESOLVED.",
                sla_risk_summary="Seluruh target SLA Semarang 100% aman.",
                scheduled_changes="Tidak ada change di jam sibuk operasional agen.",
                watchlist_hosts="gw-smg-clientA, app-cx-smg-01",
                status="CONFIRMED",
                confirmed_by="supervisor@transcosmos.local",
                confirmed_at=now - timedelta(hours=1),
            )
        )

        if db.scalar(select(func.count(AuditLog.id))) == 0:
            db.add(
                AuditLog(
                    request_id="seed-init",
                    actor_email="system@transcosmos.local",
                    actor_role="SYSTEM_ENGINE",
                    site_code="ALL",
                    action="BASELINE_SEEDED",
                    resource_type="SYSTEM",
                    resource_id="SNOC-FLOW",
                    outcome="SUCCESS",
                    details_json='{"note": "Baseline operational state initialized"}',
                    prev_hash="GENESIS",
                    entry_hash=hashlib.sha256(
                        "|".join([
                            "GENESIS",
                            "seed-init",
                            "system@transcosmos.local",
                            "SYSTEM_ENGINE",
                            "ALL",
                            "BASELINE_SEEDED",
                            "SYSTEM",
                            "SNOC-FLOW",
                            "SUCCESS",
                            '{"note": "Baseline operational state initialized"}',
                        ]).encode("utf-8")
                    ).hexdigest(),
                )
            )

        if db.scalar(select(func.count(DecisionLedgerEntry.id))) == 0:
            rca_text = "Brute-force SSH dari IP pemindai eksternal menuju port publik atau akun deploy."
            res_text = "Verifikasi apakah ada login sukses (Event/auth.log); cek Threat Intel + Allowlist sebelum blokir TTL 12 jam dan wajibkan MFA/SSH Key."
            db.add(
                DecisionLedgerEntry(
                    ticket_id=t1.id,
                    ticket_code=t1.ticket_code,
                    site_code="SEMARANG",
                    rule_id="WAZUH-5712",
                    host="app-cx-smg-01",
                    category="SOC",
                    root_cause_5whys=rca_text,
                    resolution_action=res_text,
                    preventive_capa="Pastikan PermitRootLogin=no & PasswordAuthentication=no via Ansible + rate limit SSH.",
                    recorded_by="supervisor@transcosmos.local",
                    prev_hash="GENESIS",
                    entry_hash=compute_ledger_entry_hash(
                        prev_hash="GENESIS",
                        ticket_code=t1.ticket_code,
                        site_code="SEMARANG",
                        rule_id="WAZUH-5712",
                        host="app-cx-smg-01",
                        root_cause_5whys=rca_text,
                        resolution_action=res_text,
                        recorded_by="supervisor@transcosmos.local",
                    ),
                )
            )

        if db.scalar(select(func.count(SyntheticMonitor.id))) == 0:
            db.add_all(
                [
                    SyntheticMonitor(
                        name="CRM Web Portal API (Semarang)",
                        site_code="SEMARANG",
                        target_type="HTTP",
                        target_endpoint="https://10.40.1.25/health",
                        host="app-cx-smg-01",
                        expected_status=200,
                        timeout_ms=3000,
                        last_status="HEALTHY",
                        last_latency_ms=28,
                        last_checked_at=now,
                        created_by="system@transcosmos.local",
                    ),
                    SyntheticMonitor(
                        name="PostgreSQL Core Cluster TCP",
                        site_code="SEMARANG",
                        target_type="TCP",
                        target_endpoint="10.40.2.30:5432",
                        host="db-cx-smg-02",
                        expected_status=200,
                        timeout_ms=2000,
                        last_status="HEALTHY",
                        last_latency_ms=8,
                        last_checked_at=now,
                        created_by="system@transcosmos.local",
                    ),
                    SyntheticMonitor(
                        name="SSL Gateway VPN Perimeter Cert",
                        site_code="SEMARANG",
                        target_type="SSL",
                        target_endpoint="10.10.1.1:443",
                        host="gw-smg-clientA",
                        ssl_min_days=14,
                        last_status="HEALTHY",
                        last_latency_ms=14,
                        ssl_days_remaining=62,
                        last_checked_at=now,
                        created_by="system@transcosmos.local",
                    ),
                    SyntheticMonitor(
                        name="HQ Core Platform API Health",
                        site_code="HQ_JAKARTA",
                        target_type="HTTP",
                        target_endpoint="https://172.16.10.15/health",
                        host="app-hq-01",
                        expected_status=200,
                        timeout_ms=3000,
                        last_status="HEALTHY",
                        last_latency_ms=21,
                        last_checked_at=now,
                        created_by="system@transcosmos.local",
                    ),
                ]
            )

        if db.scalar(select(func.count(VulnerabilityFinding.id))) == 0:
            db.add_all(
                [
                    VulnerabilityFinding(
                        cve_id="CVE-2025-3201",
                        site_code="SEMARANG",
                        asset_host="app-cx-smg-01",
                        scanner_source="TRIVY",
                        target_layer="CONTAINER",
                        package_or_resource="openssl@3.0.13",
                        severity="HIGH",
                        cvss_score=7.8,
                        status="IN_REMEDIATION",
                        sla_due_at=now + timedelta(days=5),
                        owner_team="App Reliability & DevSecOps",
                        remediation_note="Upgrade base image python:3.12-slim pada rilis sprint ini.",
                    ),
                    VulnerabilityFinding(
                        cve_id="CVE-2025-1844",
                        site_code="SEMARANG",
                        asset_host="db-cx-smg-02",
                        scanner_source="WAZUH_VM",
                        target_layer="OS_ENDPOINT",
                        package_or_resource="postgresql-16-server",
                        severity="MEDIUM",
                        cvss_score=5.4,
                        status="OPEN",
                        sla_due_at=now + timedelta(days=24),
                        owner_team="DBA Operations",
                        remediation_note="Jadwalkan patching pada change window akhir pekan.",
                    ),
                    VulnerabilityFinding(
                        cve_id="CKV_AWS_145",
                        site_code="HQ_JAKARTA",
                        asset_host="app-hq-01",
                        scanner_source="CHECKOV_IAC",
                        target_layer="IAC_CLOUD",
                        package_or_resource="terraform/s3_audit_archive",
                        severity="HIGH",
                        cvss_score=7.5,
                        status="VERIFIED_CLOSED",
                        sla_due_at=now + timedelta(days=7),
                        owner_team="Cloud Platform Lead",
                        remediation_note="Enkripsi KMS CMK & public access block aktif di Terraform.",
                        closed_at=now - timedelta(days=1),
                    ),
                ]
            )

        if db.scalar(select(func.count(CapaAction.id))) == 0:
            db.add_all(
                [
                    CapaAction(
                        site_code="SEMARANG",
                        title="Audit & pastikan PermitRootLogin=no via Ansible pada seluruh server CX",
                        owner_team="Security & Infra Ops",
                        pic_email="supervisor@transcosmos.local",
                        due_date=now + timedelta(days=10),
                        status="IN_PROGRESS",
                        created_by="manager@transcosmos.local",
                    ),
                    CapaAction(
                        site_code="HQ_JAKARTA",
                        title="Rotasi sertifikat SSL-VPN & aktifkan MFA TOTP seluruh administrator",
                        owner_team="HQ Network & Security",
                        pic_email="hq.operator@transcosmos.local",
                        due_date=now + timedelta(days=14),
                        status="OPEN",
                        created_by="manager@transcosmos.local",
                    ),
                ]
            )

        if db.scalar(select(func.count(ShiftRosterEntry.id))) == 0:
            db.add_all(
                [
                    ShiftRosterEntry(
                        site_code="SEMARANG",
                        shift_name="PAGI",
                        l1_lead="Raka Pratama (07:00-15:00)",
                        l2_specialist="Dimas Saputra (SOC/Network L2)",
                        supervisor_oncall="Eka Prasetyo (Supervisor)",
                        escalation_channel="#snoc-semarang-shift",
                    ),
                    ShiftRosterEntry(
                        site_code="SEMARANG",
                        shift_name="SIANG",
                        l1_lead="Nadia Kusuma (15:00-23:00)",
                        l2_specialist="Arif Hidayat (Infra/DB L2)",
                        supervisor_oncall="Eka Prasetyo (Supervisor)",
                        escalation_channel="#snoc-semarang-shift",
                    ),
                    ShiftRosterEntry(
                        site_code="HQ_JAKARTA",
                        shift_name="MALAM",
                        l1_lead="Bima Nugroho (23:00-07:00)",
                        l2_specialist="Fajar Santoso (Cloud/K8s L2)",
                        supervisor_oncall="Andi Wijaya (On-Call Manager)",
                        escalation_channel="#snoc-hq-warroom",
                    ),
                ]
            )

        if db.scalar(select(func.count(ChangeRecord.id))) == 0:
            db.add_all(
                [
                    ChangeRecord(
                        change_code="CHG-2026-0001",
                        site_code="SEMARANG",
                        title="Baseline QoS DSCP EF Tuning pada Router Semarang",
                        change_type="NETWORK_CONFIG",
                        target_host="gw-smg-clientA",
                        client_vlan="VLAN-30-VoIP",
                        commit_or_ref="ansible-net#a81f2c",
                        rollback_plan="Rollback policy-map via Ansible tag --revert-qos",
                        risk_level="LOW",
                        status="DEPLOYED",
                        requested_by="supervisor@transcosmos.local",
                        approved_by="supervisor@transcosmos.local",
                        deployed_at=now - timedelta(hours=4),
                    ),
                    ChangeRecord(
                        change_code="CHG-2026-0002",
                        site_code="HQ_JAKARTA",
                        title="Upgrade Core API Gateway TLS 1.3 Cipher Suite",
                        change_type="SECURITY_PATCH",
                        target_host="app-hq-01",
                        client_vlan="VLAN-HQ-Core",
                        commit_or_ref="git-sha-94cd12e",
                        rollback_plan="Kembalikan snapshot nginx.conf & reload service",
                        risk_level="MEDIUM",
                        status="PLANNED",
                        requested_by="manager@transcosmos.local",
                    ),
                ]
            )

        if db.scalar(select(func.count(ShadowAssetFinding.id))) == 0:
            db.add(
                ShadowAssetFinding(
                    hostname="vm-staging-unregistered-07",
                    ip_address="10.40.9.77",
                    site_code="SEMARANG",
                    detected_from_tool="Wazuh / Network ARP",
                    detection_count=2,
                    status="UNMANAGED",
                    first_seen_at=now - timedelta(hours=2),
                    last_seen_at=now - timedelta(minutes=12),
                )
            )

        if db.scalar(select(func.count(ConnectorEndpoint.id))) == 0:
            db.add_all(
                [
                    ConnectorEndpoint(
                        slug="aws-guardduty-prod",
                        name="AWS GuardDuty & CloudWatch",
                        category="CLOUD_PROVIDER",
                        vendor_driver="AWS_CLOUD",
                        direction="BIDIRECTIONAL",
                        site_code="ALL",
                        endpoint_url="https://guardduty.ap-southeast-1.amazonaws.com",
                        auth_type="BEARER",
                        mapping_json=json.dumps({"region": "ap-southeast-1", "account": "tcid-prod"}),
                        is_enabled=True,
                        last_health_status="DRY_RUN_OK",
                        last_health_message="Baseline AWS Cloud EventBridge & GuardDuty aktif",
                        last_tested_at=now - timedelta(minutes=15),
                        created_by="manager@transcosmos.local",
                    ),
                    ConnectorEndpoint(
                        slug="mikrotik-smg-gw",
                        name="MikroTik Core Router Semarang",
                        category="NETWORK_DEVICE",
                        vendor_driver="MIKROTIK_REST",
                        direction="BIDIRECTIONAL",
                        site_code="SEMARANG",
                        endpoint_url="https://gw-smg-edge.transcosmos.co.id",
                        auth_type="BASIC",
                        mapping_json=json.dumps({"address_list": "SNOC_AUTO_BLOCK"}),
                        is_enabled=True,
                        last_health_status="DRY_RUN_OK",
                        last_health_message="RouterOS v7 REST API siap untuk isolasi address-list",
                        last_tested_at=now - timedelta(minutes=10),
                        created_by="manager@transcosmos.local",
                    ),
                    ConnectorEndpoint(
                        slug="cloudflare-waf-edge",
                        name="Cloudflare WAF & DDoS Edge",
                        category="CLOUD_PROVIDER",
                        vendor_driver="CLOUDFLARE_WAF",
                        direction="BIDIRECTIONAL",
                        site_code="ALL",
                        endpoint_url="https://api.cloudflare.com",
                        auth_type="BEARER",
                        mapping_json=json.dumps({"zone_id": "cf-zone-tcid-prod"}),
                        is_enabled=True,
                        last_health_status="DRY_RUN_OK",
                        last_health_message="Cloudflare IP Access Rules API siap",
                        last_tested_at=now - timedelta(minutes=8),
                        created_by="manager@transcosmos.local",
                    ),
                    ConnectorEndpoint(
                        slug="custom-prtg-smg",
                        name="PRTG / Custom SNMP Webhook",
                        category="CUSTOM_WEBHOOK",
                        vendor_driver="GENERIC_WEBHOOK",
                        direction="INBOUND",
                        site_code="SEMARANG",
                        endpoint_url="",
                        auth_type="HMAC",
                        mapping_json=json.dumps(
                            {
                                "host": "$.device.name",
                                "title": "$.sensor.message",
                                "severity": "$.sensor.priority",
                                "rule_id": "$.sensor.code",
                                "src_ip": "$.device.ip",
                                "source_type": "NOC",
                            }
                        ),
                        is_enabled=True,
                        last_health_status="DRY_RUN_OK",
                        last_health_message="Dynamic JSONPath Mapper aktif untuk webhook eksternal apa pun",
                        last_tested_at=now - timedelta(minutes=5),
                        created_by="supervisor@transcosmos.local",
                    ),
                ]
            )

    if db.scalar(select(func.count(EscalationPolicy.id))) == 0:
        db.add_all(
            [
                EscalationPolicy(
                    name="P1 Critical Fast-Track Escalation",
                    site_code="ALL",
                    severity="P1",
                    tier1_minutes=5,
                    tier2_minutes=15,
                    tier3_minutes=30,
                    notify_channels="TEAMS,TELEGRAM,EMAIL_SMTP",
                    is_enabled=True,
                    updated_by="manager@transcosmos.local",
                ),
                EscalationPolicy(
                    name="P2 Operational SLA Escalation",
                    site_code="ALL",
                    severity="P2",
                    tier1_minutes=15,
                    tier2_minutes=30,
                    tier3_minutes=60,
                    notify_channels="TEAMS,TELEGRAM",
                    is_enabled=True,
                    updated_by="manager@transcosmos.local",
                ),
            ]
        )

    if db.scalar(select(func.count(PublicAssetMonitor.id))) == 0:
        db.add_all(
            [
                PublicAssetMonitor(
                    name="Customer Portal CX (Public)",
                    site_code="SEMARANG",
                    url="https://portal-cx.transcosmos.co.id/",
                    domain="portal-cx.transcosmos.co.id",
                    baseline_body_sha256=hashlib.sha256(b"portal-cx-baseline-v8").hexdigest(),
                    baseline_headers_json=json.dumps({
                        "content-security-policy": "default-src 'self'",
                        "strict-transport-security": "max-age=31536000",
                        "x-frame-options": "DENY",
                        "x-content-type-options": "nosniff",
                    }),
                    baseline_dns_json=json.dumps(["203.0.113.10"]),
                    last_status="BASELINE_OK",
                    last_diff_summary="Baseline hash HTML, CSP/HSTS headers, dan DNS terverifikasi.",
                    last_checked_at=now - timedelta(minutes=10),
                    is_active=True,
                ),
                PublicAssetMonitor(
                    name="Corporate Website & Careers (HQ)",
                    site_code="HQ_JAKARTA",
                    url="https://www.transcosmos.co.id/",
                    domain="www.transcosmos.co.id",
                    baseline_body_sha256=hashlib.sha256(b"corporate-site-baseline-v8").hexdigest(),
                    baseline_headers_json=json.dumps({
                        "content-security-policy": "default-src 'self'",
                        "strict-transport-security": "max-age=31536000",
                        "x-frame-options": "SAMEORIGIN",
                        "x-content-type-options": "nosniff",
                    }),
                    baseline_dns_json=json.dumps(["203.0.113.20"]),
                    last_status="BASELINE_OK",
                    last_diff_summary="Baseline publik HQ aktif & sesuai.",
                    last_checked_at=now - timedelta(minutes=8),
                    is_active=True,
                ),
            ]
        )

    if db.scalar(select(func.count(EscalationContact.id))) == 0:
        db.add_all(
            [
                EscalationContact(
                    site_code="SEMARANG",
                    priority_order=1,
                    full_name="Rizky Pratama",
                    role_title="SNOC Supervisor (Semarang)",
                    phone="+62-811-0001-101",
                    email="supervisor@transcosmos.local",
                    notify_method="PHONE_AND_EMAIL",
                ),
                EscalationContact(
                    site_code="ALL",
                    priority_order=2,
                    full_name="Andi Wijaya",
                    role_title="IT Ops & Security Manager",
                    phone="+62-811-0001-202",
                    email="manager@transcosmos.local",
                    notify_method="PHONE_AND_EMAIL",
                ),
                EscalationContact(
                    site_code="HQ_JAKARTA",
                    priority_order=1,
                    full_name="Budi Santoso",
                    role_title="HQ Network & Security Lead",
                    phone="+62-811-0001-303",
                    email="hq.operator@transcosmos.local",
                    notify_method="TELEGRAM_AND_EMAIL",
                ),
            ]
        )

    if db.scalar(select(func.count(SecurityServiceRequest.id))) == 0:
        db.add(
            SecurityServiceRequest(
                request_code="SR-2026-0001",
                site_code="SEMARANG",
                request_type="SIEM_TUNING",
                title="Tuning threshold rule WAZUH-5712 untuk IP scanner internal terotorisasi",
                description="Mohon evaluasi whitelist scanner vulnerability internal terjadwal agar mengurangi false positive.",
                requester_email="l1.operator@transcosmos.local",
                assigned_to="supervisor@transcosmos.local",
                status="IN_PROGRESS",
                first_response_sla_hours=1,
                completion_sla_hours=24,
                first_responded_at=now - timedelta(minutes=30),
            )
        )

    db.commit()
