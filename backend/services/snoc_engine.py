"""Core SNOC Automation Engine: Alert Deduplication, NOC-SOC Cross-Correlation, and Human-in-the-Loop Guardrails."""

import hashlib
import json
import time
from datetime import timedelta
from typing import Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.adapters.connectors import (
    ChatOpsNotifierAdapter,
    FortiGateContainmentAdapter,
    GlpiAdapter,
)
from backend.config import get_settings
from backend.events import publish_event
from backend.models import Alert, AllowlistEntry, GuardrailAction, Ticket, User, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    AllowlistCreateIn,
    GuardrailDecisionIn,
    GuardrailRequestIn,
    WebhookAlertIn,
)
from backend.security import enforce_site_access
from backend.services.workflow_engine import evaluate_workflows

RUNBOOK_MAP = {
    "WAZUH-5712": ("RB-002: Triase Brute-Force & Allowlist Check", "P2", 30),
    "WAZUH-100105": ("RB-002B: Kompromi Akun Pasca Brute-Force (Reset & Cabut Sesi)", "P1", 15),
    "ZABBIX-CPU-95": ("RB-001: Triase CPU/Memory Spike & Correlation Check", "P2", 30),
    "ZABBIX-VOIP-JITTER": ("RB-003: VoIP Jitter / QoS DSCP EF & SIP/RTP Check", "P2", 30),
    "FORTI-VPN-DOWN": ("RB-004: Firewall / IPsec Phase 1 vs 2 & SD-WAN Failover", "P1", 15),
    "ANSIBLE-DRIFT-SSH": ("RB-005: Hardening Drift Remediation via Ansible Dry-Run", "P3", 120),
    "WAZUH-AGENT-OFFLINE": ("RB-006: Endpoint Agent Health Recovery & Tamper Check", "P2", 30),
    "SYNTH-HTTP-DOWN": ("RB-007: Application HTTP/API Health Recovery & Upstream DB Check", "P1", 15),
    "SYNTH-TCP-DOWN": ("RB-008: TCP Port / Database Listener & Firewall Path Verification", "P1", 15),
    "SYNTH-SSL-EXPIRY": ("RB-009: TLS Certificate Renewal & Reverse Proxy Reload", "P2", 30),
    "K8S-POD-CRASHLOOP": ("RB-010: Kubernetes Pod CrashLoopBackOff Logs & Resource Limit Check", "P2", 30),
    "VULN-CRITICAL-CVE": ("RB-011: Critical CVE Virtual Patching (WAF) & Emergency Patch Window", "P2", 30),
    "CLOUD-IAM-ANOMALY": ("RB-012: Cloud IAM / Sentinel High-Risk Activity & Key Rotation", "P1", 15),
    "WAZUH-PHISH-001": ("RB-013: Phishing Email Quarantine, Link Takedown & User Reset", "P2", 30),
    "EMAIL-SPOOF-DMARC": ("RB-013B: DMARC/SPF Spoofing Block & Sender Reputation Check", "P2", 30),
    "WAZUH-MALWARE-001": ("RB-014: Endpoint Malware Isolation, Hash Block & Forensics", "P1", 15),
    "EDR-RANSOMWARE-LOCK": ("RB-014B: Ransomware Containment, AD Disable & Immutable Restore", "P1", 15),
    "WAF-OWASP-SQLI": ("RB-015: OWASP A03 SQLi WAF Block, Query Audit & Hotfix Review", "P1", 15),
    "WAF-OWASP-RCE": ("RB-015B: OWASP RCE Containment, Pod Rebuild & Threat Hunt", "P1", 15),
    "WAF-OWASP-XSS": ("RB-015C: OWASP XSS Sanitization Review & WAF Rule Tightening", "P2", 30),
    "WEB-DEFACEMENT-DRIFT": ("RB-016: Public Web Defacement Triage, Maintenance Banner & Restore", "P1", 15),
    "PUBLIC-HEADER-DRIFT": ("RB-016B: Missing Security Header Drift (CSP/HSTS) Remediation", "P2", 30),
    "DNS-RECORD-DRIFT": ("RB-016C: Unauthorized Public DNS Change Escalation & Registrar Lock", "P1", 15),
}

SLA_BY_SEVERITY = {"P1": 15, "P2": 30, "P3": 120, "P4": 480}


def compute_dedup_key(site_code: str, host: str, rule_id: str, window_seconds: int) -> str:
    """Compute deterministic idempotency hash within rolling N-second bucket."""
    bucket = int(time.time() // window_seconds)
    raw = f"{site_code.upper()}|{host.lower()}|{rule_id.upper()}|{bucket}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _severity_from_rule(rule_id: str, rule_level: int) -> tuple[str, str, int]:
    if rule_id in RUNBOOK_MAP:
        runbook, severity, sla = RUNBOOK_MAP[rule_id]
        return runbook, severity, sla
    if rule_level >= 12:
        return "RB-GEN-P1: Eskalasi Kritis SNOC & Containment Terotorisasi", "P1", 15
    if rule_level >= 8:
        return "RB-GEN-P2: Triase Insiden & Korelasi L2", "P2", 30
    if rule_level >= 5:
        return "RB-GEN-P3: Monitoring & Remediasi Terjadwal", "P3", 120
    return "RB-GEN-P4: Verifikasi Operasional Standar", "P4", 480


def ingest_alert(
    db: Session,
    payload: WebhookAlertIn,
    request_id: str,
    actor_email: str = "snoc-webhook@transcosmos.local",
) -> dict:
    """Ingest NOC/SOC alert atomically: deduplicate, enrich with CMDB/runbook, and cross-correlate."""
    settings = get_settings()
    repo = SnocRepository(db)
    from backend.services.soc_maturity_service import resolve_mitre_mapping

    mitre_tactic, mitre_tech_id, _ = resolve_mitre_mapping(payload.rule_id, payload.title, payload.raw_summary)
    dedup_key = compute_dedup_key(payload.site_code, payload.host, payload.rule_id, settings.snoc_dedup_window_seconds)

    asset = repo.get_asset_by_host(payload.host)
    client_vlan = asset.client_vlan if asset else "VLAN-UNMAPPED"
    asset_owner = asset.asset_owner if asset else "Unassigned Site Lead"
    runbook_ref, severity, sla_minutes = _severity_from_rule(payload.rule_id, payload.rule_level)

    shadow_detected = False
    if asset is None:
        _, is_new_shadow = repo.upsert_shadow_asset(
            hostname=payload.host,
            ip_address=payload.src_ip or "unknown",
            site_code=payload.site_code,
            detected_from_tool=payload.source_tool,
        )
        shadow_detected = True
        if is_new_shadow:
            repo.write_audit_log(
                request_id=request_id,
                actor_email=actor_email,
                actor_role="SYSTEM_ENGINE",
                site_code=payload.site_code,
                action="SHADOW_IT_DETECTED",
                resource_type="SHADOW_ASSET",
                resource_id=payload.host,
                outcome="BLOCKED",
                details={"source_tool": payload.source_tool, "src_ip": payload.src_ip},
            )

    now = utc_now()
    maint_win = repo.find_active_maintenance_match(payload.site_code, payload.host, client_vlan, now)
    if maint_win:
        suppressed_alert = Alert(
            external_id=payload.external_id,
            source_type=payload.source_type,
            source_tool=payload.source_tool,
            site_code=payload.site_code,
            host=payload.host,
            src_ip=payload.src_ip,
            rule_id=payload.rule_id,
            rule_level=payload.rule_level,
            title=payload.title,
            raw_summary=payload.raw_summary,
            dedup_key=dedup_key,
            ticket_id=None,
            is_duplicate=True,
            suppressed_reason=f"MAINTENANCE:{maint_win.id} ({maint_win.reason})",
            mitre_tactic=mitre_tactic,
            mitre_technique_id=mitre_tech_id,
        )
        db.add(suppressed_alert)
        repo.write_audit_log(
            request_id=request_id,
            actor_email=actor_email,
            actor_role="SYSTEM_ENGINE",
            site_code=payload.site_code,
            action="ALERT_MUTED_MAINTENANCE",
            resource_type="MAINTENANCE_WINDOW",
            resource_id=f"{maint_win.target_scope}#{maint_win.id}",
            outcome="BLOCKED",
            details={"host": payload.host, "rule_id": payload.rule_id, "reason": maint_win.reason},
        )
        db.commit()
        return {
            "action": "SUPPRESSED_BY_MAINTENANCE",
            "window_id": maint_win.id,
            "reason": maint_win.reason,
            "ticket_id": None,
            "ticket_code": None,
            "event_count": 0,
            "severity": severity,
            "category": payload.source_type,
        }

    existing_ticket = repo.get_open_ticket_by_dedup(dedup_key)
    if existing_ticket:
        existing_ticket.event_count += 1
        existing_ticket.updated_at = utc_now()
        alert = Alert(
            external_id=payload.external_id,
            source_type=payload.source_type,
            source_tool=payload.source_tool,
            site_code=payload.site_code,
            host=payload.host,
            src_ip=payload.src_ip,
            rule_id=payload.rule_id,
            rule_level=payload.rule_level,
            title=payload.title,
            raw_summary=payload.raw_summary,
            dedup_key=dedup_key,
            ticket_id=existing_ticket.id,
            is_duplicate=True,
            mitre_tactic=mitre_tactic,
            mitre_technique_id=mitre_tech_id,
        )
        db.add(alert)
        db.commit()
        return {
            "action": "DEDUPLICATED",
            "ticket_id": existing_ticket.id,
            "ticket_code": existing_ticket.ticket_code,
            "event_count": existing_ticket.event_count,
            "severity": existing_ticket.severity,
            "category": existing_ticket.category,
        }

    wf_result = evaluate_workflows(db, payload)
    recent_change = repo.find_recent_deployed_change(
        site_code=payload.site_code,
        host=payload.host,
        client_vlan=client_vlan,
        window_minutes=settings.snoc_change_correlation_minutes,
    )
    suspected_change = (
        {
            "change_code": recent_change.change_code,
            "change_type": recent_change.change_type,
            "title": recent_change.title,
            "commit_or_ref": recent_change.commit_or_ref,
            "rollback_plan": recent_change.rollback_plan,
        }
        if recent_change
        else None
    )
    enrichment_payload = {
        "matched_workflows": wf_result["matched_workflows"],
        "threat_intel": wf_result["threat_intel"],
        "noc_diagnostics": wf_result["noc_diagnostics"],
        "historical_guidance": wf_result["historical_guidance"],
        "suspected_change": suspected_change,
        "shadow_it_unmanaged": shadow_detected,
    }

    counterpart_source = "SOC" if payload.source_type == "NOC" else "NOC"
    counterpart = repo.find_recent_counterpart_ticket(
        site_code=payload.site_code,
        host=payload.host,
        target_source_type=counterpart_source,
        window_seconds=settings.snoc_correlation_window_seconds,
    )

    if counterpart:
        counterpart.category = "SNOC_CORRELATED"
        counterpart.severity = "P1"
        counterpart.sla_minutes = 15
        counterpart.event_count += 1
        counterpart.updated_at = utc_now()
        try:
            existing_enrich = json.loads(counterpart.enrichment_json) if counterpart.enrichment_json else {}
        except json.JSONDecodeError:
            existing_enrich = {}
        merged_wfs = list(dict.fromkeys(existing_enrich.get("matched_workflows", []) + enrichment_payload["matched_workflows"]))
        merged_enrich = {
            "matched_workflows": merged_wfs,
            "threat_intel": enrichment_payload["threat_intel"] or existing_enrich.get("threat_intel"),
            "noc_diagnostics": enrichment_payload["noc_diagnostics"] or existing_enrich.get("noc_diagnostics"),
            "historical_guidance": enrichment_payload["historical_guidance"] or existing_enrich.get("historical_guidance"),
            "suspected_change": enrichment_payload.get("suspected_change") or existing_enrich.get("suspected_change"),
            "shadow_it_unmanaged": bool(
                enrichment_payload.get("shadow_it_unmanaged") or existing_enrich.get("shadow_it_unmanaged")
            ),
        }
        counterpart.enrichment_json = json.dumps(merged_enrich, ensure_ascii=False)
        active_change = merged_enrich.get("suspected_change")
        change_suffix = (
            f" | [SUSPECTED CHANGE: {active_change['change_code']}] {active_change['title']}"
            if active_change
            else ""
        )
        counterpart.correlation_summary = (
            f"KORELASI SILANG NOC+SOC TERDETEKSI pada host {payload.host} ({client_vlan}): "
            f"[{counterpart.title}] beririsan waktu <15 menit dengan sinyal {payload.source_type} "
            f"({payload.source_tool}: {payload.title}). Prioritas ditingkatkan ke P1 SNOC Incident.{change_suffix}"
        )
        if "SNOC" not in counterpart.runbook_ref:
            counterpart.runbook_ref = f"RB-SNOC-01: Korelasi Lintas Domain | + {runbook_ref}"

        alert = Alert(
            external_id=payload.external_id,
            source_type=payload.source_type,
            source_tool=payload.source_tool,
            site_code=payload.site_code,
            host=payload.host,
            src_ip=payload.src_ip,
            rule_id=payload.rule_id,
            rule_level=payload.rule_level,
            title=payload.title,
            raw_summary=payload.raw_summary,
            dedup_key=dedup_key,
            ticket_id=counterpart.id,
            is_duplicate=False,
            mitre_tactic=mitre_tactic,
            mitre_technique_id=mitre_tech_id,
        )
        db.add(alert)
        repo.write_audit_log(
            request_id=request_id,
            actor_email=actor_email,
            actor_role="SYSTEM_ENGINE",
            site_code=payload.site_code,
            action="SNOC_CROSS_CORRELATION",
            resource_type="TICKET",
            resource_id=counterpart.ticket_code,
            outcome="SUCCESS",
            details={"host": payload.host, "merged_rule": payload.rule_id, "client_vlan": client_vlan},
        )
        ChatOpsNotifierAdapter.notify(
            db,
            site_code=payload.site_code,
            severity="P1",
            title=f"[P1 SNOC CORRELATED] {counterpart.ticket_code} pada {payload.host}",
            summary=counterpart.correlation_summary or counterpart.title,
        )
        spec = wf_result.get("guardrail_proposal_spec")
        if spec:
            _propose_guardrail_internal(
                db=db,
                repo=repo,
                ticket=counterpart,
                action_type=spec["action_type"],
                target=spec["target"],
                reason=spec["reason"],
                ttl_hours=spec["ttl_hours"],
                actor_email="yaml-workflow-engine",
                actor_role="SYSTEM_WORKFLOW",
                request_id=request_id,
            )
        db.commit()
        publish_event(
            "ticket_correlated",
            payload.site_code,
            {"ticket_code": counterpart.ticket_code, "severity": counterpart.severity, "host": payload.host},
        )
        return {
            "action": "CORRELATED_TO_P1_SNOC",
            "ticket_id": counterpart.id,
            "ticket_code": counterpart.ticket_code,
            "event_count": counterpart.event_count,
            "severity": counterpart.severity,
            "category": counterpart.category,
            "enrichment": merged_enrich,
        }

    ticket_code = repo.next_ticket_code()
    change_note = (
        f"[SUSPECTED CHANGE: {suspected_change['change_code']}] {suspected_change['title']} "
        f"(Deploy < {settings.snoc_change_correlation_minutes} mnt lalu; Rollback: {suspected_change['rollback_plan']})"
        if suspected_change
        else None
    )
    ticket = Ticket(
        ticket_code=ticket_code,
        site_code=payload.site_code,
        client_vlan=client_vlan,
        host=payload.host,
        title=payload.title,
        category=payload.source_type,
        severity=severity,
        status="OPEN",
        dedup_key=dedup_key,
        event_count=1,
        asset_owner=asset_owner,
        runbook_ref=runbook_ref,
        sla_minutes=sla_minutes,
        mitre_tactic=mitre_tactic,
        mitre_technique_id=mitre_tech_id,
        triage_disposition="PENDING",
        correlation_summary=change_note,
        enrichment_json=json.dumps(enrichment_payload, ensure_ascii=False),
    )
    db.add(ticket)
    db.flush()

    alert = Alert(
        external_id=payload.external_id,
        source_type=payload.source_type,
        source_tool=payload.source_tool,
        site_code=payload.site_code,
        host=payload.host,
        src_ip=payload.src_ip,
        rule_id=payload.rule_id,
        rule_level=payload.rule_level,
        title=payload.title,
        raw_summary=payload.raw_summary,
        dedup_key=dedup_key,
        ticket_id=ticket.id,
        is_duplicate=False,
        mitre_tactic=mitre_tactic,
        mitre_technique_id=mitre_tech_id,
    )
    db.add(alert)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor_email,
        actor_role="SYSTEM_ENGINE",
        site_code=payload.site_code,
        action="TICKET_AUTO_CREATED",
        resource_type="TICKET",
        resource_id=ticket.ticket_code,
        outcome="SUCCESS",
        details={"source_tool": payload.source_tool, "host": payload.host, "severity": severity},
    )
    GlpiAdapter.sync_ticket(
        db,
        site_code=payload.site_code,
        ticket_payload={"ticket_code": ticket.ticket_code, "host": ticket.host, "severity": severity, "title": ticket.title},
    )
    if severity == "P1":
        ChatOpsNotifierAdapter.notify(
            db,
            site_code=payload.site_code,
            severity="P1",
            title=f"[P1 INSIDEN BARU] {ticket.ticket_code} pada {ticket.host}",
            summary=f"{ticket.title} — Runbook: {ticket.runbook_ref}",
        )
    spec = wf_result.get("guardrail_proposal_spec")
    if spec:
        _propose_guardrail_internal(
            db=db,
            repo=repo,
            ticket=ticket,
            action_type=spec["action_type"],
            target=spec["target"],
            reason=spec["reason"],
            ttl_hours=spec["ttl_hours"],
            actor_email="yaml-workflow-engine",
            actor_role="SYSTEM_WORKFLOW",
            request_id=request_id,
        )
    db.commit()
    publish_event(
        "ticket_created",
        payload.site_code,
        {"ticket_code": ticket.ticket_code, "severity": ticket.severity, "host": ticket.host},
    )
    return {
        "action": "CREATED_TICKET",
        "ticket_id": ticket.id,
        "ticket_code": ticket.ticket_code,
        "event_count": 1,
        "severity": ticket.severity,
        "category": ticket.category,
        "enrichment": enrichment_payload,
    }


def update_ticket_status(
    db: Session,
    ticket_id: int,
    new_status: str,
    user: User,
    request_id: str,
) -> Ticket:
    """Transition ticket status with site isolation check and audit trail."""
    repo = SnocRepository(db)
    ticket = repo.get_ticket_by_id(ticket_id)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tiket tidak ditemukan")

    enforce_site_access(user, ticket.site_code)

    now = utc_now()
    ticket.status = new_status
    ticket.updated_at = now
    if new_status == "ACKNOWLEDGED" and not ticket.acknowledged_at:
        ticket.acknowledged_by = user.email
        ticket.acknowledged_at = now
    elif new_status == "RESOLVED":
        if not ticket.acknowledged_at:
            ticket.acknowledged_by = user.email
            ticket.acknowledged_at = now
        ticket.resolved_at = now

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=ticket.site_code,
        action=f"TICKET_{new_status}",
        resource_type="TICKET",
        resource_id=ticket.ticket_code,
        outcome="SUCCESS",
        details={"host": ticket.host},
    )
    db.commit()
    db.refresh(ticket)
    publish_event(
        "ticket_updated",
        ticket.site_code,
        {"ticket_code": ticket.ticket_code, "status": ticket.status, "host": ticket.host},
    )
    return ticket


def _propose_guardrail_internal(
    db: Session,
    repo: SnocRepository,
    ticket: Ticket,
    action_type: str,
    target: str,
    reason: str,
    ttl_hours: int,
    actor_email: str,
    actor_role: str,
    request_id: str,
) -> GuardrailAction:
    """Shared guardrail proposal creator enforcing Allowlist + hourly blast-radius cap."""
    settings = get_settings()
    allow_match = repo.find_allowlist_match(target)
    if allow_match:
        blocked = GuardrailAction(
            ticket_id=ticket.id,
            site_code=ticket.site_code,
            action_type=action_type,
            target=target,
            reason=reason,
            ttl_hours=ttl_hours,
            status="BLOCKED_BY_ALLOWLIST",
            requested_by=actor_email,
            decided_by="GUARDRAIL-POLICY",
            decision_note=f"Ditolak otomatis oleh Allowlist: {allow_match.description}",
        )
        db.add(blocked)
        repo.write_audit_log(
            request_id=request_id,
            actor_email=actor_email,
            actor_role=actor_role,
            site_code=ticket.site_code,
            action="GUARDRAIL_ALLOWLIST_BLOCK",
            resource_type="GUARDRAIL",
            resource_id=target,
            outcome="BLOCKED",
            details={"reason": allow_match.description, "action_type": action_type},
        )
        ChatOpsNotifierAdapter.notify(
            db,
            site_code=ticket.site_code,
            severity="HIGH",
            title=f"[ALLOWLIST SAVE] Upaya {action_type} ke {target} ditahan",
            summary=f"Guardrail mencegah potensi outage pada {allow_match.description}. Pengaju: {actor_email}",
        )
        return blocked

    recent_count = repo.count_recent_approved_guardrails(ticket.site_code)
    if recent_count >= settings.snoc_max_auto_actions_per_hour:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Batas aksi isolasi/blokir per jam untuk site ini tercapai (proteksi blast-radius)",
        )

    proposal = GuardrailAction(
        ticket_id=ticket.id,
        site_code=ticket.site_code,
        action_type=action_type,
        target=target,
        reason=reason,
        ttl_hours=ttl_hours,
        status="PENDING_APPROVAL",
        requested_by=actor_email,
    )
    db.add(proposal)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor_email,
        actor_role=actor_role,
        site_code=ticket.site_code,
        action="GUARDRAIL_PROPOSED",
        resource_type="GUARDRAIL",
        resource_id=target,
        outcome="SUCCESS",
        details={"action_type": action_type, "ttl_hours": ttl_hours},
    )
    return proposal


def request_guardrail_action(
    db: Session,
    payload: GuardrailRequestIn,
    user: User,
    request_id: str,
) -> GuardrailAction:
    """Propose high-risk containment; automatically block allowlisted targets or excessive rate."""
    repo = SnocRepository(db)
    ticket = repo.get_ticket_by_id(payload.ticket_id)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tiket referensi tidak ditemukan")

    enforce_site_access(user, ticket.site_code)
    record = _propose_guardrail_internal(
        db=db,
        repo=repo,
        ticket=ticket,
        action_type=payload.action_type,
        target=payload.target,
        reason=payload.reason,
        ttl_hours=payload.ttl_hours,
        actor_email=user.email,
        actor_role=user.role,
        request_id=request_id,
    )
    db.commit()
    db.refresh(record)
    return record


def decide_guardrail_action(
    db: Session,
    guardrail_id: int,
    payload: GuardrailDecisionIn,
    user: User,
    request_id: str,
) -> GuardrailAction:
    """Approve, Reject, or Rollback a guardrail action (Supervisor/Manager only, site-scoped)."""
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Hanya Supervisor atau Manager yang berwenang menyetujui/rollback aksi berisiko",
        )

    repo = SnocRepository(db)
    action = repo.get_guardrail_by_id(guardrail_id)
    if not action:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Permintaan guardrail tidak ditemukan")

    enforce_site_access(user, action.site_code)
    settings = get_settings()

    now = utc_now()
    if payload.decision == "APPROVE":
        if settings.snoc_enforce_four_eyes and action.requested_by == user.email:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Kebijakan Four-Eyes aktif: pengaju aksi tidak boleh menyetujui permintaannya sendiri",
            )
        if action.status != "PENDING_APPROVAL":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Aksi ini tidak dalam status menunggu persetujuan")
        if repo.find_allowlist_match(action.target):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Target termasuk Allowlist dilindungi")
        FortiGateContainmentAdapter.dispatch(
            db,
            site_code=action.site_code,
            action_type=action.action_type,
            target=action.target,
            operation="EXECUTE",
            ttl_hours=action.ttl_hours,
        )
        action.status = "APPROVED_EXECUTED"
        action.expires_at = now + timedelta(hours=action.ttl_hours)
    elif payload.decision == "REJECT":
        if action.status != "PENDING_APPROVAL":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Hanya status PENDING_APPROVAL yang bisa ditolak")
        action.status = "REJECTED"
    elif payload.decision == "ROLLBACK":
        if action.status != "APPROVED_EXECUTED":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Hanya aksi yang sudah dieksekusi yang bisa di-rollback")
        FortiGateContainmentAdapter.dispatch(
            db,
            site_code=action.site_code,
            action_type=action.action_type,
            target=action.target,
            operation="ROLLBACK",
            ttl_hours=action.ttl_hours,
        )
        action.status = "ROLLED_BACK"
        action.expires_at = now

    action.decided_by = user.email
    action.decision_note = payload.note
    action.updated_at = now

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=action.site_code,
        action=f"GUARDRAIL_{payload.decision}",
        resource_type="GUARDRAIL",
        resource_id=f"{action.action_type}:{action.target}",
        outcome="SUCCESS",
        details={"note": payload.note, "ttl_hours": action.ttl_hours},
    )
    db.commit()
    db.refresh(action)
    return action


def add_allowlist_entry(
    db: Session,
    payload: AllowlistCreateIn,
    user: User,
    request_id: str,
) -> AllowlistEntry:
    """Create protected Allowlist entry (Manager only) with audit trail."""
    if user.role != "MANAGER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya IT Manager yang berwenang menambah Allowlist kritis")

    repo = SnocRepository(db)
    if repo.find_allowlist_match(payload.value):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Nilai target sudah terdaftar di Allowlist")

    entry = repo.create_allowlist_entry(payload.entry_type, payload.value, payload.description)
    db.flush()
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="ALLOWLIST_CREATED",
        resource_type="ALLOWLIST",
        resource_id=entry.value,
        outcome="SUCCESS",
        details={"entry_type": entry.entry_type, "description": entry.description},
    )
    db.commit()
    db.refresh(entry)
    return entry


def delete_allowlist_entry(db: Session, entry_id: int, user: User, request_id: str) -> dict:
    """Remove protected Allowlist entry (Manager only) with audit trail."""
    if user.role != "MANAGER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya IT Manager yang berwenang menghapus Allowlist kritis")

    repo = SnocRepository(db)
    entry = repo.get_allowlist_by_id(entry_id)
    if not entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entri Allowlist tidak ditemukan")

    val = entry.value
    db.delete(entry)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="ALLOWLIST_DELETED",
        resource_type="ALLOWLIST",
        resource_id=val,
        outcome="SUCCESS",
        details={},
    )
    db.commit()
    return {"deleted_id": entry_id, "value": val}
