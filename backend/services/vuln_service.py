"""Vulnerability Management, ISO 9001 CAPA Tracker, and 24/7 Shift Escalation Roster services."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.adapters.connectors import ChatOpsNotifierAdapter
from backend.models import CapaAction, ShiftRosterEntry, User, VulnerabilityFinding, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    CapaCreateIn,
    CapaUpdateIn,
    RosterUpsertIn,
    VulnerabilityIn,
    VulnerabilityUpdateIn,
    WebhookAlertIn,
)
from backend.security import enforce_site_access

SLA_DAYS_BY_SEVERITY = {
    "CRITICAL": 3,
    "HIGH": 7,
    "MEDIUM": 30,
    "LOW": 90,
}


def ingest_vulnerability(
    db: Session,
    payload: VulnerabilityIn,
    actor_email: str,
    actor_role: str,
    request_id: str,
    trigger_alert_for_critical: bool = True,
) -> tuple[VulnerabilityFinding, bool]:
    """Ingest or deduplicate a CVE/IaC/Container finding with automatic patching SLA deadline."""
    from backend.services.snoc_engine import ingest_alert

    repo = SnocRepository(db)
    now = utc_now()
    existing = repo.find_open_vulnerability(payload.site_code, payload.asset_host, payload.cve_id)
    if existing:
        existing.cvss_score = max(existing.cvss_score, payload.cvss_score)
        existing.severity = payload.severity if payload.cvss_score >= existing.cvss_score else existing.severity
        if payload.remediation_note:
            existing.remediation_note = payload.remediation_note
        existing.updated_at = now
        db.commit()
        db.refresh(existing)
        return existing, True

    sla_days = SLA_DAYS_BY_SEVERITY.get(payload.severity, 30)
    finding = VulnerabilityFinding(
        cve_id=payload.cve_id.upper(),
        site_code=payload.site_code,
        asset_host=payload.asset_host,
        scanner_source=payload.scanner_source,
        target_layer=payload.target_layer,
        package_or_resource=payload.package_or_resource,
        severity=payload.severity,
        cvss_score=payload.cvss_score,
        status="OPEN",
        sla_due_at=now + timedelta(days=sla_days),
        sla_breached=False,
        owner_team=payload.owner_team,
        remediation_note=payload.remediation_note,
    )
    db.add(finding)
    db.flush()

    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor_email,
        actor_role=actor_role,
        site_code=payload.site_code,
        action="VULNERABILITY_INGESTED",
        resource_type="VULNERABILITY",
        resource_id=f"{finding.cve_id}@{finding.asset_host}",
        outcome="SUCCESS",
        details={
            "severity": finding.severity,
            "cvss": finding.cvss_score,
            "scanner": finding.scanner_source,
            "layer": finding.target_layer,
            "sla_days": sla_days,
        },
    )

    if trigger_alert_for_critical and (finding.severity == "CRITICAL" or finding.cvss_score >= 9.0):
        ingest_alert(
            db,
            WebhookAlertIn(
                external_id=f"VULN-{finding.id}-{uuid.uuid4().hex[:6]}",
                source_type="SOC",
                source_tool=finding.scanner_source,
                site_code=finding.site_code,
                host=finding.asset_host,
                rule_id="VULN-CRITICAL-CVE",
                rule_level=12,
                title=f"Critical CVE Terdeteksi: {finding.cve_id} (CVSS {finding.cvss_score}) di {finding.package_or_resource}",
                raw_summary=f"Temuan layer {finding.target_layer} dari {finding.scanner_source}. Target SLA patching: {sla_days} hari.",
            ),
            request_id=request_id,
            actor_email=actor_email,
        )

    db.commit()
    db.refresh(finding)
    return finding, False


def update_vulnerability(
    db: Session,
    vuln_id: int,
    payload: VulnerabilityUpdateIn,
    user: User,
    request_id: str,
) -> VulnerabilityFinding:
    """Transition vulnerability status with strict Manager approval gate for Risk Acceptance."""
    repo = SnocRepository(db)
    finding = repo.get_vulnerability_by_id(vuln_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Temuan kerentanan tidak ditemukan")

    enforce_site_access(user, finding.site_code)

    if payload.status == "RISK_ACCEPTED" and user.role != "MANAGER":
        repo.write_audit_log(
            request_id=request_id,
            actor_email=user.email,
            actor_role=user.role,
            site_code=finding.site_code,
            action="VULN_RISK_ACCEPT_DENIED",
            resource_type="VULNERABILITY",
            resource_id=f"{finding.cve_id}@{finding.asset_host}",
            outcome="DENIED",
            details={"reason": "manager_only_risk_acceptance"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Hanya Manager yang berwenang menyetujui Risk Acceptance kerentanan (ISO 27001).",
        )

    now = utc_now()
    finding.status = payload.status
    finding.updated_at = now
    if payload.remediation_note is not None:
        finding.remediation_note = payload.remediation_note
    if payload.status == "RISK_ACCEPTED":
        finding.risk_approved_by = user.email
    if payload.status == "VERIFIED_CLOSED":
        finding.closed_at = now

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=finding.site_code,
        action="VULNERABILITY_UPDATED",
        resource_type="VULNERABILITY",
        resource_id=f"{finding.cve_id}@{finding.asset_host}",
        outcome="SUCCESS",
        details={"status": finding.status, "risk_approved_by": finding.risk_approved_by},
    )
    db.commit()
    db.refresh(finding)
    return finding


def escalate_overdue_vulnerabilities(db: Session, now: datetime, request_id: str, actor_email: str) -> int:
    """Mark overdue CVE patching SLAs as breached and escalate to ChatOps."""
    repo = SnocRepository(db)
    overdue = repo.list_overdue_vulnerabilities(now)
    for item in overdue:
        item.sla_breached = True
        item.updated_at = now
        ChatOpsNotifierAdapter.notify(
            db,
            site_code=item.site_code,
            severity="P1" if item.severity in {"CRITICAL", "HIGH"} else "P2",
            title=f"[VULN SLA BREACH] {item.cve_id} pada {item.asset_host} ({item.severity})",
            summary=f"Paket/Resource {item.package_or_resource} melewati batas patching SLA. Owner: {item.owner_team}.",
        )
        repo.write_audit_log(
            request_id=request_id,
            actor_email=actor_email,
            actor_role="SYSTEM_WATCHDOG",
            site_code=item.site_code,
            action="VULN_SLA_BREACH_ESCALATED",
            resource_type="VULNERABILITY",
            resource_id=f"{item.cve_id}@{item.asset_host}",
            outcome="SUCCESS",
            details={"cvss": item.cvss_score, "owner_team": item.owner_team},
        )
    return len(overdue)


def create_capa_action(db: Session, payload: CapaCreateIn, user: User, request_id: str) -> CapaAction:
    enforce_site_access(user, payload.site_code)
    repo = SnocRepository(db)
    capa = CapaAction(
        site_code=payload.site_code,
        ledger_entry_id=payload.ledger_entry_id,
        title=payload.title,
        owner_team=payload.owner_team,
        pic_email=payload.pic_email.lower(),
        due_date=utc_now() + timedelta(days=payload.due_days),
        status="OPEN",
        created_by=user.email,
    )
    db.add(capa)
    db.flush()
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=payload.site_code,
        action="ISO9001_CAPA_CREATED",
        resource_type="CAPA",
        resource_id=str(capa.id),
        outcome="SUCCESS",
        details={"title": capa.title, "pic": capa.pic_email, "due_days": payload.due_days},
    )
    db.commit()
    db.refresh(capa)
    return capa


def update_capa_action(db: Session, capa_id: int, payload: CapaUpdateIn, user: User, request_id: str) -> CapaAction:
    repo = SnocRepository(db)
    capa = repo.get_capa_by_id(capa_id)
    if not capa:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tindakan CAPA tidak ditemukan")
    enforce_site_access(user, capa.site_code)
    if payload.status == "CLOSED":
        if user.role != "MANAGER":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Hanya Manager yang berwenang menutup CAPA (independent verification)",
            )
        if not payload.verification_evidence or len(payload.verification_evidence.strip()) < 10:
            raise HTTPException(
                status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
                detail="Bukti verifikasi minimal 10 karakter wajib dilampirkan saat menutup CAPA",
            )

    capa.status = payload.status
    if payload.verification_evidence is not None:
        capa.verification_evidence = payload.verification_evidence
    if payload.status == "CLOSED":
        capa.closed_at = utc_now()

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=capa.site_code,
        action="ISO9001_CAPA_UPDATED",
        resource_type="CAPA",
        resource_id=str(capa.id),
        outcome="SUCCESS",
        details={"status": capa.status},
    )
    db.commit()
    db.refresh(capa)
    return capa


def escalate_overdue_capa(db: Session, now: datetime, request_id: str, actor_email: str) -> int:
    repo = SnocRepository(db)
    overdue = repo.list_overdue_capa(now)
    for capa in overdue:
        capa.status = "OVERDUE"
        repo.write_audit_log(
            request_id=request_id,
            actor_email=actor_email,
            actor_role="SYSTEM_WATCHDOG",
            site_code=capa.site_code,
            action="ISO9001_CAPA_OVERDUE",
            resource_type="CAPA",
            resource_id=str(capa.id),
            outcome="SUCCESS",
            details={"title": capa.title, "pic": capa.pic_email},
        )
    return len(overdue)


def upsert_roster_entry(db: Session, payload: RosterUpsertIn, user: User, request_id: str) -> ShiftRosterEntry:
    enforce_site_access(user, payload.site_code)
    repo = SnocRepository(db)
    existing = repo.find_roster_by_site_shift(payload.site_code, payload.shift_name)
    now = utc_now()
    if existing:
        existing.l1_lead = payload.l1_lead
        existing.l2_specialist = payload.l2_specialist
        existing.supervisor_oncall = payload.supervisor_oncall
        existing.escalation_channel = payload.escalation_channel
        existing.updated_at = now
        entry = existing
    else:
        entry = ShiftRosterEntry(
            site_code=payload.site_code,
            shift_name=payload.shift_name,
            l1_lead=payload.l1_lead,
            l2_specialist=payload.l2_specialist,
            supervisor_oncall=payload.supervisor_oncall,
            escalation_channel=payload.escalation_channel,
            is_active=True,
        )
        db.add(entry)
        db.flush()

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=payload.site_code,
        action="SHIFT_ROSTER_UPDATED",
        resource_type="SHIFT_ROSTER",
        resource_id=f"{payload.site_code}:{payload.shift_name}",
        outcome="SUCCESS",
        details={"supervisor_oncall": payload.supervisor_oncall, "l1": payload.l1_lead},
    )
    db.commit()
    db.refresh(entry)
    return entry
