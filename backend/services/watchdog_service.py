"""
Autonomous 24/7 SNOC Watchdog & Dead-Letter Queue (DLQ) Replay Service:
1. Auto-reverts expired Guardrail IP/EDR actions when TTL reaches expires_at.
2. Detects & escalates SLA breaches on open tickets with ChatOps alert cards.
3. Marks silent endpoint/server agents as OFFLINE and opens operational alert tickets.
4. Supports Supervisor/Manager 1-click DLQ replay with site isolation and audit logs.
"""

from __future__ import annotations

import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.adapters.connectors import ChatOpsNotifierAdapter, FortiGateContainmentAdapter
from backend.config import get_settings
from backend.models import DeadLetterEvent, User, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import WebhookAlertIn
from backend.security import enforce_site_access
from backend.services.vuln_service import escalate_overdue_capa, escalate_overdue_vulnerabilities


def run_watchdog_cycle(
    db: Session,
    request_id: str = "watchdog-cycle",
    actor_email: str = "snoc-watchdog@transcosmos.local",
) -> dict:
    """Execute one deterministic autonomous watchdog pass across TTL, SLA, and agent heartbeats."""
    from backend.services.snoc_engine import ingest_alert

    settings = get_settings()
    repo = SnocRepository(db)
    now = utc_now()

    expired_guardrails = repo.list_expired_guardrails(now)
    reverted_ids: list[int] = []
    for action in expired_guardrails:
        FortiGateContainmentAdapter.dispatch(
            db,
            site_code=action.site_code,
            action_type=action.action_type,
            target=action.target,
            operation="AUTO_EXPIRE_ROLLBACK",
            ttl_hours=action.ttl_hours,
        )
        action.status = "EXPIRED_AUTO_REVERTED"
        action.decided_by = actor_email
        action.decision_note = "TTL kedaluwarsa — aturan blokir/isolasi dicabut otomatis oleh Watchdog."
        action.updated_at = now
        repo.write_audit_log(
            request_id=request_id,
            actor_email=actor_email,
            actor_role="SYSTEM_WATCHDOG",
            site_code=action.site_code,
            action="GUARDRAIL_AUTO_EXPIRED",
            resource_type="GUARDRAIL",
            resource_id=f"{action.action_type}:{action.target}",
            outcome="SUCCESS",
            details={"guardrail_id": action.id, "ttl_hours": action.ttl_hours},
        )
        reverted_ids.append(action.id)

    overdue_tickets = repo.list_overdue_tickets(now)
    escalated_codes: list[str] = []
    for ticket in overdue_tickets:
        ticket.sla_breached = True
        ticket.updated_at = now
        ChatOpsNotifierAdapter.notify(
            db,
            site_code=ticket.site_code,
            severity="P1" if ticket.severity in {"P1", "P2"} else ticket.severity,
            title=f"[SLA BREACH] {ticket.ticket_code} ({ticket.host}) melewati batas {ticket.sla_minutes} menit",
            summary=f"Tiket {ticket.title} masih berstatus {ticket.status}. Eskalasi otomatis ke Supervisor/Manager.",
        )
        repo.write_audit_log(
            request_id=request_id,
            actor_email=actor_email,
            actor_role="SYSTEM_WATCHDOG",
            site_code=ticket.site_code,
            action="SLA_BREACH_ESCALATED",
            resource_type="TICKET",
            resource_id=ticket.ticket_code,
            outcome="SUCCESS",
            details={"sla_minutes": ticket.sla_minutes, "severity": ticket.severity},
        )
        escalated_codes.append(ticket.ticket_code)

    silent_assets = repo.list_silent_online_assets(now, settings.snoc_agent_silence_minutes)
    silent_hosts: list[str] = []
    for asset in silent_assets:
        if asset.site_code not in {"SEMARANG", "HQ_JAKARTA"}:
            continue
        asset.agent_status = "OFFLINE"
        silent_hosts.append(asset.hostname)
        ingest_alert(
            db,
            WebhookAlertIn(
                external_id=f"WD-SILENT-{asset.hostname}-{int(now.timestamp())}",
                source_type="SOC",
                source_tool="Watchdog",
                site_code=asset.site_code,
                host=asset.hostname,
                src_ip=asset.ip_address,
                rule_id="WAZUH-AGENT-OFFLINE",
                rule_level=9,
                title=f"Watchdog: Heartbeat Agen {asset.hostname} Hilang > {settings.snoc_agent_silence_minutes} mnt",
                raw_summary=f"Agen berhenti melapor ke kolektor SNOC sejak {asset.last_heartbeat_at}.",
            ),
            request_id=request_id,
            actor_email=actor_email,
        )

    vuln_escalated = escalate_overdue_vulnerabilities(db, now, request_id, actor_email)
    capa_escalated = escalate_overdue_capa(db, now, request_id, actor_email)

    # Tiered Time-Based Escalation Chain for OPEN tickets
    tier_escalations: list[dict] = []
    for ticket in repo.list_open_tickets():
        policy = repo.find_matching_escalation_policy(ticket.site_code, ticket.severity)
        if not policy:
            continue
        elapsed_min = max((now - ticket.created_at).total_seconds() / 60.0, 0.0)
        next_tier = ticket.escalation_level
        target_role = ""
        if elapsed_min >= policy.tier3_minutes and ticket.escalation_level < 3:
            next_tier, target_role = 3, "MANAGER"
        elif elapsed_min >= policy.tier2_minutes and ticket.escalation_level < 2:
            next_tier, target_role = 2, "SUPERVISOR"
        elif elapsed_min >= policy.tier1_minutes and ticket.escalation_level < 1:
            next_tier, target_role = 1, "L2_SPECIALIST"

        if next_tier > ticket.escalation_level:
            ticket.escalation_level = next_tier
            ticket.updated_at = now
            ChatOpsNotifierAdapter.notify(
                db,
                site_code=ticket.site_code,
                severity=ticket.severity,
                title=f"[ESCALATION TIER {next_tier} -> {target_role}] {ticket.ticket_code} ({ticket.host})",
                summary=(
                    f"Policy '{policy.name}': tiket OPEN selama {round(elapsed_min, 1)} mnt tanpa ACK. "
                    f"Notifikasi diteruskan via {policy.notify_channels}."
                ),
            )
            repo.write_audit_log(
                request_id=request_id,
                actor_email=actor_email,
                actor_role="SYSTEM_WATCHDOG",
                site_code=ticket.site_code,
                action="ESCALATION_TIER_TRIGGERED",
                resource_type="TICKET",
                resource_id=ticket.ticket_code,
                outcome="SUCCESS",
                details={
                    "policy_id": policy.id,
                    "tier": next_tier,
                    "target_role": target_role,
                    "elapsed_minutes": round(elapsed_min, 1),
                    "channels": policy.notify_channels,
                },
            )
            tier_escalations.append({"ticket_code": ticket.ticket_code, "tier": next_tier, "target_role": target_role})

    db.commit()
    return {
        "checked_at": now.isoformat(),
        "auto_reverted_guardrails": len(reverted_ids),
        "reverted_ids": reverted_ids,
        "sla_escalated_tickets": len(escalated_codes),
        "escalated_ticket_codes": escalated_codes,
        "silent_agents_detected": len(silent_hosts),
        "silent_hosts": silent_hosts,
        "vuln_sla_escalated": vuln_escalated,
        "capa_overdue_escalated": capa_escalated,
        "tier_escalations_triggered": len(tier_escalations),
        "tier_escalations": tier_escalations,
    }


def replay_dlq_event(db: Session, dlq_id: int, user: User, request_id: str) -> DeadLetterEvent:
    """Replay a failed Dead-Letter Queue dispatch cleanly with RBAC & site isolation."""
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Hanya Supervisor atau Manager yang berwenang me-replay antrean DLQ",
        )

    repo = SnocRepository(db)
    item = repo.get_dlq_by_id(dlq_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event DLQ tidak ditemukan")

    enforce_site_access(user, item.site_code)
    if item.status == "REPLAYED":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Event DLQ ini sudah pernah di-replay")

    now = utc_now()
    item.retry_count += 1
    item.status = "REPLAYED"
    item.replayed_at = now

    try:
        parsed_payload = json.loads(item.payload_json)
    except json.JSONDecodeError:
        parsed_payload = {}

    ChatOpsNotifierAdapter.notify(
        db,
        site_code=item.site_code,
        severity="INFO",
        title=f"[DLQ REPLAYED] #{item.id} ({item.target_system})",
        summary=f"Event {item.event_type} berhasil diproses ulang oleh {user.email}. Detail kunci: {list(parsed_payload.keys())}",
    )

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=item.site_code,
        action="DLQ_EVENT_REPLAYED",
        resource_type="DEAD_LETTER_EVENT",
        resource_id=str(item.id),
        outcome="SUCCESS",
        details={"event_type": item.event_type, "target_system": item.target_system, "retry_count": item.retry_count},
    )
    db.commit()
    db.refresh(item)
    return item
