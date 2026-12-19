"""
Append-Only Tamper-Evident RCA & Decision Ledger + Maintenance / Mute Window Service.
- Decision Ledger uses cryptographic SHA-256 hash chaining (prev_hash -> entry_hash).
- Maintenance Windows allow Supervisor/Manager to mute non-critical operational alert storms cleanly.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.models import DecisionLedgerEntry, MaintenanceWindow, User, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import DecisionLedgerCreateIn, MaintenanceCreateIn
from backend.security import enforce_site_access


def compute_ledger_entry_hash(
    prev_hash: str,
    ticket_code: str,
    site_code: str,
    rule_id: str,
    host: str,
    root_cause_5whys: str,
    resolution_action: str,
    recorded_by: str,
) -> str:
    """Compute deterministic SHA-256 chain link digest for tamper detection."""
    raw = "|".join(
        [
            prev_hash,
            ticket_code,
            site_code,
            rule_id,
            host,
            root_cause_5whys.strip(),
            resolution_action.strip(),
            recorded_by.strip(),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_decision_entry(
    db: Session,
    payload: DecisionLedgerCreateIn,
    user: User,
    request_id: str,
) -> DecisionLedgerEntry:
    """Append an immutable RCA 5 Whys & Decision Knowledge record linked to the chain."""
    repo = SnocRepository(db)
    ticket = repo.get_ticket_by_id(payload.ticket_id)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tiket referensi tidak ditemukan")

    enforce_site_access(user, ticket.site_code)

    alerts = repo.list_alerts_for_ticket(ticket.id)
    rule_id = alerts[0].rule_id if alerts else "GENERAL"

    latest = repo.get_latest_ledger_entry()
    prev_hash = latest.entry_hash if latest else "GENESIS"
    entry_hash = compute_ledger_entry_hash(
        prev_hash=prev_hash,
        ticket_code=ticket.ticket_code,
        site_code=ticket.site_code,
        rule_id=rule_id,
        host=ticket.host,
        root_cause_5whys=payload.root_cause_5whys,
        resolution_action=payload.resolution_action,
        recorded_by=user.email,
    )

    entry = DecisionLedgerEntry(
        ticket_id=ticket.id,
        ticket_code=ticket.ticket_code,
        site_code=ticket.site_code,
        rule_id=rule_id,
        host=ticket.host,
        category=ticket.category,
        root_cause_5whys=payload.root_cause_5whys.strip(),
        resolution_action=payload.resolution_action.strip(),
        preventive_capa=payload.preventive_capa.strip(),
        recorded_by=user.email,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.flush()

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=ticket.site_code,
        action="DECISION_LEDGER_APPENDED",
        resource_type="DECISION_LEDGER",
        resource_id=ticket.ticket_code,
        outcome="SUCCESS",
        details={"rule_id": rule_id, "host": ticket.host, "entry_hash": entry_hash[:16]},
    )
    db.commit()
    db.refresh(entry)
    return entry


def verify_ledger_chain(db: Session) -> dict:
    """Recompute every hash link from GENESIS to verify append-only tamper resistance."""
    repo = SnocRepository(db)
    entries = repo.list_ledger_ordered_asc()
    expected_prev = "GENESIS"

    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "entries_checked": len(entries),
                "broken_entry_id": entry.id,
                "reason": "prev_hash_mismatch",
            }
        recomputed = compute_ledger_entry_hash(
            prev_hash=entry.prev_hash,
            ticket_code=entry.ticket_code,
            site_code=entry.site_code,
            rule_id=entry.rule_id,
            host=entry.host,
            root_cause_5whys=entry.root_cause_5whys,
            resolution_action=entry.resolution_action,
            recorded_by=entry.recorded_by,
        )
        if entry.entry_hash != recomputed:
            return {
                "valid": False,
                "entries_checked": len(entries),
                "broken_entry_id": entry.id,
                "reason": "entry_hash_tampered",
            }
        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "entries_checked": len(entries),
        "head_hash": expected_prev,
    }


def create_maintenance_window(
    db: Session,
    payload: MaintenanceCreateIn,
    user: User,
    request_id: str,
) -> MaintenanceWindow:
    """Create an active maintenance mute window (Supervisor/Manager only, site-scoped)."""
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Hanya Supervisor atau Manager yang berwenang membuat Maintenance Window",
        )
    enforce_site_access(user, payload.site_code)

    now = utc_now()
    ends_at = now + timedelta(minutes=payload.duration_minutes)
    repo = SnocRepository(db)
    win = repo.create_maintenance_window(
        site_code=payload.site_code,
        target_scope=payload.target_scope,
        reason=payload.reason,
        starts_at=now,
        ends_at=ends_at,
        created_by=user.email,
    )
    db.flush()
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=payload.site_code,
        action="MAINTENANCE_WINDOW_CREATED",
        resource_type="MAINTENANCE_WINDOW",
        resource_id=f"{payload.target_scope}#{win.id}",
        outcome="SUCCESS",
        details={"duration_minutes": payload.duration_minutes, "reason": payload.reason},
    )
    from backend.adapters.connectors import ChatOpsNotifierAdapter

    ChatOpsNotifierAdapter.notify(
        db,
        site_code=payload.site_code,
        severity="INFO",
        title=f"[MAINTENANCE NOTICE] Scope {payload.target_scope} ({payload.duration_minutes} mnt)",
        summary=f"Maintenance window dimulai oleh {user.email} hingga {ends_at.strftime('%Y-%m-%d %H:%M UTC')}. Alasan: {payload.reason}",
    )
    db.commit()
    db.refresh(win)
    return win


def cancel_maintenance_window(
    db: Session,
    window_id: int,
    user: User,
    request_id: str,
) -> MaintenanceWindow:
    """Deactivate an existing maintenance mute window early (Supervisor/Manager only)."""
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Hanya Supervisor atau Manager yang berwenang menghentikan Maintenance Window",
        )
    repo = SnocRepository(db)
    win = repo.get_maintenance_by_id(window_id)
    if not win:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Maintenance window tidak ditemukan")
    enforce_site_access(user, win.site_code)

    win.is_active = False
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=win.site_code,
        action="MAINTENANCE_WINDOW_CANCELLED",
        resource_type="MAINTENANCE_WINDOW",
        resource_id=f"{win.target_scope}#{win.id}",
        outcome="SUCCESS",
        details={},
    )
    db.commit()
    db.refresh(win)
    return win
