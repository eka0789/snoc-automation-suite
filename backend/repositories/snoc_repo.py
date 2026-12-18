"""Parameterized SQLAlchemy repository queries with strict site scoping."""

import json
import hashlib
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from backend.models import (
    Alert,
    AllowlistEntry,
    Asset,
    AuditLog,
    CapaAction,
    ChangeRecord,
    ConnectorEndpoint,
    DeadLetterEvent,
    DecisionLedgerEntry,
    EscalationPolicy,
    GuardrailAction,
    MaintenanceWindow,
    NotificationLog,
    RefreshToken,
    ServiceApiKey,
    ShadowAssetFinding,
    ShiftHandover,
    ShiftRosterEntry,
    SyntheticMonitor,
    Ticket,
    TicketCounter,
    User,
    VulnerabilityFinding,
    utc_now,
)


def _apply_site_filter(stmt, model, site_scope: str, requested_site: Optional[str] = None):
    """Apply mandatory server-side site isolation (preventing cross-site IDOR)."""
    if site_scope != "ALL":
        return stmt.where(model.site_code == site_scope)
    if requested_site and requested_site != "ALL":
        return stmt.where(model.site_code == requested_site)
    return stmt


class SnocRepository:
    """Data-access layer encapsulating all SQL queries via SQLAlchemy ORM."""

    def __init__(self, db: Session) -> None:
        self.db = db

    # --- Users & Refresh Tokens ---
    def get_user_by_email(self, email: str) -> Optional[User]:
        return self.db.scalar(select(User).where(User.email == email.lower()))

    def get_user_by_id(self, user_id: int) -> Optional[User]:
        return self.db.get(User, user_id)

    def list_users(self) -> list[User]:
        return list(self.db.scalars(select(User).order_by(User.id.asc())).all())

    def create_user(
        self,
        email: str,
        full_name: str,
        password_hash: str,
        role: str,
        site_code: str,
        is_active: bool = True,
    ) -> User:
        user = User(
            email=email.lower(),
            full_name=full_name,
            password_hash=password_hash,
            role=role,
            site_code=site_code,
            is_active=is_active,
        )
        self.db.add(user)
        self.db.flush()
        return user

    def create_refresh_token(self, user_id: int, token_hash: str, expires_at: datetime) -> RefreshToken:
        rec = RefreshToken(user_id=user_id, token_hash=token_hash, expires_at=expires_at)
        self.db.add(rec)
        return rec

    def get_refresh_token_by_hash(self, token_hash: str) -> Optional[RefreshToken]:
        return self.db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))

    def revoke_all_user_refresh_tokens(self, user_id: int) -> None:
        now = utc_now()
        tokens = self.db.scalars(
            select(RefreshToken).where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        ).all()
        for tok in tokens:
            tok.revoked_at = now

    # --- Assets (CMDB) ---
    def get_asset_by_host(self, hostname: str) -> Optional[Asset]:
        return self.db.scalar(select(Asset).where(Asset.hostname == hostname))

    def list_assets(self, site_scope: str, requested_site: Optional[str] = None) -> list[Asset]:
        stmt = select(Asset).order_by(Asset.criticality, Asset.hostname)
        stmt = _apply_site_filter(stmt, Asset, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    # --- Alerts & Tickets ---
    def get_open_ticket_by_dedup(self, dedup_key: str) -> Optional[Ticket]:
        return self.db.scalar(
            select(Ticket).where(Ticket.dedup_key == dedup_key, Ticket.status != "RESOLVED")
        )

    def find_recent_counterpart_ticket(
        self,
        site_code: str,
        host: str,
        target_source_type: str,
        window_seconds: int,
    ) -> Optional[Ticket]:
        cutoff = utc_now() - timedelta(seconds=window_seconds)
        return self.db.scalar(
            select(Ticket)
            .where(
                Ticket.site_code == site_code,
                Ticket.status != "RESOLVED",
                Ticket.updated_at >= cutoff,
                Ticket.category.in_([target_source_type, "SNOC_CORRELATED"]),
                Ticket.host == host,
            )
            .order_by(Ticket.updated_at.desc())
        )

    def next_ticket_code(self) -> str:
        """Allocate next yearly ticket code atomically via TicketCounter sequence row."""
        year = utc_now().year
        dialect = self.db.bind.dialect.name if self.db.bind is not None else "sqlite"

        if dialect == "postgresql":
            max_existing = int(self.db.scalar(select(func.coalesce(func.max(Ticket.id), 0))) or 0)
            seq = self.db.execute(
                text(
                    "INSERT INTO ticket_counters (year, last_seq) "
                    "VALUES (:year, :init_seq) "
                    "ON CONFLICT (year) DO UPDATE SET last_seq = ticket_counters.last_seq + 1 "
                    "RETURNING last_seq"
                ),
                {"year": year, "init_seq": max_existing + 1},
            ).scalar_one()
            return f"INC-{year}-{int(seq):04d}"

        # SQLite & generic SQL dialects: atomic counter row + collision check
        counter = self.db.get(TicketCounter, year)
        if counter is None:
            max_existing = int(self.db.scalar(select(func.coalesce(func.max(Ticket.id), 0))) or 0)
            self.db.add(TicketCounter(year=year, last_seq=max_existing))
            self.db.flush()

        for _ in range(20):
            self.db.execute(
                text("UPDATE ticket_counters SET last_seq = last_seq + 1 WHERE year = :year"),
                {"year": year},
            )
            self.db.flush()
            seq = int(
                self.db.scalar(select(TicketCounter.last_seq).where(TicketCounter.year == year)) or 1
            )
            candidate = f"INC-{year}-{seq:04d}"
            exists = self.db.scalar(select(Ticket.id).where(Ticket.ticket_code == candidate))
            if exists is None:
                return candidate
        raise RuntimeError("Gagal mengalokasikan nomor tiket unik")

    def list_tickets(
        self,
        site_scope: str,
        requested_site: Optional[str] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        status: Optional[str] = None,
        search: Optional[str] = None,
    ) -> list[Ticket]:
        stmt = select(Ticket).order_by(Ticket.updated_at.desc(), Ticket.id.desc())
        stmt = _apply_site_filter(stmt, Ticket, site_scope, requested_site)
        if severity and severity != "ALL":
            stmt = stmt.where(Ticket.severity == severity)
        if category and category != "ALL":
            stmt = stmt.where(Ticket.category == category)
        if status and status != "ALL":
            stmt = stmt.where(Ticket.status == status)
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                Ticket.ticket_code.ilike(pattern)
                | Ticket.host.ilike(pattern)
                | Ticket.title.ilike(pattern)
                | Ticket.client_vlan.ilike(pattern)
            )
        return list(self.db.scalars(stmt).all())

    def get_ticket_by_id(self, ticket_id: int) -> Optional[Ticket]:
        return self.db.get(Ticket, ticket_id)

    def list_alerts_for_ticket(self, ticket_id: int) -> list[Alert]:
        return list(
            self.db.scalars(select(Alert).where(Alert.ticket_id == ticket_id).order_by(Alert.created_at.desc())).all()
        )

    def count_alerts(self, site_scope: str, requested_site: Optional[str] = None) -> tuple[int, int]:
        total_stmt = select(func.count(Alert.id))
        dup_stmt = select(func.count(Alert.id)).where(Alert.is_duplicate.is_(True))
        total_stmt = _apply_site_filter(total_stmt, Alert, site_scope, requested_site)
        dup_stmt = _apply_site_filter(dup_stmt, Alert, site_scope, requested_site)
        return int(self.db.scalar(total_stmt) or 0), int(self.db.scalar(dup_stmt) or 0)

    # --- Guardrails & Allowlist ---
    def find_allowlist_match(self, target: str) -> Optional[AllowlistEntry]:
        return self.db.scalar(select(AllowlistEntry).where(AllowlistEntry.value == target.strip()))

    def list_allowlist(self) -> list[AllowlistEntry]:
        return list(self.db.scalars(select(AllowlistEntry).order_by(AllowlistEntry.entry_type, AllowlistEntry.value)).all())

    def count_recent_approved_guardrails(self, site_code: str) -> int:
        cutoff = utc_now() - timedelta(hours=1)
        stmt = select(func.count(GuardrailAction.id)).where(
            GuardrailAction.site_code == site_code,
            GuardrailAction.status == "APPROVED_EXECUTED",
            GuardrailAction.updated_at >= cutoff,
        )
        return int(self.db.scalar(stmt) or 0)

    def list_guardrails(self, site_scope: str, requested_site: Optional[str] = None) -> list[GuardrailAction]:
        stmt = select(GuardrailAction).order_by(GuardrailAction.created_at.desc(), GuardrailAction.id.desc())
        stmt = _apply_site_filter(stmt, GuardrailAction, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_guardrail_by_id(self, guardrail_id: int) -> Optional[GuardrailAction]:
        return self.db.get(GuardrailAction, guardrail_id)

    # --- Handovers & Audit Logs ---
    def list_handovers(self, site_scope: str, requested_site: Optional[str] = None) -> list[ShiftHandover]:
        stmt = select(ShiftHandover).order_by(ShiftHandover.created_at.desc(), ShiftHandover.id.desc())
        stmt = _apply_site_filter(stmt, ShiftHandover, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_handover_by_id(self, handover_id: int) -> Optional[ShiftHandover]:
        return self.db.get(ShiftHandover, handover_id)

    def write_audit_log(
        self,
        request_id: str,
        actor_email: str,
        actor_role: str,
        site_code: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        details: dict,
    ) -> AuditLog:
        latest = self.db.scalar(
            select(AuditLog).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.id.desc()).limit(1)
        )
        prev_hash = latest.entry_hash if latest and latest.entry_hash else "GENESIS"
        details_text = json.dumps(details, ensure_ascii=False, sort_keys=True)
        raw = "|".join([
            prev_hash,
            request_id,
            actor_email,
            actor_role,
            site_code,
            action,
            resource_type,
            resource_id,
            outcome,
            details_text,
        ])
        entry_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        entry = AuditLog(
            request_id=request_id,
            actor_email=actor_email,
            actor_role=actor_role,
            site_code=site_code,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details_json=details_text,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self.db.add(entry)
        # Flush immediately so sequential audit writes in the same transaction chain cleanly
        self.db.flush()
        return entry

    def list_audit_logs(
        self,
        site_scope: str,
        requested_site: Optional[str] = None,
        limit: int = 100,
    ) -> list[AuditLog]:
        stmt = select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit)
        if site_scope != "ALL":
            stmt = stmt.where(AuditLog.site_code.in_([site_scope, "ALL"]))
        elif requested_site and requested_site != "ALL":
            stmt = stmt.where(AuditLog.site_code == requested_site)
        return list(self.db.scalars(stmt).all())

    def verify_audit_chain(self) -> dict:
        entries = list(
            self.db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
        )
        expected_prev = "GENESIS"
        for entry in entries:
            if not entry.entry_hash:
                return {"valid": False, "entries_checked": len(entries), "broken_entry_id": entry.id, "reason": "missing_entry_hash"}
            if entry.prev_hash != expected_prev:
                return {
                    "valid": False,
                    "entries_checked": len(entries),
                    "broken_entry_id": entry.id,
                    "reason": "prev_hash_mismatch",
                    "expected_prev": expected_prev,
                    "actual_prev": entry.prev_hash,
                    "entry_hash": entry.entry_hash,
                }
            details_text = entry.details_json
            try:
                details_text = json.dumps(json.loads(entry.details_json), ensure_ascii=False, sort_keys=True)
            except json.JSONDecodeError:
                pass
            raw = "|".join([
                entry.prev_hash,
                entry.request_id,
                entry.actor_email,
                entry.actor_role,
                entry.site_code,
                entry.action,
                entry.resource_type,
                entry.resource_id,
                entry.outcome,
                details_text,
            ])
            recomputed = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if entry.entry_hash != recomputed:
                return {"valid": False, "entries_checked": len(entries), "broken_entry_id": entry.id, "reason": "entry_hash_tampered"}
            expected_prev = entry.entry_hash
        return {"valid": True, "entries_checked": len(entries), "head_hash": expected_prev}

    # --- v2.0 Production Operations: Allowlist CRUD, Watchdog, DLQ & Notifications ---
    def create_allowlist_entry(self, entry_type: str, value: str, description: str) -> AllowlistEntry:
        entry = AllowlistEntry(entry_type=entry_type, value=value.strip(), description=description.strip())
        self.db.add(entry)
        return entry

    def get_allowlist_by_id(self, entry_id: int) -> Optional[AllowlistEntry]:
        return self.db.get(AllowlistEntry, entry_id)

    def list_expired_guardrails(self, now: datetime) -> list[GuardrailAction]:
        stmt = select(GuardrailAction).where(
            GuardrailAction.status == "APPROVED_EXECUTED",
            GuardrailAction.expires_at.is_not(None),
            GuardrailAction.expires_at <= now,
        )
        return list(self.db.scalars(stmt).all())

    def list_overdue_tickets(self, now: datetime) -> list[Ticket]:
        candidates = list(
            self.db.scalars(
                select(Ticket).where(Ticket.status != "RESOLVED", Ticket.sla_breached.is_(False))
            ).all()
        )
        return [t for t in candidates if (now - t.created_at) > timedelta(minutes=t.sla_minutes)]

    def list_silent_online_assets(self, now: datetime, silence_minutes: int) -> list[Asset]:
        cutoff = now - timedelta(minutes=silence_minutes)
        stmt = select(Asset).where(Asset.agent_status == "ONLINE", Asset.last_heartbeat_at < cutoff)
        return list(self.db.scalars(stmt).all())

    def create_dlq_event(
        self,
        event_type: str,
        site_code: str,
        target_system: str,
        payload: dict,
        error_message: str,
    ) -> DeadLetterEvent:
        item = DeadLetterEvent(
            event_type=event_type,
            site_code=site_code,
            target_system=target_system,
            payload_json=json.dumps(payload, ensure_ascii=False),
            error_message=error_message[:250],
            status="PENDING",
        )
        self.db.add(item)
        return item

    def list_dlq_events(self, site_scope: str, requested_site: Optional[str] = None) -> list[DeadLetterEvent]:
        stmt = select(DeadLetterEvent).order_by(DeadLetterEvent.created_at.desc(), DeadLetterEvent.id.desc())
        stmt = _apply_site_filter(stmt, DeadLetterEvent, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_dlq_by_id(self, dlq_id: int) -> Optional[DeadLetterEvent]:
        return self.db.get(DeadLetterEvent, dlq_id)

    def count_pending_dlq(self, site_scope: str, requested_site: Optional[str] = None) -> int:
        stmt = select(func.count(DeadLetterEvent.id)).where(DeadLetterEvent.status == "PENDING")
        stmt = _apply_site_filter(stmt, DeadLetterEvent, site_scope, requested_site)
        return int(self.db.scalar(stmt) or 0)

    def create_notification_log(
        self,
        site_code: str,
        channel: str,
        severity: str,
        title: str,
        summary: str,
        delivery_mode: str,
        status_val: str,
    ) -> NotificationLog:
        entry = NotificationLog(
            site_code=site_code,
            channel=channel,
            severity=severity,
            title=title[:200],
            summary=summary,
            delivery_mode=delivery_mode,
            status=status_val,
        )
        self.db.add(entry)
        return entry

    def list_notifications(
        self,
        site_scope: str,
        requested_site: Optional[str] = None,
        limit: int = 40,
    ) -> list[NotificationLog]:
        stmt = select(NotificationLog).order_by(NotificationLog.created_at.desc(), NotificationLog.id.desc()).limit(limit)
        stmt = _apply_site_filter(stmt, NotificationLog, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    # --- v3.0 Maintenance / Mute Windows & Append-Only RCA Decision Ledger ---
    def create_maintenance_window(
        self,
        site_code: str,
        target_scope: str,
        reason: str,
        starts_at: datetime,
        ends_at: datetime,
        created_by: str,
    ) -> MaintenanceWindow:
        win = MaintenanceWindow(
            site_code=site_code,
            target_scope=target_scope.strip(),
            reason=reason.strip(),
            starts_at=starts_at,
            ends_at=ends_at,
            is_active=True,
            created_by=created_by,
        )
        self.db.add(win)
        return win

    def list_maintenance_windows(
        self,
        site_scope: str,
        requested_site: Optional[str] = None,
    ) -> list[MaintenanceWindow]:
        stmt = select(MaintenanceWindow).order_by(MaintenanceWindow.created_at.desc(), MaintenanceWindow.id.desc())
        stmt = _apply_site_filter(stmt, MaintenanceWindow, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_maintenance_by_id(self, window_id: int) -> Optional[MaintenanceWindow]:
        return self.db.get(MaintenanceWindow, window_id)

    def find_active_maintenance_match(
        self,
        site_code: str,
        host: str,
        client_vlan: str,
        now: datetime,
    ) -> Optional[MaintenanceWindow]:
        stmt = (
            select(MaintenanceWindow)
            .where(
                MaintenanceWindow.site_code == site_code,
                MaintenanceWindow.is_active.is_(True),
                MaintenanceWindow.starts_at <= now,
                MaintenanceWindow.ends_at >= now,
                MaintenanceWindow.target_scope.in_([host, client_vlan, "*"]),
            )
            .order_by(MaintenanceWindow.id.desc())
        )
        return self.db.scalar(stmt)

    # --- v7.0 Escalation Policies & Active Sessions ---
    def list_escalation_policies(self, site_scope: str = "ALL") -> list[EscalationPolicy]:
        stmt = select(EscalationPolicy).order_by(EscalationPolicy.severity.asc(), EscalationPolicy.id.asc())
        if site_scope != "ALL":
            stmt = stmt.where(EscalationPolicy.site_code.in_([site_scope, "ALL"]))
        return list(self.db.scalars(stmt).all())

    def get_escalation_policy_by_id(self, policy_id: int) -> Optional[EscalationPolicy]:
        return self.db.get(EscalationPolicy, policy_id)

    def find_matching_escalation_policy(self, site_code: str, severity: str) -> Optional[EscalationPolicy]:
        policies = list(
            self.db.scalars(
                select(EscalationPolicy).where(
                    EscalationPolicy.is_enabled.is_(True),
                    EscalationPolicy.severity == severity,
                    EscalationPolicy.site_code.in_([site_code, "ALL"]),
                )
            ).all()
        )
        exact = [p for p in policies if p.site_code == site_code]
        return exact[0] if exact else (policies[0] if policies else None)

    def list_open_tickets(self) -> list[Ticket]:
        return list(
            self.db.scalars(select(Ticket).where(Ticket.status == "OPEN").order_by(Ticket.created_at.asc())).all()
        )

    def list_active_refresh_sessions(self) -> list[tuple[RefreshToken, User]]:
        now = utc_now()
        stmt = (
            select(RefreshToken, User)
            .join(User, User.id == RefreshToken.user_id)
            .where(RefreshToken.revoked_at.is_(None), RefreshToken.expires_at > now)
            .order_by(RefreshToken.created_at.desc())
        )
        return list(self.db.execute(stmt).all())

    def count_suppressed_maintenance_alerts(self, site_scope: str, requested_site: Optional[str] = None) -> int:
        stmt = select(func.count(Alert.id)).where(Alert.suppressed_reason.is_not(None))
        stmt = _apply_site_filter(stmt, Alert, site_scope, requested_site)
        return int(self.db.scalar(stmt) or 0)

    def get_latest_ledger_entry(self) -> Optional[DecisionLedgerEntry]:
        return self.db.scalar(select(DecisionLedgerEntry).order_by(DecisionLedgerEntry.id.desc()))

    def list_ledger_ordered_asc(self) -> list[DecisionLedgerEntry]:
        return list(self.db.scalars(select(DecisionLedgerEntry).order_by(DecisionLedgerEntry.id.asc())).all())

    def list_ledger_entries(
        self,
        site_scope: str,
        requested_site: Optional[str] = None,
    ) -> list[DecisionLedgerEntry]:
        stmt = select(DecisionLedgerEntry).order_by(DecisionLedgerEntry.id.desc())
        stmt = _apply_site_filter(stmt, DecisionLedgerEntry, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def find_latest_ledger_recall(
        self,
        site_code: str,
        rule_id: str,
        host: str,
    ) -> Optional[DecisionLedgerEntry]:
        return self.db.scalar(
            select(DecisionLedgerEntry)
            .where(
                DecisionLedgerEntry.site_code == site_code,
                (DecisionLedgerEntry.rule_id == rule_id) | (DecisionLedgerEntry.host == host),
            )
            .order_by(DecisionLedgerEntry.id.desc())
        )

    # --- v4.0 Synthetic Monitors ---
    def list_monitors(self, site_scope: str, requested_site: Optional[str] = None) -> list[SyntheticMonitor]:
        stmt = select(SyntheticMonitor).order_by(SyntheticMonitor.id.asc())
        stmt = _apply_site_filter(stmt, SyntheticMonitor, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def list_enabled_monitors(self, site_scope: str, requested_site: Optional[str] = None) -> list[SyntheticMonitor]:
        stmt = select(SyntheticMonitor).where(SyntheticMonitor.is_enabled.is_(True)).order_by(SyntheticMonitor.id.asc())
        stmt = _apply_site_filter(stmt, SyntheticMonitor, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_monitor_by_id(self, monitor_id: int) -> Optional[SyntheticMonitor]:
        return self.db.get(SyntheticMonitor, monitor_id)

    # --- v4.0 Vulnerability Management ---
    def list_vulnerabilities(
        self,
        site_scope: str,
        requested_site: Optional[str] = None,
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ) -> list[VulnerabilityFinding]:
        stmt = select(VulnerabilityFinding).order_by(VulnerabilityFinding.cvss_score.desc(), VulnerabilityFinding.id.desc())
        stmt = _apply_site_filter(stmt, VulnerabilityFinding, site_scope, requested_site)
        if severity and severity != "ALL":
            stmt = stmt.where(VulnerabilityFinding.severity == severity)
        if status and status != "ALL":
            stmt = stmt.where(VulnerabilityFinding.status == status)
        return list(self.db.scalars(stmt).all())

    def get_vulnerability_by_id(self, vuln_id: int) -> Optional[VulnerabilityFinding]:
        return self.db.get(VulnerabilityFinding, vuln_id)

    def find_open_vulnerability(self, site_code: str, asset_host: str, cve_id: str) -> Optional[VulnerabilityFinding]:
        return self.db.scalar(
            select(VulnerabilityFinding).where(
                VulnerabilityFinding.site_code == site_code,
                VulnerabilityFinding.asset_host == asset_host,
                VulnerabilityFinding.cve_id == cve_id,
                VulnerabilityFinding.status != "VERIFIED_CLOSED",
            )
        )

    def list_overdue_vulnerabilities(self, now: datetime) -> list[VulnerabilityFinding]:
        return list(
            self.db.scalars(
                select(VulnerabilityFinding).where(
                    VulnerabilityFinding.status.in_(["OPEN", "IN_REMEDIATION"]),
                    VulnerabilityFinding.sla_breached.is_(False),
                    VulnerabilityFinding.sla_due_at < now,
                )
            ).all()
        )

    # --- v4.0 ISO 9001 CAPA Tracker ---
    def list_capa_actions(self, site_scope: str, requested_site: Optional[str] = None) -> list[CapaAction]:
        stmt = select(CapaAction).order_by(CapaAction.due_date.asc(), CapaAction.id.desc())
        stmt = _apply_site_filter(stmt, CapaAction, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_capa_by_id(self, capa_id: int) -> Optional[CapaAction]:
        return self.db.get(CapaAction, capa_id)

    def list_overdue_capa(self, now: datetime) -> list[CapaAction]:
        return list(
            self.db.scalars(
                select(CapaAction).where(
                    CapaAction.status.in_(["OPEN", "IN_PROGRESS"]),
                    CapaAction.due_date < now,
                )
            ).all()
        )

    # --- v4.0 24/7 Shift Escalation Roster ---
    def list_roster_entries(self, site_scope: str, requested_site: Optional[str] = None) -> list[ShiftRosterEntry]:
        stmt = select(ShiftRosterEntry).where(ShiftRosterEntry.is_active.is_(True)).order_by(
            ShiftRosterEntry.site_code.asc(), ShiftRosterEntry.id.asc()
        )
        stmt = _apply_site_filter(stmt, ShiftRosterEntry, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def find_roster_by_site_shift(self, site_code: str, shift_name: str) -> Optional[ShiftRosterEntry]:
        return self.db.scalar(
            select(ShiftRosterEntry).where(
                ShiftRosterEntry.site_code == site_code,
                ShiftRosterEntry.shift_name == shift_name,
            )
        )

    # --- v5.0 ITIL Change Management ---
    def next_change_code(self) -> str:
        year = utc_now().year
        max_id = int(self.db.scalar(select(func.coalesce(func.max(ChangeRecord.id), 0))) or 0)
        return f"CHG-{year}-{max_id + 1:04d}"

    def list_changes(self, site_scope: str, requested_site: Optional[str] = None) -> list[ChangeRecord]:
        stmt = select(ChangeRecord).order_by(ChangeRecord.id.desc())
        stmt = _apply_site_filter(stmt, ChangeRecord, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_change_by_id(self, change_id: int) -> Optional[ChangeRecord]:
        return self.db.get(ChangeRecord, change_id)

    def find_recent_deployed_change(
        self,
        site_code: str,
        host: str,
        client_vlan: str,
        window_minutes: int,
    ) -> Optional[ChangeRecord]:
        cutoff = utc_now() - timedelta(minutes=window_minutes)
        return self.db.scalar(
            select(ChangeRecord)
            .where(
                ChangeRecord.site_code == site_code,
                ChangeRecord.status == "DEPLOYED",
                ChangeRecord.deployed_at.is_not(None),
                ChangeRecord.deployed_at >= cutoff,
                (ChangeRecord.target_host == host)
                | (ChangeRecord.client_vlan == client_vlan)
                | (ChangeRecord.target_host == "*"),
            )
            .order_by(ChangeRecord.deployed_at.desc())
        )

    # --- v5.0 Shadow IT Discovery ---
    def upsert_shadow_asset(
        self,
        hostname: str,
        ip_address: str,
        site_code: str,
        detected_from_tool: str,
    ) -> tuple[ShadowAssetFinding, bool]:
        existing = self.db.scalar(
            select(ShadowAssetFinding).where(
                ShadowAssetFinding.site_code == site_code,
                ShadowAssetFinding.hostname == hostname,
                ShadowAssetFinding.status == "UNMANAGED",
            )
        )
        now = utc_now()
        if existing:
            existing.detection_count += 1
            existing.last_seen_at = now
            if ip_address and ip_address != "unknown":
                existing.ip_address = ip_address
            return existing, False

        finding = ShadowAssetFinding(
            hostname=hostname,
            ip_address=ip_address or "unknown",
            site_code=site_code,
            detected_from_tool=detected_from_tool,
            detection_count=1,
            status="UNMANAGED",
            first_seen_at=now,
            last_seen_at=now,
        )
        self.db.add(finding)
        self.db.flush()
        return finding, True

    def list_shadow_assets(self, site_scope: str, requested_site: Optional[str] = None) -> list[ShadowAssetFinding]:
        stmt = select(ShadowAssetFinding).order_by(ShadowAssetFinding.last_seen_at.desc(), ShadowAssetFinding.id.desc())
        stmt = _apply_site_filter(stmt, ShadowAssetFinding, site_scope, requested_site)
        return list(self.db.scalars(stmt).all())

    def get_shadow_asset_by_id(self, shadow_id: int) -> Optional[ShadowAssetFinding]:
        return self.db.get(ShadowAssetFinding, shadow_id)

    # --- v5.0 Scoped Service API Keys ---
    def list_api_keys(self) -> list[ServiceApiKey]:
        return list(self.db.scalars(select(ServiceApiKey).order_by(ServiceApiKey.id.desc())).all())

    def get_api_key_by_id(self, key_id: int) -> Optional[ServiceApiKey]:
        return self.db.get(ServiceApiKey, key_id)

    def get_api_key_by_hash(self, key_hash: str) -> Optional[ServiceApiKey]:
        return self.db.scalar(select(ServiceApiKey).where(ServiceApiKey.key_hash == key_hash))

    # --- v6.0 Universal Connector Hub ---
    def list_connectors(
        self,
        site_scope: str,
        category: Optional[str] = None,
        requested_site: Optional[str] = None,
    ) -> list[ConnectorEndpoint]:
        stmt = select(ConnectorEndpoint).order_by(ConnectorEndpoint.id.desc())
        if site_scope != "ALL":
            stmt = stmt.where(ConnectorEndpoint.site_code.in_([site_scope, "ALL"]))
        elif requested_site and requested_site != "ALL":
            stmt = stmt.where(ConnectorEndpoint.site_code.in_([requested_site, "ALL"]))
        if category:
            stmt = stmt.where(ConnectorEndpoint.category == category)
        return list(self.db.scalars(stmt).all())

    def get_connector_by_id(self, connector_id: int) -> Optional[ConnectorEndpoint]:
        return self.db.get(ConnectorEndpoint, connector_id)

    def get_connector_by_slug(self, slug: str) -> Optional[ConnectorEndpoint]:
        return self.db.scalar(select(ConnectorEndpoint).where(ConnectorEndpoint.slug == slug))

    def find_active_outbound_connector(
        self, vendor_driver: str, site_code: str
    ) -> Optional[ConnectorEndpoint]:
        stmt = (
            select(ConnectorEndpoint)
            .where(
                ConnectorEndpoint.vendor_driver == vendor_driver,
                ConnectorEndpoint.is_enabled.is_(True),
                ConnectorEndpoint.direction.in_(["OUTBOUND", "BIDIRECTIONAL"]),
                ConnectorEndpoint.site_code.in_([site_code, "ALL"]),
            )
            .order_by(ConnectorEndpoint.site_code.desc(), ConnectorEndpoint.id.desc())
        )
        return self.db.scalar(stmt)

    # --- v7.0 Escalation Policies & Active Sessions ---
    def list_escalation_policies(self, site_scope: str = "ALL") -> list[EscalationPolicy]:
        stmt = select(EscalationPolicy).order_by(EscalationPolicy.severity.asc(), EscalationPolicy.id.asc())
        if site_scope != "ALL":
            stmt = stmt.where(EscalationPolicy.site_code.in_([site_scope, "ALL"]))
        return list(self.db.scalars(stmt).all())

    def get_escalation_policy_by_id(self, policy_id: int) -> Optional[EscalationPolicy]:
        return self.db.get(EscalationPolicy, policy_id)

    def find_matching_escalation_policy(self, site_code: str, severity: str) -> Optional[EscalationPolicy]:
        policies = list(
            self.db.scalars(
                select(EscalationPolicy).where(
                    EscalationPolicy.is_enabled.is_(True),
                    EscalationPolicy.severity == severity,
                    EscalationPolicy.site_code.in_([site_code, "ALL"]),
                )
            ).all()
        )
        exact = [p for p in policies if p.site_code == site_code]
        return exact[0] if exact else (policies[0] if policies else None)

    def list_open_tickets(self) -> list[Ticket]:
        return list(
            self.db.scalars(select(Ticket).where(Ticket.status == "OPEN").order_by(Ticket.created_at.asc())).all()
        )

    def list_active_refresh_sessions(self) -> list[tuple[RefreshToken, User]]:
        now = utc_now()
        stmt = (
            select(RefreshToken, User)
            .join(User, User.id == RefreshToken.user_id)
            .where(RefreshToken.revoked_at.is_(None), RefreshToken.expires_at > now)
            .order_by(RefreshToken.created_at.desc())
        )
        return list(self.db.execute(stmt).all())
