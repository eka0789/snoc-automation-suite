"""Relational ORM models for SNOC-Flow."""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


def utc_now() -> datetime:
    """Return timezone-naive UTC datetime compatible across SQLite/Postgres."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    """Authenticated operational user with role and site scope."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)  # L1_OPERATOR | SUPERVISOR | MANAGER
    site_code: Mapped[str] = mapped_column(String(32), nullable=False)  # SEMARANG | HQ_JAKARTA | ALL
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class TicketCounter(Base):
    """Atomic yearly sequence table preventing concurrent ticket_code race collisions."""

    __tablename__ = "ticket_counters"

    year: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class RefreshToken(Base):
    """Hashed refresh token record enabling rotation and reuse detection."""

    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class Asset(Base):
    """CMDB asset inventory used for enrichment, drift tracking, and agent health."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    client_vlan: Mapped[str] = mapped_column(String(64), nullable=False)
    asset_owner: Mapped[str] = mapped_column(String(120), nullable=False)
    criticality: Mapped[str] = mapped_column(String(16), nullable=False)  # CRITICAL | HIGH | MEDIUM
    agent_status: Mapped[str] = mapped_column(String(24), default="ONLINE", nullable=False)  # ONLINE | OFFLINE
    last_heartbeat_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    drift_status: Mapped[str] = mapped_column(String(24), default="COMPLIANT", nullable=False)  # COMPLIANT | DRIFT_DETECTED
    backup_last_restore_ok: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class Ticket(Base):
    """Unified SNOC / GLPI auto-enriched incident ticket."""

    __tablename__ = "tickets"
    __table_args__ = (
        Index("ix_tickets_site_status", "site_code", "status"),
        Index("ix_tickets_dedup_status", "dedup_key", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False)
    client_vlan: Mapped[str] = mapped_column(String(64), nullable=False)
    host: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)  # NOC | SOC | SNOC_CORRELATED
    severity: Mapped[str] = mapped_column(String(8), nullable=False)  # P1 | P2 | P3 | P4
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)  # OPEN | ACKNOWLEDGED | MITIGATED | RESOLVED
    dedup_key: Mapped[str] = mapped_column(String(128), nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    asset_owner: Mapped[str] = mapped_column(String(120), nullable=False)
    runbook_ref: Mapped[str] = mapped_column(String(120), nullable=False)
    sla_minutes: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    sla_breached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    escalation_level: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    triage_disposition: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False)  # PENDING | TRUE_POSITIVE | BENIGN_POSITIVE | FALSE_POSITIVE
    tuning_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    war_room_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    correlation_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    enrichment_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    alerts: Mapped[list["Alert"]] = relationship(back_populates="ticket", cascade="all, delete-orphan")


class Alert(Base):
    """Normalized NOC/SOC telemetry alert before and after deduplication."""

    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_site_host_created", "site_code", "host", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    external_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_type: Mapped[str] = mapped_column(String(16), nullable=False)  # NOC | SOC
    source_tool: Mapped[str] = mapped_column(String(48), nullable=False)  # Zabbix | Wazuh | FortiGate | Ansible
    site_code: Mapped[str] = mapped_column(String(32), nullable=False)
    host: Mapped[str] = mapped_column(String(100), nullable=False)
    src_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_level: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    raw_summary: Mapped[str] = mapped_column(Text, nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    ticket_id: Mapped[Optional[int]] = mapped_column(ForeignKey("tickets.id", ondelete="SET NULL"), nullable=True, index=True)
    is_duplicate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suppressed_reason: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)

    ticket: Mapped[Optional[Ticket]] = relationship(back_populates="alerts")


class AllowlistEntry(Base):
    """Protected IP/Host/Account entities guarded against accidental auto-blocking."""

    __tablename__ = "allowlist_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entry_type: Mapped[str] = mapped_column(String(16), nullable=False)  # IP | HOST | ACCOUNT
    value: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class GuardrailAction(Base):
    """High-risk containment proposal governed by human-in-the-loop guardrails."""

    __tablename__ = "guardrail_actions"
    __table_args__ = (Index("ix_guardrails_site_status", "site_code", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False)
    action_type: Mapped[str] = mapped_column(String(48), nullable=False)  # BLOCK_IP_FORTIGATE | ISOLATE_HOST_EDR | DISABLE_AD_ACCOUNT
    target: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    ttl_hours: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    requested_by: Mapped[str] = mapped_column(String(120), nullable=False)
    decided_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    decision_note: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)


class ShiftHandover(Base):
    """Five-point written shift handover log with receiver confirmation."""

    __tablename__ = "shift_handovers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    shift_from: Mapped[str] = mapped_column(String(32), nullable=False)
    shift_to: Mapped[str] = mapped_column(String(32), nullable=False)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    active_incidents_summary: Mapped[str] = mapped_column(Text, nullable=False)
    sla_risk_summary: Mapped[str] = mapped_column(Text, nullable=False)
    scheduled_changes: Mapped[str] = mapped_column(Text, nullable=False)
    watchlist_hosts: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING_CONFIRMATION", nullable=False)
    confirmed_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    confirmed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class AuditLog(Base):
    """Immutable compliance audit trail for auth, ticket, guardrail, and ops actions."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_site_created", "site_code", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_email: Mapped[str] = mapped_column(String(120), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(48), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)  # SUCCESS | DENIED | BLOCKED
    details_json: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    entry_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class DeadLetterEvent(Base):
    """Failed external dispatch captured for bounded retry / manual replay."""

    __tablename__ = "dead_letter_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_system: Mapped[str] = mapped_column(String(48), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    error_message: Mapped[str] = mapped_column(String(255), nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False)  # PENDING | REPLAYED | DISCARDED
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    replayed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class NotificationLog(Base):
    """Outbound ChatOps (Teams/Slack) P1, SLA breach, and guardrail alert log."""

    __tablename__ = "notification_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(48), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    delivery_mode: Mapped[str] = mapped_column(String(16), nullable=False)  # DRY_RUN | LIVE
    status: Mapped[str] = mapped_column(String(24), nullable=False)  # DRY_RUN_LOGGED | SENT | FAILED_TO_DLQ
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class MaintenanceWindow(Base):
    """Scheduled maintenance / alert mute policy preventing false-positive noise during change windows."""

    __tablename__ = "maintenance_windows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_scope: Mapped[str] = mapped_column(String(100), nullable=False)  # hostname, VLAN, or '*'
    reason: Mapped[str] = mapped_column(String(200), nullable=False)
    starts_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    ends_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class DecisionLedgerEntry(Base):
    """Append-only, hash-chained RCA & Resolution Knowledge Ledger for institutional memory."""

    __tablename__ = "decision_ledger_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True)
    ticket_code: Mapped[str] = mapped_column(String(32), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    host: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    root_cause_5whys: Mapped[str] = mapped_column(Text, nullable=False)
    resolution_action: Mapped[str] = mapped_column(Text, nullable=False)
    preventive_capa: Mapped[str] = mapped_column(Text, nullable=False)
    recorded_by: Mapped[str] = mapped_column(String(120), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class SyntheticMonitor(Base):
    """Full-stack active health probe target (HTTP/API, TCP/DB, SSL cert, K8s Pod, Cloud)."""

    __tablename__ = "synthetic_monitors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(24), nullable=False)  # HTTP | TCP | SSL | K8S_POD | CLOUD_HEALTH
    target_endpoint: Mapped[str] = mapped_column(String(255), nullable=False)
    host: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    expected_status: Mapped[int] = mapped_column(Integer, default=200, nullable=False)
    timeout_ms: Mapped[int] = mapped_column(Integer, default=3000, nullable=False)
    ssl_min_days: Mapped[int] = mapped_column(Integer, default=14, nullable=False)
    last_status: Mapped[str] = mapped_column(String(24), default="HEALTHY", nullable=False)  # HEALTHY | DEGRADED | DOWN | UNKNOWN
    last_latency_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ssl_days_remaining: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class VulnerabilityFinding(Base):
    """CVE & DevSecOps security finding tracked with SLA patching deadlines."""

    __tablename__ = "vulnerability_findings"
    __table_args__ = (Index("ix_vuln_site_status", "site_code", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    asset_host: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    scanner_source: Mapped[str] = mapped_column(String(32), nullable=False)  # TRIVY | WAZUH_VM | OPENVAS | CHECKOV_IAC | GITLEAKS | CLOUD_CSPM
    target_layer: Mapped[str] = mapped_column(String(32), nullable=False)  # CONTAINER | OS_ENDPOINT | APPLICATION | IAC_CLOUD | NETWORK
    package_or_resource: Mapped[str] = mapped_column(String(160), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # CRITICAL | HIGH | MEDIUM | LOW
    cvss_score: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)  # OPEN | IN_REMEDIATION | RISK_ACCEPTED | VERIFIED_CLOSED
    sla_due_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    sla_breached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    owner_team: Mapped[str] = mapped_column(String(120), nullable=False)
    remediation_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    risk_approved_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class CapaAction(Base):
    """ISO 9001 / ISO 27001 Corrective & Preventive Action (CAPA) tracker with due dates."""

    __tablename__ = "capa_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    ledger_entry_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("decision_ledger_entries.id", ondelete="SET NULL"),
        nullable=True,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    owner_team: Mapped[str] = mapped_column(String(120), nullable=False)
    pic_email: Mapped[str] = mapped_column(String(120), nullable=False)
    due_date: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)  # OPEN | IN_PROGRESS | OVERDUE | CLOSED
    verification_evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class ShiftRosterEntry(Base):
    """24/7 SNOC on-call & escalation roster per site and shift."""

    __tablename__ = "shift_roster_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    shift_name: Mapped[str] = mapped_column(String(16), nullable=False)  # PAGI | SIANG | MALAM
    l1_lead: Mapped[str] = mapped_column(String(120), nullable=False)
    l2_specialist: Mapped[str] = mapped_column(String(120), nullable=False)
    supervisor_oncall: Mapped[str] = mapped_column(String(120), nullable=False)
    escalation_channel: Mapped[str] = mapped_column(String(120), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)


class ChangeRecord(Base):
    """ITIL Change / Deployment log enabling Change-Aware Incident Root Cause Correlation."""

    __tablename__ = "change_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    change_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    change_type: Mapped[str] = mapped_column(String(32), nullable=False)  # APP_DEPLOY | NETWORK_CONFIG | DB_MIGRATION | SECURITY_PATCH | INFRA_IAC
    target_host: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    client_vlan: Mapped[str] = mapped_column(String(64), default="ALL", nullable=False)
    commit_or_ref: Mapped[str] = mapped_column(String(120), nullable=False)
    rollback_plan: Mapped[str] = mapped_column(Text, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), default="MEDIUM", nullable=False)  # LOW | MEDIUM | HIGH
    status: Mapped[str] = mapped_column(String(24), default="PLANNED", nullable=False)  # PLANNED | APPROVED | DEPLOYED | ROLLED_BACK | FAILED
    requested_by: Mapped[str] = mapped_column(String(120), nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    deployed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class ShadowAssetFinding(Base):
    """Detected host/IP generating telemetry without a registered CMDB entry or agent."""

    __tablename__ = "shadow_asset_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    detected_from_tool: Mapped[str] = mapped_column(String(48), nullable=False)
    detection_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="UNMANAGED", nullable=False)  # UNMANAGED | ONBOARDED_TO_CMDB | FALSE_POSITIVE
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    resolved_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)


class ServiceApiKey(Base):
    """Scoped, expiring machine-to-machine API key (only SHA-256 hash stored)."""

    __tablename__ = "service_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scopes: Mapped[str] = mapped_column(String(255), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), default="ALL", nullable=False)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class ConnectorEndpoint(Base):
    """Registered external integration endpoint (Network, Cloud, EDR, ChatOps, Custom Webhook) with encrypted secret."""

    __tablename__ = "connector_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)  # NETWORK_DEVICE | CLOUD_PROVIDER | SECURITY_EDR | ITSM_CHATOPS | CUSTOM_WEBHOOK
    vendor_driver: Mapped[str] = mapped_column(String(48), nullable=False)  # FORTIGATE | MIKROTIK_REST | CLOUDFLARE_WAF | AWS_CLOUD | AZURE_CLOUD | GCP_CLOUD | TELEGRAM | GLPI | GENERIC_WEBHOOK | SYSLOG_SNMP
    direction: Mapped[str] = mapped_column(String(16), nullable=False)  # INBOUND | OUTBOUND | BIDIRECTIONAL
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # SEMARANG | HQ_JAKARTA | ALL
    endpoint_url: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    auth_type: Mapped[str] = mapped_column(String(24), default="NONE", nullable=False)  # NONE | BEARER | API_KEY | BASIC | HMAC
    secret_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    mapping_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_health_status: Mapped[str] = mapped_column(String(24), default="UNCHECKED", nullable=False)  # UNCHECKED | HEALTHY | DRY_RUN_OK | ERROR
    last_health_message: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)


class EscalationPolicy(Base):
    """Time-based tiered escalation rule (L1 -> L2 -> Supervisor -> Manager) per site and severity."""

    __tablename__ = "escalation_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), default="ALL", nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(8), nullable=False)  # P1 | P2 | P3 | P4
    tier1_minutes: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    tier2_minutes: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    tier3_minutes: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    notify_channels: Mapped[str] = mapped_column(String(120), default="TEAMS,TELEGRAM", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(120), default="system@transcosmos.local", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)


class PublicAssetMonitor(Base):
    """Public-facing website/DNS asset baseline monitor for defacement, security header, and DNS drift."""

    __tablename__ = "public_asset_monitors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    url: Mapped[str] = mapped_column(String(255), nullable=False)
    domain: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    baseline_body_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    baseline_headers_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    baseline_dns_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    last_status: Mapped[str] = mapped_column(String(24), default="BASELINE_OK", nullable=False)  # BASELINE_OK | DRIFT_DETECTED | UNREACHABLE
    last_diff_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class EscalationContact(Base):
    """Ordered escalation call-tree directory per site (Primary -> Secondary -> Executive)."""

    __tablename__ = "escalation_contacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_code: Mapped[str] = mapped_column(String(32), default="ALL", nullable=False, index=True)
    priority_order: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    role_title: Mapped[str] = mapped_column(String(120), nullable=False)
    phone: Mapped[str] = mapped_column(String(48), nullable=False)
    email: Mapped[str] = mapped_column(String(120), nullable=False)
    notify_method: Mapped[str] = mapped_column(String(32), default="PHONE_AND_EMAIL", nullable=False)  # PHONE_AND_EMAIL | EMAIL_AND_TICKET | TELEGRAM_AND_EMAIL
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)


class SecurityServiceRequest(Base):
    """Customer/internal security tuning & rule creation request queue with Barracuda-style SLAs."""

    __tablename__ = "security_service_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    site_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    request_type: Mapped[str] = mapped_column(String(32), nullable=False)  # RULE_CREATION | ENDPOINT_TUNING | SIEM_TUNING | WAF_TUNING | THREAT_INVESTIGATION | GENERAL_INQUIRY
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    requester_email: Mapped[str] = mapped_column(String(120), nullable=False)
    assigned_to: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)  # OPEN | IN_PROGRESS | COMPLETED | REJECTED
    first_response_sla_hours: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    completion_sla_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    first_responded_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
