"""Strict Pydantic v2 request and response schemas (extra='forbid' on all inputs)."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class StrictInModel(BaseModel):
    """Base schema rejecting unknown fields to stop mass-assignment attacks."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(StrictInModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=6, max_length=128)
    totp_code: Optional[str] = Field(default=None, min_length=6, max_length=8)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    site_code: str
    is_active: bool = True
    mfa_enabled: bool = False


class ChangePasswordIn(StrictInModel):
    current_password: str = Field(..., min_length=6, max_length=128)
    new_password: str = Field(..., min_length=10, max_length=128)


class MfaConfirmIn(StrictInModel):
    totp_code: str = Field(..., min_length=6, max_length=8)


class MfaDisableIn(StrictInModel):
    current_password: str = Field(..., min_length=6, max_length=128)


class UserCreateIn(StrictInModel):
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=10, max_length=128)
    role: Literal["L1_OPERATOR", "SUPERVISOR", "MANAGER"]
    site_code: Literal["SEMARANG", "HQ_JAKARTA", "ALL"]


class UserUpdateIn(StrictInModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    role: Optional[Literal["L1_OPERATOR", "SUPERVISOR", "MANAGER"]] = None
    site_code: Optional[Literal["SEMARANG", "HQ_JAKARTA", "ALL"]] = None
    is_active: Optional[bool] = None


class WebhookAlertIn(StrictInModel):
    external_id: str = Field(..., min_length=2, max_length=64)
    source_type: Literal["NOC", "SOC"]
    source_tool: str = Field(..., min_length=2, max_length=48)
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    host: str = Field(..., min_length=2, max_length=100)
    src_ip: Optional[str] = Field(default=None, max_length=64)
    rule_id: str = Field(..., min_length=2, max_length=64)
    rule_level: int = Field(..., ge=1, le=15)
    title: str = Field(..., min_length=3, max_length=200)
    raw_summary: str = Field(..., min_length=3, max_length=2000)


class TicketStatusUpdateIn(StrictInModel):
    status: Literal["ACKNOWLEDGED", "MITIGATED", "RESOLVED"]


class GuardrailRequestIn(StrictInModel):
    ticket_id: int = Field(..., ge=1)
    action_type: Literal[
        "BLOCK_IP_FORTIGATE",
        "BLOCK_IP_MIKROTIK",
        "BLOCK_IP_CLOUDFLARE_WAF",
        "ISOLATE_CLOUD_INSTANCE",
        "ISOLATE_HOST_EDR",
        "DISABLE_AD_ACCOUNT",
    ]
    target: str = Field(..., min_length=2, max_length=100)
    reason: str = Field(..., min_length=5, max_length=255)
    ttl_hours: int = Field(default=4, ge=1, le=24)


class GuardrailDecisionIn(StrictInModel):
    decision: Literal["APPROVE", "REJECT", "ROLLBACK"]
    note: str = Field(..., min_length=3, max_length=255)


class HandoverCreateIn(StrictInModel):
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    shift_from: Literal["PAGI", "SIANG", "MALAM"]
    shift_to: Literal["PAGI", "SIANG", "MALAM"]
    active_incidents_summary: str = Field(..., min_length=3, max_length=1000)
    sla_risk_summary: str = Field(..., min_length=3, max_length=1000)
    scheduled_changes: str = Field(..., min_length=2, max_length=1000)
    watchlist_hosts: str = Field(..., min_length=2, max_length=1000)


class HandoverConfirmIn(StrictInModel):
    note: Optional[str] = Field(default=None, max_length=255)


class AllowlistCreateIn(StrictInModel):
    entry_type: Literal["IP", "HOST", "ACCOUNT"]
    value: str = Field(..., min_length=2, max_length=100)
    description: str = Field(..., min_length=5, max_length=200)


class CustomAlertSimIn(StrictInModel):
    source_type: Literal["NOC", "SOC"]
    source_tool: str = Field(..., min_length=2, max_length=48)
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    host: str = Field(..., min_length=2, max_length=100)
    src_ip: Optional[str] = Field(default=None, max_length=64)
    rule_id: str = Field(..., min_length=2, max_length=64)
    rule_level: int = Field(..., ge=1, le=15)
    title: str = Field(..., min_length=3, max_length=200)
    raw_summary: str = Field(..., min_length=3, max_length=2000)


class MaintenanceCreateIn(StrictInModel):
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    target_scope: str = Field(..., min_length=1, max_length=100)  # hostname, VLAN, or '*'
    reason: str = Field(..., min_length=5, max_length=200)
    duration_minutes: int = Field(default=60, ge=5, le=1440)


class DecisionLedgerCreateIn(StrictInModel):
    ticket_id: int = Field(..., ge=1)
    root_cause_5whys: str = Field(..., min_length=5, max_length=1000)
    resolution_action: str = Field(..., min_length=5, max_length=1000)
    preventive_capa: str = Field(..., min_length=5, max_length=1000)


class TicketOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_code: str
    site_code: str
    client_vlan: str
    host: str
    title: str
    category: str
    severity: str
    status: str
    dedup_key: str
    event_count: int
    asset_owner: str
    runbook_ref: str
    sla_minutes: int
    sla_breached: bool
    escalation_level: int = 0
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    triage_disposition: str = "PENDING"
    tuning_note: Optional[str] = None
    war_room_url: Optional[str] = None
    correlation_summary: Optional[str]
    enrichment_json: Optional[str]
    acknowledged_by: Optional[str]
    acknowledged_at: Optional[datetime]
    resolved_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime


class GuardrailActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_id: int
    site_code: str
    action_type: str
    target: str
    reason: str
    ttl_hours: int
    status: str
    requested_by: str
    decided_by: Optional[str]
    decision_note: Optional[str]
    expires_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime


class AllowlistEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    entry_type: str
    value: str
    description: str


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    ip_address: str
    site_code: str
    client_vlan: str
    asset_owner: str
    criticality: str
    agent_status: str
    last_heartbeat_at: datetime
    drift_status: str
    backup_last_restore_ok: bool


class HandoverOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    site_code: str
    shift_from: str
    shift_to: str
    created_by: str
    active_incidents_summary: str
    sla_risk_summary: str
    scheduled_changes: str
    watchlist_hosts: str
    status: str
    confirmed_by: Optional[str]
    confirmed_at: Optional[datetime]
    created_at: datetime


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    request_id: str
    actor_email: str
    actor_role: str
    site_code: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    details_json: str
    prev_hash: Optional[str] = None
    entry_hash: Optional[str] = None
    created_at: datetime


class DeadLetterOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    site_code: str
    target_system: str
    payload_json: str
    error_message: str
    retry_count: int
    status: str
    created_at: datetime
    replayed_at: Optional[datetime]


class NotificationLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    site_code: str
    channel: str
    severity: str
    title: str
    summary: str
    delivery_mode: str
    status: str
    created_at: datetime


class MaintenanceWindowOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    site_code: str
    target_scope: str
    reason: str
    starts_at: datetime
    ends_at: datetime
    is_active: bool
    created_by: str
    created_at: datetime


class DecisionLedgerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_id: int
    ticket_code: str
    site_code: str
    rule_id: str
    host: str
    category: str
    root_cause_5whys: str
    resolution_action: str
    preventive_capa: str
    recorded_by: str
    prev_hash: str
    entry_hash: str
    created_at: datetime


class MonitorCreateIn(StrictInModel):
    name: str = Field(..., min_length=3, max_length=120)
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    target_type: Literal["HTTP", "TCP", "SSL", "DNS", "ICMP_PING", "K8S_POD", "CLOUD_HEALTH"]
    target_endpoint: str = Field(..., min_length=3, max_length=255)
    host: str = Field(..., min_length=2, max_length=100)
    expected_status: int = Field(default=200, ge=100, le=599)
    timeout_ms: int = Field(default=3000, ge=200, le=15000)
    ssl_min_days: int = Field(default=14, ge=1, le=90)


class MonitorToggleIn(StrictInModel):
    is_enabled: Optional[bool] = None
    last_status: Optional[Literal["HEALTHY", "DEGRADED", "DOWN", "UNKNOWN"]] = None
    ssl_days_remaining: Optional[int] = Field(default=None, ge=0, le=3650)
    last_error: Optional[str] = Field(default=None, max_length=255)


class MonitorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    site_code: str
    target_type: str
    target_endpoint: str
    host: str
    expected_status: int
    timeout_ms: int
    ssl_min_days: int
    last_status: str
    last_latency_ms: Optional[int]
    ssl_days_remaining: Optional[int]
    last_error: Optional[str]
    last_checked_at: Optional[datetime]
    is_enabled: bool
    created_by: str
    created_at: datetime


class VulnerabilityIn(StrictInModel):
    cve_id: str = Field(..., min_length=4, max_length=64)
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    asset_host: str = Field(..., min_length=2, max_length=100)
    scanner_source: Literal["TRIVY", "WAZUH_VM", "OPENVAS", "CHECKOV_IAC", "GITLEAKS", "CLOUD_CSPM"]
    target_layer: Literal["CONTAINER", "OS_ENDPOINT", "APPLICATION", "IAC_CLOUD", "NETWORK"]
    package_or_resource: str = Field(..., min_length=2, max_length=160)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    owner_team: str = Field(default="Security & Platform Ops", min_length=2, max_length=120)
    remediation_note: Optional[str] = Field(default=None, max_length=1000)


class VulnerabilityUpdateIn(StrictInModel):
    status: Literal["OPEN", "IN_REMEDIATION", "RISK_ACCEPTED", "VERIFIED_CLOSED"]
    remediation_note: Optional[str] = Field(default=None, max_length=1000)


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    cve_id: str
    site_code: str
    asset_host: str
    scanner_source: str
    target_layer: str
    package_or_resource: str
    severity: str
    cvss_score: float
    status: str
    sla_due_at: datetime
    sla_breached: bool
    owner_team: str
    remediation_note: Optional[str]
    risk_approved_by: Optional[str]
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime]


class CapaCreateIn(StrictInModel):
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    ledger_entry_id: Optional[int] = Field(default=None, ge=1)
    title: str = Field(..., min_length=5, max_length=200)
    owner_team: str = Field(..., min_length=2, max_length=120)
    pic_email: str = Field(..., min_length=5, max_length=120)
    due_days: int = Field(default=14, ge=1, le=180)


class CapaUpdateIn(StrictInModel):
    status: Literal["OPEN", "IN_PROGRESS", "OVERDUE", "CLOSED"]
    verification_evidence: Optional[str] = Field(default=None, max_length=1000)


class CapaOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    site_code: str
    ledger_entry_id: Optional[int]
    title: str
    owner_team: str
    pic_email: str
    due_date: datetime
    status: str
    verification_evidence: Optional[str]
    created_by: str
    created_at: datetime
    closed_at: Optional[datetime]


class RosterUpsertIn(StrictInModel):
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    shift_name: Literal["PAGI", "SIANG", "MALAM"]
    l1_lead: str = Field(..., min_length=2, max_length=120)
    l2_specialist: str = Field(..., min_length=2, max_length=120)
    supervisor_oncall: str = Field(..., min_length=2, max_length=120)
    escalation_channel: str = Field(default="#snoc-war-room", min_length=2, max_length=120)


class RosterOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    site_code: str
    shift_name: str
    l1_lead: str
    l2_specialist: str
    supervisor_oncall: str
    escalation_channel: str
    is_active: bool
    updated_at: datetime


class ChangeCreateIn(StrictInModel):
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    title: str = Field(..., min_length=4, max_length=200)
    change_type: Literal["APP_DEPLOY", "NETWORK_CONFIG", "DB_MIGRATION", "SECURITY_PATCH", "INFRA_IAC"]
    target_host: str = Field(..., min_length=1, max_length=100)
    client_vlan: str = Field(default="ALL", min_length=2, max_length=64)
    commit_or_ref: str = Field(..., min_length=2, max_length=120)
    rollback_plan: str = Field(..., min_length=5, max_length=1000)
    risk_level: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    deploy_immediately: bool = False


class ChangeUpdateIn(StrictInModel):
    status: Literal["PLANNED", "APPROVED", "DEPLOYED", "ROLLED_BACK", "FAILED"]


class ChangeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    change_code: str
    site_code: str
    title: str
    change_type: str
    target_host: str
    client_vlan: str
    commit_or_ref: str
    rollback_plan: str
    risk_level: str
    status: str
    requested_by: str
    approved_by: Optional[str]
    deployed_at: Optional[datetime]
    created_at: datetime


class CmdbSyncItemIn(StrictInModel):
    hostname: str = Field(..., min_length=2, max_length=100)
    ip_address: str = Field(..., min_length=3, max_length=64)
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    client_vlan: str = Field(..., min_length=2, max_length=64)
    asset_owner: str = Field(..., min_length=2, max_length=120)
    criticality: Literal["CRITICAL", "HIGH", "MEDIUM"] = "HIGH"


class CmdbSyncBatchIn(StrictInModel):
    source_tool: str = Field(default="Wazuh/Zabbix Discovery", min_length=2, max_length=48)
    assets: list[CmdbSyncItemIn] = Field(..., min_length=1, max_length=200)


class ShadowOnboardIn(StrictInModel):
    client_vlan: str = Field(default="VLAN-10-ClientA", min_length=2, max_length=64)
    asset_owner: str = Field(..., min_length=2, max_length=120)
    criticality: Literal["CRITICAL", "HIGH", "MEDIUM"] = "HIGH"


class ShadowAssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    ip_address: str
    site_code: str
    detected_from_tool: str
    detection_count: int
    status: str
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_by: Optional[str]


class ServiceApiKeyCreateIn(StrictInModel):
    name: str = Field(..., min_length=3, max_length=120)
    scopes: list[Literal["read:metrics", "record:change", "sync:cmdb", "ingest:alert"]] = Field(..., min_length=1)
    site_code: Literal["SEMARANG", "HQ_JAKARTA", "ALL"] = "ALL"
    expires_days: int = Field(default=90, ge=1, le=365)


class ServiceApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    key_prefix: str
    scopes: str
    site_code: str
    created_by: str
    expires_at: datetime
    last_used_at: Optional[datetime]
    revoked_at: Optional[datetime]
    created_at: datetime


class ConnectorCreateIn(StrictInModel):
    slug: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(..., min_length=3, max_length=120)
    category: Literal["NETWORK_DEVICE", "CLOUD_PROVIDER", "SECURITY_EDR", "ITSM_CHATOPS", "CUSTOM_WEBHOOK"]
    vendor_driver: Literal[
        "FORTIGATE",
        "MIKROTIK_REST",
        "CLOUDFLARE_WAF",
        "AWS_CLOUD",
        "AZURE_CLOUD",
        "GCP_CLOUD",
        "TELEGRAM",
        "GLPI",
        "GENERIC_WEBHOOK",
        "SYSLOG_SNMP",
    ]
    direction: Literal["INBOUND", "OUTBOUND", "BIDIRECTIONAL"] = "BIDIRECTIONAL"
    site_code: Literal["SEMARANG", "HQ_JAKARTA", "ALL"] = "SEMARANG"
    endpoint_url: str = Field(default="", max_length=255)
    auth_type: Literal["NONE", "BEARER", "API_KEY", "BASIC", "HMAC"] = "NONE"
    secret_value: Optional[str] = Field(default=None, max_length=512)
    mapping: dict[str, str] = Field(default_factory=dict)
    is_enabled: bool = True


class ConnectorUpdateIn(StrictInModel):
    name: Optional[str] = Field(default=None, min_length=3, max_length=120)
    endpoint_url: Optional[str] = Field(default=None, max_length=255)
    auth_type: Optional[Literal["NONE", "BEARER", "API_KEY", "BASIC", "HMAC"]] = None
    secret_value: Optional[str] = Field(default=None, max_length=512)
    mapping: Optional[dict[str, str]] = None
    is_enabled: Optional[bool] = None


class ConnectorOut(BaseModel):
    id: int
    slug: str
    name: str
    category: str
    vendor_driver: str
    direction: str
    site_code: str
    endpoint_url: str
    auth_type: str
    has_secret: bool
    mapping: dict[str, str]
    is_enabled: bool
    last_health_status: str
    last_health_message: Optional[str]
    last_tested_at: Optional[datetime]
    created_by: str
    created_at: datetime
    updated_at: datetime


class CloudCmdbItemIn(StrictInModel):
    resource_id: str = Field(..., min_length=2, max_length=100)
    name: Optional[str] = Field(default=None, max_length=100)
    private_ip: Optional[str] = Field(default=None, max_length=64)
    public_ip: Optional[str] = Field(default=None, max_length=64)
    site_code: Literal["SEMARANG", "HQ_JAKARTA"] = "SEMARANG"
    client_vlan: str = Field(default="CLOUD-VPC-PROD", min_length=2, max_length=64)
    owner: str = Field(default="Cloud Infrastructure Ops", min_length=2, max_length=120)
    criticality: Literal["CRITICAL", "HIGH", "MEDIUM"] = "HIGH"


class CloudCmdbSyncIn(StrictInModel):
    resources: list[CloudCmdbItemIn] = Field(..., min_length=1, max_length=200)


class ItsmSyncIn(StrictInModel):
    ticket_code: str = Field(..., min_length=4, max_length=32)
    external_system: Literal["GLPI", "JIRA", "SERVICENOW", "FRESHSERVICE"] = "JIRA"
    external_id: str = Field(..., min_length=2, max_length=64)
    external_status: Literal["OPEN", "IN_PROGRESS", "MITIGATED", "RESOLVED", "CLOSED", "DONE"]
    note: Optional[str] = Field(default=None, max_length=500)


class WorkflowUpdateIn(StrictInModel):
    raw_yaml: str = Field(..., min_length=15, max_length=32000)


class WorkflowDryRunIn(StrictInModel):
    alert: CustomAlertSimIn
    raw_yaml: Optional[str] = Field(default=None, max_length=32000)


class EscalationPolicyCreateIn(StrictInModel):
    name: str = Field(..., min_length=3, max_length=120)
    site_code: Literal["SEMARANG", "HQ_JAKARTA", "ALL"] = "ALL"
    severity: Literal["P1", "P2", "P3", "P4"] = "P1"
    tier1_minutes: int = Field(default=5, ge=1, le=240)
    tier2_minutes: int = Field(default=15, ge=2, le=480)
    tier3_minutes: int = Field(default=30, ge=3, le=1440)
    notify_channels: str = Field(default="TEAMS,TELEGRAM,EMAIL_SMTP", min_length=2, max_length=120)
    is_enabled: bool = True


class EscalationPolicyUpdateIn(StrictInModel):
    name: Optional[str] = Field(default=None, min_length=3, max_length=120)
    tier1_minutes: Optional[int] = Field(default=None, ge=1, le=240)
    tier2_minutes: Optional[int] = Field(default=None, ge=2, le=480)
    tier3_minutes: Optional[int] = Field(default=None, ge=3, le=1440)
    notify_channels: Optional[str] = Field(default=None, min_length=2, max_length=120)
    is_enabled: Optional[bool] = None


class EscalationPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    site_code: str
    severity: str
    tier1_minutes: int
    tier2_minutes: int
    tier3_minutes: int
    notify_channels: str
    is_enabled: bool
    updated_by: str
    created_at: datetime
    updated_at: datetime


class OidcExchangeIn(StrictInModel):
    id_token: str = Field(..., min_length=16, max_length=4096)


# --- v8.0 Full SOC Maturity Schemas ---
class TicketTriageUpdateIn(StrictInModel):
    triage_disposition: Literal["PENDING", "TRUE_POSITIVE", "BENIGN_POSITIVE", "FALSE_POSITIVE"]
    tuning_note: Optional[str] = Field(default=None, max_length=1000)
    war_room_url: Optional[str] = Field(default=None, max_length=255)


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    external_id: str
    source_type: str
    source_tool: str
    site_code: str
    host: str
    src_ip: Optional[str]
    rule_id: str
    rule_level: int
    title: str
    raw_summary: str
    dedup_key: str
    ticket_id: Optional[int]
    is_duplicate: bool
    suppressed_reason: Optional[str]
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    created_at: datetime


class PublicAssetCreateIn(StrictInModel):
    name: str = Field(..., min_length=3, max_length=120)
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    url: str = Field(..., min_length=8, max_length=255)
    domain: str = Field(..., min_length=3, max_length=160)


class PublicAssetScanIn(StrictInModel):
    site_code: Optional[Literal["SEMARANG", "HQ_JAKARTA", "ALL"]] = None
    simulate_drift_id: Optional[int] = Field(default=None, ge=1)


class PublicAssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    site_code: str
    url: str
    domain: str
    baseline_body_sha256: Optional[str]
    baseline_headers_json: str
    baseline_dns_json: str
    last_status: str
    last_diff_summary: Optional[str]
    last_checked_at: Optional[datetime]
    is_active: bool
    created_at: datetime


class EscalationContactCreateIn(StrictInModel):
    site_code: Literal["SEMARANG", "HQ_JAKARTA", "ALL"] = "ALL"
    priority_order: int = Field(default=1, ge=1, le=20)
    full_name: str = Field(..., min_length=2, max_length=120)
    role_title: str = Field(..., min_length=2, max_length=120)
    phone: str = Field(..., min_length=5, max_length=48)
    email: str = Field(..., min_length=5, max_length=120)
    notify_method: Literal["PHONE_AND_EMAIL", "EMAIL_AND_TICKET", "TELEGRAM_AND_EMAIL"] = "PHONE_AND_EMAIL"


class EscalationContactOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    site_code: str
    priority_order: int
    full_name: str
    role_title: str
    phone: str
    email: str
    notify_method: str
    is_active: bool
    created_at: datetime


class ServiceRequestCreateIn(StrictInModel):
    site_code: Literal["SEMARANG", "HQ_JAKARTA"]
    request_type: Literal[
        "RULE_CREATION",
        "ENDPOINT_TUNING",
        "SIEM_TUNING",
        "WAF_TUNING",
        "THREAT_INVESTIGATION",
        "GENERAL_INQUIRY",
    ]
    title: str = Field(..., min_length=4, max_length=200)
    description: str = Field(..., min_length=5, max_length=2000)


class ServiceRequestUpdateIn(StrictInModel):
    status: Literal["OPEN", "IN_PROGRESS", "COMPLETED", "REJECTED"]
    assigned_to: Optional[str] = Field(default=None, max_length=120)


class ServiceRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    request_code: str
    site_code: str
    request_type: str
    title: str
    description: str
    requester_email: str
    assigned_to: Optional[str]
    status: str
    first_response_sla_hours: int
    completion_sla_hours: int
    first_responded_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime


class PurpleTeamTestIn(StrictInModel):
    hypothesis_ids: Optional[list[str]] = None
