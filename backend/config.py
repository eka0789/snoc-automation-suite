"""Fail-fast application configuration loaded from environment / .env."""

import json
from functools import lru_cache
from typing import List, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Validated runtime settings; startup fails immediately on invalid secrets."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    snoc_app_env: str = Field(default="development")
    snoc_jwt_secret: str = Field(..., min_length=32)
    snoc_webhook_hmac_secret: str = Field(..., min_length=24)

    snoc_db_url: str = Field(default="sqlite:///./snoc_demo.db")
    snoc_cors_origins: str = Field(default="http://127.0.0.1:8000,http://localhost:8000")

    snoc_access_token_minutes: int = Field(default=15, ge=5, le=60)
    snoc_refresh_token_days: int = Field(default=7, ge=1, le=30)
    snoc_dedup_window_seconds: int = Field(default=600, ge=60, le=3600)
    snoc_correlation_window_seconds: int = Field(default=900, ge=60, le=3600)
    snoc_rate_limit_login_per_min: int = Field(default=5, ge=2, le=100)
    snoc_max_auto_actions_per_hour: int = Field(default=5, ge=1, le=100)
    snoc_secure_cookies: bool = Field(default=False)
    snoc_seed_demo_data: bool = Field(default=True)

    # v2.0 Production & Autonomous Watchdog settings
    snoc_execution_mode: Literal["DRY_RUN", "LIVE"] = Field(default="DRY_RUN")
    snoc_enforce_four_eyes: bool = Field(default=False)
    snoc_watchdog_interval_seconds: int = Field(default=60, ge=0, le=3600)
    snoc_agent_silence_minutes: int = Field(default=15, ge=1, le=1440)
    snoc_glpi_api_url: str = Field(default="")
    snoc_fortigate_api_url: str = Field(default="")
    snoc_chatops_webhook_url: str = Field(default="")
    snoc_abuseipdb_api_url: str = Field(default="")
    snoc_abuseipdb_api_key: str = Field(default="")

    # P0 Production Hardening settings
    snoc_redis_url: str = Field(default="")
    snoc_metrics_token: str = Field(default="")
    snoc_trusted_proxies: str = Field(default="127.0.0.1,::1")
    snoc_allowed_connector_hosts: str = Field(default="")
    snoc_outbound_ca_bundle: str = Field(default="")
    snoc_glpi_app_token: str = Field(default="")
    snoc_glpi_user_token: str = Field(default="")
    snoc_fortigate_api_token: str = Field(default="")
    snoc_fortigate_vdom: str = Field(default="root")
    snoc_fortigate_block_group: str = Field(default="SNOC_AUTO_BLOCK_GRP")
    snoc_chatops_format: Literal["GENERIC", "TEAMS", "SLACK"] = Field(default="TEAMS")
    snoc_webhook_secrets_json: str = Field(default="")
    snoc_enforce_csrf: bool = Field(default=True)
    snoc_hsts_max_age: int = Field(default=31536000, ge=0)
    snoc_audit_retention_days: int = Field(default=365, ge=30, le=3650)
    snoc_backup_retention_days: int = Field(default=35, ge=7, le=3650)
    snoc_rpo_minutes: int = Field(default=60, ge=1, le=10080)
    snoc_rto_minutes: int = Field(default=240, ge=1, le=10080)

    # v5.0 Enterprise Real-Time SSE, Change Correlation, Async Queue & SSO OIDC
    snoc_change_correlation_minutes: int = Field(default=30, ge=5, le=180)
    snoc_ingest_queue_mode: Literal["SYNC", "ASYNC_QUEUE"] = Field(default="SYNC")
    snoc_oidc_enabled: bool = Field(default=False)
    snoc_oidc_issuer_url: str = Field(default="")
    snoc_oidc_client_id: str = Field(default="")
    snoc_oidc_jwks_url: str = Field(default="")
    snoc_oidc_role_claim: str = Field(default="groups")
    snoc_oidc_group_map_json: str = Field(
        default='{"SNOC-Managers":"MANAGER","SNOC-Supervisors":"SUPERVISOR","SNOC-L1":"L1_OPERATOR"}'
    )

    # v6.0 Universal Connector Hub, Multi-Vendor Network & Cloud Adapters
    snoc_connector_enc_key: str = Field(default="")
    snoc_telegram_bot_token: str = Field(default="")
    snoc_telegram_chat_id: str = Field(default="")
    snoc_cloudflare_api_token: str = Field(default="")
    snoc_cloudflare_zone_id: str = Field(default="")
    snoc_mikrotik_api_url: str = Field(default="")
    snoc_mikrotik_username: str = Field(default="")
    snoc_mikrotik_password: str = Field(default="")

    # v7.0-v7.2 Advisory Copilot, SMTP Fan-Out, Worker Auto-Probes & Playbook Path
    snoc_copilot_llm_url: str = Field(default="")
    snoc_copilot_llm_api_key: str = Field(default="")
    snoc_copilot_llm_model: str = Field(default="gpt-4o-mini")
    snoc_smtp_host: str = Field(default="")
    snoc_smtp_port: int = Field(default=587, ge=1, le=65535)
    snoc_smtp_use_tls: bool = Field(default=True)
    snoc_smtp_username: str = Field(default="")
    snoc_smtp_password: str = Field(default="")
    snoc_smtp_from_email: str = Field(default="snoc-alerts@transcosmos.local")
    snoc_smtp_to_emails: str = Field(default="")
    snoc_watchdog_run_probes: bool = Field(default=True)
    snoc_workflows_path: str = Field(default="")

    @property
    def smtp_recipient_list(self) -> List[str]:
        """Parse comma-separated SMTP escalation recipients cleanly."""
        return [e.strip() for e in self.snoc_smtp_to_emails.split(",") if e.strip()]

    @field_validator("snoc_jwt_secret", "snoc_webhook_hmac_secret")
    @classmethod
    def reject_placeholder_secrets(cls, value: str) -> str:
        """Prevent running with unedited .env.example placeholder strings."""
        normalized = value.strip()
        if "REPLACE_WITH" in normalized or "changeme" in normalized.lower():
            raise ValueError("Placeholder secret detected; set a real cryptographic secret.")
        return normalized

    @property
    def is_production(self) -> bool:
        """Return True when running in explicit production environment."""
        return self.snoc_app_env.strip().lower() == "production"

    @property
    def cors_origin_list(self) -> List[str]:
        """Parse comma-separated allowed origins cleanly."""
        return [origin.strip() for origin in self.snoc_cors_origins.split(",") if origin.strip()]

    @property
    def allowed_connector_host_set(self) -> set[str]:
        """Return explicitly allowlisted internal/on-prem connector hostnames or IPs."""
        return {h.strip().lower() for h in self.snoc_allowed_connector_hosts.split(",") if h.strip()}

    @property
    def trusted_proxy_set(self) -> set[str]:
        """Return trusted reverse-proxy IP addresses authorized to supply X-Forwarded-For."""
        return {p.strip() for p in self.snoc_trusted_proxies.split(",") if p.strip()}

    @property
    def webhook_secrets_map(self) -> dict[str, str]:
        """Parse optional per-source webhook HMAC secrets mapping (e.g. wazuh, zabbix, fortigate)."""
        raw = self.snoc_webhook_secrets_json.strip()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("SNOC_WEBHOOK_SECRETS_JSON harus berupa JSON object valid") from exc
        if not isinstance(parsed, dict):
            raise ValueError("SNOC_WEBHOOK_SECRETS_JSON harus berupa JSON object {source: secret}")
        return {str(k).strip().lower(): str(v).strip() for k, v in parsed.items() if str(k).strip() and str(v).strip()}

    @property
    def oidc_group_map(self) -> dict[str, str]:
        """Parse SSO/OIDC group-to-role mapping cleanly."""
        raw = self.snoc_oidc_group_map_json.strip()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("SNOC_OIDC_GROUP_MAP_JSON harus berupa JSON object valid") from exc
        if not isinstance(parsed, dict):
            return {}
        valid_roles = {"L1_OPERATOR", "SUPERVISOR", "MANAGER"}
        return {
            str(k).strip(): str(v).strip().upper()
            for k, v in parsed.items()
            if str(k).strip() and str(v).strip().upper() in valid_roles
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated Settings instance."""
    return Settings()
