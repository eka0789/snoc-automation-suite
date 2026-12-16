"""
External Enterprise Adapters (ChatOps Teams/Slack, FortiGate Containment, GLPI ITSM).
Supports two explicit modes from config:
- DRY_RUN: Validates payloads, logs exact execution intent, zero unintended external mutations.
- LIVE: Enforces anti-SSRF URL validation (with explicit internal appliance allowlist),
       vendor-native REST protocols (GLPI initSession, FortiOS CMDB, Teams/Slack schemas),
       custom CA bundle support, bounded timeouts, and Dead-Letter Queue fallback on failure.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.repositories.snoc_repo import SnocRepository
from backend.security import validate_outbound_url

logger = logging.getLogger("snoc_adapters")


def _build_httpx_verify(settings) -> str | bool:
    """Use configured internal corporate CA bundle if supplied, else default TLS verification."""
    ca_path = settings.snoc_outbound_ca_bundle.strip()
    return ca_path if ca_path else True


def _validate_connector_url(url: str, settings) -> str:
    """Validate URL against anti-SSRF while allowing explicitly registered internal SNOC appliances."""
    return validate_outbound_url(
        url,
        allow_http_dev=False,
        allowed_internal_hosts=settings.allowed_connector_host_set,
    )


def _post_json_safe(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
    """Validate URL against SSRF policy and post JSON with strict timeout."""
    settings = get_settings()
    safe_url = _validate_connector_url(url, settings)
    with httpx.Client(timeout=5.0, verify=_build_httpx_verify(settings)) as client:
        resp = client.post(safe_url, json=payload, headers=headers)
        resp.raise_for_status()


def build_chatops_payload(
    fmt: str,
    channel: str,
    site_code: str,
    severity: str,
    title: str,
    summary: str,
) -> dict[str, Any]:
    """Build native MS Teams MessageCard, Slack Block Kit, or generic JSON webhook payload."""
    color_map = {"P1": "D92D20", "P2": "F79009", "P3": "2E90FA", "INFO": "12B76A"}
    theme_color = color_map.get(severity.upper(), "667085")
    mode_fmt = (fmt or "GENERIC").upper()

    if mode_fmt == "TEAMS":
        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "themeColor": theme_color,
            "summary": title,
            "title": f"[{severity}] {title}",
            "sections": [
                {
                    "activityTitle": f"SNOC-Flow Alert — Site {site_code}",
                    "activitySubtitle": f"Channel {channel}",
                    "facts": [
                        {"name": "Site", "value": site_code},
                        {"name": "Severity", "value": severity},
                        {"name": "Channel", "value": channel},
                    ],
                    "text": summary,
                    "markdown": True,
                }
            ],
        }

    if mode_fmt == "SLACK":
        return {
            "channel": channel,
            "text": f"[{severity}] {title} — {summary}",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": f"[{severity}] {title[:140]}"}},
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Site:*\n{site_code}"},
                        {"type": "mrkdwn", "text": f"*Severity:*\n{severity}"},
                    ],
                },
                {"type": "section", "text": {"type": "mrkdwn", "text": summary}},
            ],
        }

    return {
        "channel": channel,
        "site_code": site_code,
        "severity": severity,
        "title": title,
        "summary": summary,
    }


def _sanitize_forti_obj_name(target: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", target.strip())
    return f"SNOC_BLK_{cleaned[:48]}"


class ChatOpsNotifierAdapter:
    """Sends P1/SNOC, SLA Breach, and Allowlist Save notifications to Teams/Slack or notification log."""

    @staticmethod
    def notify(
        db: Session,
        site_code: str,
        severity: str,
        title: str,
        summary: str,
        channel: str = "#snoc-war-room",
    ) -> str:
        settings = get_settings()
        repo = SnocRepository(db)
        mode = settings.snoc_execution_mode
        payload = build_chatops_payload(settings.snoc_chatops_format, channel, site_code, severity, title, summary)

        if mode == "LIVE" and settings.snoc_chatops_webhook_url:
            try:
                _post_json_safe(settings.snoc_chatops_webhook_url, payload)
                repo.create_notification_log(site_code, channel, severity, title, summary, "LIVE", "SENT")
                return "SENT"
            except Exception as exc:  # noqa: BLE001
                repo.create_notification_log(site_code, channel, severity, title, summary, "LIVE", "FAILED_TO_DLQ")
                repo.create_dlq_event(
                    event_type="CHATOPS_NOTIFY",
                    site_code=site_code,
                    target_system="Teams/Slack Webhook",
                    payload=payload,
                    error_message=str(exc),
                )
                logger.warning("ChatOps live delivery failed, queued to DLQ: %s", exc)
                return "FAILED_TO_DLQ"

        repo.create_notification_log(site_code, channel, severity, title, summary, "DRY_RUN", "DRY_RUN_LOGGED")
        return "DRY_RUN_LOGGED"


class FortiGateContainmentAdapter:
    """Executes or dry-runs FortiGate FortiOS CMDB / EDR containment & rollback with DLQ safety."""

    @staticmethod
    def dispatch(
        db: Session,
        site_code: str,
        action_type: str,
        target: str,
        operation: str,
        ttl_hours: int,
    ) -> str:
        settings = get_settings()
        repo = SnocRepository(db)
        mode = settings.snoc_execution_mode
        payload = {
            "site_code": site_code,
            "action_type": action_type,
            "target": target,
            "operation": operation,
            "ttl_hours": ttl_hours,
        }

        if mode == "LIVE" and settings.snoc_fortigate_api_url:
            try:
                if settings.snoc_fortigate_api_token and action_type == "BLOCK_IP_FORTIGATE":
                    base_url = _validate_connector_url(settings.snoc_fortigate_api_url, settings).rstrip("/")
                    vdom = quote(settings.snoc_fortigate_vdom)
                    group_name = quote(settings.snoc_fortigate_block_group)
                    obj_name = _sanitize_forti_obj_name(target)
                    headers = {"Authorization": f"Bearer {settings.snoc_fortigate_api_token}"}

                    with httpx.Client(timeout=8.0, verify=_build_httpx_verify(settings)) as client:
                        if operation == "EXECUTE":
                            subnet_val = target if "/" in target else f"{target}/32"
                            addr_resp = client.post(
                                f"{base_url}/api/v2/cmdb/firewall/address?vdom={vdom}",
                                headers=headers,
                                json={
                                    "name": obj_name,
                                    "type": "ipmask",
                                    "subnet": subnet_val,
                                    "comment": f"SNOC-Flow site={site_code} ttl={ttl_hours}h",
                                },
                            )
                            if addr_resp.status_code not in (200, 201, 409):
                                addr_resp.raise_for_status()

                            grp_resp = client.post(
                                f"{base_url}/api/v2/cmdb/firewall/addrgrp/{group_name}/member?vdom={vdom}",
                                headers=headers,
                                json={"name": obj_name},
                            )
                            grp_resp.raise_for_status()
                        else:
                            # ROLLBACK or AUTO_EXPIRE_ROLLBACK: detach from group then remove address object
                            del_grp = client.delete(
                                f"{base_url}/api/v2/cmdb/firewall/addrgrp/{group_name}/member/{quote(obj_name)}?vdom={vdom}",
                                headers=headers,
                            )
                            if del_grp.status_code not in (200, 204, 404):
                                del_grp.raise_for_status()
                            del_addr = client.delete(
                                f"{base_url}/api/v2/cmdb/firewall/address/{quote(obj_name)}?vdom={vdom}",
                                headers=headers,
                            )
                            if del_addr.status_code not in (200, 204, 404):
                                del_addr.raise_for_status()
                else:
                    _post_json_safe(settings.snoc_fortigate_api_url, payload)
                return "LIVE_EXECUTED"
            except Exception as exc:  # noqa: BLE001
                repo.create_dlq_event(
                    event_type=f"CONTAINMENT_{operation}",
                    site_code=site_code,
                    target_system="FortiGate/EDR API",
                    payload=payload,
                    error_message=str(exc),
                )
                return "QUEUED_TO_DLQ"

        return f"DRY_RUN_{operation}"


class GlpiAdapter:
    """External GLPI ITSM ticket sync with native initSession/Ticket protocol, SSRF allowlist, and DLQ."""

    @staticmethod
    def sync_ticket(db: Session, site_code: str, ticket_payload: dict[str, Any]) -> str:
        settings = get_settings()
        repo = SnocRepository(db)
        if settings.snoc_execution_mode == "LIVE" and settings.snoc_glpi_api_url:
            try:
                if settings.snoc_glpi_app_token and settings.snoc_glpi_user_token:
                    base_url = _validate_connector_url(settings.snoc_glpi_api_url, settings).rstrip("/")
                    with httpx.Client(timeout=8.0, verify=_build_httpx_verify(settings)) as client:
                        init_resp = client.get(
                            f"{base_url}/initSession",
                            headers={
                                "App-Token": settings.snoc_glpi_app_token,
                                "Authorization": f"user_token {settings.snoc_glpi_user_token}",
                            },
                        )
                        init_resp.raise_for_status()
                        session_token = init_resp.json().get("session_token")
                        if not session_token:
                            raise ValueError("GLPI initSession tidak mengembalikan session_token")

                        sev_map = {"P1": 5, "P2": 4, "P3": 3, "P4": 2}
                        urgency = sev_map.get(str(ticket_payload.get("severity", "P2")), 3)
                        glpi_headers = {
                            "App-Token": settings.snoc_glpi_app_token,
                            "Session-Token": session_token,
                        }
                        try:
                            create_resp = client.post(
                                f"{base_url}/Ticket",
                                headers=glpi_headers,
                                json={
                                    "input": {
                                        "name": f"[{ticket_payload.get('ticket_code', 'SNOC')}] {ticket_payload.get('title', 'SNOC Incident')}",
                                        "content": (
                                            f"Site: {site_code}\n"
                                            f"Host: {ticket_payload.get('host', '-')}\n"
                                            f"Owner: {ticket_payload.get('asset_owner', '-')}\n"
                                            f"Runbook: {ticket_payload.get('runbook_ref', '-')}"
                                        ),
                                        "urgency": urgency,
                                        "impact": urgency,
                                    }
                                },
                            )
                            create_resp.raise_for_status()
                        finally:
                            try:
                                client.get(f"{base_url}/killSession", headers=glpi_headers)
                            except Exception:  # noqa: BLE001
                                pass
                else:
                    _post_json_safe(settings.snoc_glpi_api_url, ticket_payload)
                return "LIVE_SYNCED"
            except Exception as exc:  # noqa: BLE001
                repo.create_dlq_event(
                    event_type="GLPI_TICKET_SYNC",
                    site_code=site_code,
                    target_system="GLPI REST API",
                    payload=ticket_payload,
                    error_message=str(exc),
                )
                return "QUEUED_TO_DLQ"
        return "DRY_RUN_SYNCED"
