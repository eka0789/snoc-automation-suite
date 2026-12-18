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
import smtplib
from email.message import EmailMessage
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.repositories.snoc_repo import SnocRepository
from backend.security import decrypt_connector_secret, validate_outbound_host, validate_outbound_url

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


class EmailSmtpNotifierAdapter:
    """Dispatches operational/escalation emails over verified SMTP STARTTLS/SSL with DLQ fallback."""

    @staticmethod
    def send(
        db: Session,
        site_code: str,
        severity: str,
        title: str,
        summary: str,
        record_dlq: bool = True,
    ) -> str:
        settings = get_settings()
        repo = SnocRepository(db)
        smtp_host = settings.snoc_smtp_host.strip()
        recipients = settings.smtp_recipient_list
        if not smtp_host or not recipients:
            return "SKIPPED_UNCONFIGURED"

        try:
            safe_host = validate_outbound_host(smtp_host, allowed_internal_hosts=settings.allowed_connector_host_set)
            msg = EmailMessage()
            msg["Subject"] = f"[SNOC-Flow][{severity}][{site_code}] {title}"
            msg["From"] = settings.snoc_smtp_from_email
            msg["To"] = ", ".join(recipients)
            msg.set_content(f"Site: {site_code}\nSeverity: {severity}\nTitle: {title}\n\n{summary}")

            if settings.snoc_smtp_port == 465:
                with smtplib.SMTP_SSL(safe_host, settings.snoc_smtp_port, timeout=8) as server:
                    if settings.snoc_smtp_username and settings.snoc_smtp_password:
                        server.login(settings.snoc_smtp_username, settings.snoc_smtp_password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(safe_host, settings.snoc_smtp_port, timeout=8) as server:
                    if settings.snoc_smtp_use_tls:
                        server.starttls()
                    if settings.snoc_smtp_username and settings.snoc_smtp_password:
                        server.login(settings.snoc_smtp_username, settings.snoc_smtp_password)
                    server.send_message(msg)

            repo.create_notification_log(site_code, f"smtp:{len(recipients)}_rcpt", severity, title, summary, "LIVE", "SENT")
            return "SENT"
        except Exception as exc:  # noqa: BLE001
            repo.create_notification_log(site_code, "smtp:error", severity, title, summary, "LIVE", "FAILED_TO_DLQ")
            if record_dlq:
                repo.create_dlq_event(
                    event_type="SMTP_EMAIL_NOTIFY",
                    site_code=site_code,
                    target_system="SMTP Relay",
                    payload={"recipients": recipients, "title": title, "severity": severity, "summary": summary},
                    error_message=str(exc),
                )
            logger.warning("SMTP live delivery failed, queued to DLQ: %s", exc)
            return "FAILED_TO_DLQ"


class ChatOpsNotifierAdapter:
    """Fans out alerts across all configured channels (Teams/Slack + Telegram + SMTP) or logs DRY_RUN."""

    @staticmethod
    def notify(
        db: Session,
        site_code: str,
        severity: str,
        title: str,
        summary: str,
        channel: str = "#snoc-war-room",
        record_dlq: bool = True,
    ) -> str:
        settings = get_settings()
        repo = SnocRepository(db)
        mode = settings.snoc_execution_mode
        payload = build_chatops_payload(settings.snoc_chatops_format, channel, site_code, severity, title, summary)

        if mode != "LIVE":
            repo.create_notification_log(site_code, channel, severity, title, summary, "DRY_RUN", "DRY_RUN_LOGGED")
            return "DRY_RUN_LOGGED"

        outcomes: list[str] = []

        if settings.snoc_chatops_webhook_url:
            try:
                _post_json_safe(settings.snoc_chatops_webhook_url, payload)
                repo.create_notification_log(site_code, channel, severity, title, summary, "LIVE", "SENT")
                outcomes.append("SENT")
            except Exception as exc:  # noqa: BLE001
                repo.create_notification_log(site_code, channel, severity, title, summary, "LIVE", "FAILED_TO_DLQ")
                if record_dlq:
                    repo.create_dlq_event(
                        event_type="CHATOPS_NOTIFY",
                        site_code=site_code,
                        target_system="Teams/Slack Webhook",
                        payload={"channel": channel, "severity": severity, "title": title, "summary": summary},
                        error_message=str(exc),
                    )
                logger.warning("ChatOps live delivery failed, queued to DLQ: %s", exc)
                outcomes.append("FAILED_TO_DLQ")

        # Telegram Bot API fan-out
        tg_conn = repo.find_active_outbound_connector("TELEGRAM", site_code)
        tg_token = settings.snoc_telegram_bot_token.strip()
        tg_chat_id = settings.snoc_telegram_chat_id.strip()
        if not tg_token and tg_conn and tg_conn.secret_encrypted:
            tg_token = decrypt_connector_secret(tg_conn.secret_encrypted)
        if not tg_chat_id and tg_conn:
            try:
                import json as _json
                tg_chat_id = str((_json.loads(tg_conn.mapping_json) or {}).get("chat_id", "")).strip()
            except Exception:  # noqa: BLE001
                tg_chat_id = ""
        if tg_token and tg_chat_id:
            try:
                tg_url = _validate_connector_url(f"https://api.telegram.org/bot{tg_token}/sendMessage", settings)
                with httpx.Client(timeout=5.0, verify=_build_httpx_verify(settings)) as client:
                    resp = client.post(tg_url, json={"chat_id": tg_chat_id, "text": f"[{severity}] ({site_code}) {title}\n{summary[:600]}"})
                    resp.raise_for_status()
                repo.create_notification_log(site_code, f"telegram:{tg_chat_id}", severity, title, summary, "LIVE", "SENT")
                outcomes.append("SENT")
            except Exception as exc:  # noqa: BLE001
                repo.create_notification_log(site_code, f"telegram:{tg_chat_id}", severity, title, summary, "LIVE", "FAILED_TO_DLQ")
                if record_dlq:
                    repo.create_dlq_event(
                        "TELEGRAM_NOTIFY",
                        site_code,
                        "Telegram Bot API",
                        {"chat_id": tg_chat_id, "severity": severity, "title": title, "summary": summary},
                        str(exc),
                    )
                outcomes.append("FAILED_TO_DLQ")

        # SMTP Email fan-out
        smtp_res = EmailSmtpNotifierAdapter.send(db, site_code, severity, title, summary, record_dlq=record_dlq)
        if smtp_res != "SKIPPED_UNCONFIGURED":
            outcomes.append(smtp_res)

        if not outcomes:
            repo.create_notification_log(site_code, channel, severity, title, summary, "LIVE", "DRY_RUN_LOGGED")
            return "DRY_RUN_LOGGED"
        return "FAILED_TO_DLQ" if all(o == "FAILED_TO_DLQ" for o in outcomes) else ("PARTIAL_DLQ" if "FAILED_TO_DLQ" in outcomes else "SENT")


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
        record_dlq: bool = True,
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

        if mode == "LIVE" and action_type == "BLOCK_IP_MIKROTIK":
            mt_conn = repo.find_active_outbound_connector("MIKROTIK_REST", site_code)
            mt_url = (mt_conn.endpoint_url if mt_conn else "") or settings.snoc_mikrotik_api_url
            if mt_url:
                try:
                    safe_mt = _validate_connector_url(mt_url, settings).rstrip("/")
                    mt_user = settings.snoc_mikrotik_username or "snoc-api"
                    mt_pass = decrypt_connector_secret(mt_conn.secret_encrypted) if (mt_conn and mt_conn.secret_encrypted) else settings.snoc_mikrotik_password
                    with httpx.Client(timeout=8.0, verify=_build_httpx_verify(settings), auth=(mt_user, mt_pass)) as client:
                        if operation == "EXECUTE":
                            r = client.put(
                                f"{safe_mt}/rest/ip/firewall/address-list",
                                json={"list": "SNOC_AUTO_BLOCK", "address": target, "timeout": f"{ttl_hours}h", "comment": f"SNOC site={site_code}"},
                            )
                            r.raise_for_status()
                        else:
                            r = client.post(
                                f"{safe_mt}/rest/ip/firewall/address-list/print",
                                json={".proplist": [".id", "address"], "?address": target},
                            )
                            if r.status_code == 200 and isinstance(r.json(), list):
                                for entry in r.json():
                                    if entry.get(".id"):
                                        client.delete(f"{safe_mt}/rest/ip/firewall/address-list/{entry['.id']}")
                    return "LIVE_EXECUTED"
                except Exception as exc:  # noqa: BLE001
                    if record_dlq:
                        repo.create_dlq_event(f"CONTAINMENT_{operation}", site_code, "MikroTik RouterOS REST", payload, str(exc))
                    return "QUEUED_TO_DLQ"

        if mode == "LIVE" and action_type == "BLOCK_IP_CLOUDFLARE_WAF":
            cf_conn = repo.find_active_outbound_connector("CLOUDFLARE_WAF", site_code)
            cf_token = (decrypt_connector_secret(cf_conn.secret_encrypted) if (cf_conn and cf_conn.secret_encrypted) else "") or settings.snoc_cloudflare_api_token
            cf_zone = settings.snoc_cloudflare_zone_id.strip()
            if not cf_zone and cf_conn:
                try:
                    import json as _json
                    cf_zone = str((_json.loads(cf_conn.mapping_json) or {}).get("zone_id", "")).strip()
                except Exception:  # noqa: BLE001
                    cf_zone = ""
            if cf_token and cf_zone:
                try:
                    cf_base = _validate_connector_url(f"https://api.cloudflare.com/client/v4/zones/{quote(cf_zone)}/firewall/access_rules/rules", settings)
                    cf_headers = {"Authorization": f"Bearer {cf_token}"}
                    with httpx.Client(timeout=8.0, verify=_build_httpx_verify(settings)) as client:
                        if operation == "EXECUTE":
                            r = client.post(cf_base, headers=cf_headers, json={"mode": "block", "configuration": {"target": "ip", "value": target}, "notes": f"SNOC-Flow site={site_code} ttl={ttl_hours}h"})
                            r.raise_for_status()
                        else:
                            listed = client.get(f"{cf_base}?configuration.value={quote(target)}", headers=cf_headers)
                            if listed.status_code == 200:
                                for rule in listed.json().get("result", []):
                                    if rule.get("id"):
                                        client.delete(f"{cf_base}/{rule['id']}", headers=cf_headers)
                    return "LIVE_EXECUTED"
                except Exception as exc:  # noqa: BLE001
                    if record_dlq:
                        repo.create_dlq_event(f"CONTAINMENT_{operation}", site_code, "Cloudflare WAF API", payload, str(exc))
                    return "QUEUED_TO_DLQ"

        if mode == "LIVE" and action_type == "ISOLATE_CLOUD_INSTANCE":
            for drv in ("AWS_CLOUD", "AZURE_CLOUD", "GCP_CLOUD", "GENERIC_WEBHOOK"):
                cloud_conn = repo.find_active_outbound_connector(drv, site_code)
                if cloud_conn and cloud_conn.endpoint_url:
                    try:
                        hdrs = {"Authorization": f"Bearer {decrypt_connector_secret(cloud_conn.secret_encrypted)}"} if cloud_conn.secret_encrypted else None
                        _post_json_safe(cloud_conn.endpoint_url, payload, headers=hdrs)
                        return "LIVE_EXECUTED"
                    except Exception as exc:  # noqa: BLE001
                        if record_dlq:
                            repo.create_dlq_event(f"CONTAINMENT_{operation}", site_code, f"Cloud Driver ({drv})", payload, str(exc))
                        return "QUEUED_TO_DLQ"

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
                if record_dlq:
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
    def sync_ticket(db: Session, site_code: str, ticket_payload: dict[str, Any], record_dlq: bool = True) -> str:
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
                if record_dlq:
                    repo.create_dlq_event(
                        event_type="GLPI_TICKET_SYNC",
                        site_code=site_code,
                        target_system="GLPI REST API",
                        payload=ticket_payload,
                        error_message=str(exc),
                    )
                return "QUEUED_TO_DLQ"
        return "DRY_RUN_SYNCED"
