"""
SNOC-Flow v7.0 Advisory AI Triage Copilot (Strict Human-in-the-Loop).
Synthesizes incident evidence (alerts, Change Log, Threat Intel, NOC diagnostics,
CMDB owner, and historical 5-Whys Ledger) into an actionable hypothesis & runbook plan.
Never executes autonomous containment actions; always advisory only.
"""

from __future__ import annotations

import json
import logging

import httpx
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.security import enforce_site_access, validate_outbound_url

logger = logging.getLogger("snoc_flow.copilot")


def _build_local_advisory(ticket, alerts: list, enrich: dict, asset, ledger_match) -> dict:
    """Deterministic multi-signal triage synthesis when external BYO-LLM is unconfigured."""
    tools = sorted({a.source_tool for a in alerts}) or [ticket.category]
    rules = sorted({a.rule_id for a in alerts})
    src_ips = sorted({a.src_ip for a in alerts if a.src_ip})

    suspected_change = enrich.get("suspected_change")
    threat_intel = enrich.get("threat_intel")
    noc_diag = enrich.get("noc_diagnostics")

    if ticket.category == "SNOC_CORRELATED":
        root_cause = (
            f"Multi-layer NOC+SOC correlation detected on {ticket.host}: infrastructure stress and security intrusion signals "
            f"({', '.join(rules[:4])}) converged within the 15-minute window."
        )
    elif suspected_change:
        root_cause = (
            f"Change-correlated anomaly likely triggered by {suspected_change.get('change_code')} "
            f"('{suspected_change.get('title')}', ref `{suspected_change.get('commit_or_ref')}`)."
        )
    elif threat_intel and int(threat_intel.get("abuse_score", 0)) >= 75:
        root_cause = (
            f"High-reputation external threat actor `{threat_intel.get('ip')}` "
            f"(Abuse Score {threat_intel.get('abuse_score')}/100, {threat_intel.get('isp_or_asn')}) targeting {ticket.host}."
        )
    else:
        root_cause = (
            f"Operational anomaly `{rules[0] if rules else ticket.category}` reported by {', '.join(tools)} "
            f"across {ticket.event_count} correlated event(s) on {ticket.host}."
        )

    change_note = (
        f"Recent change `{suspected_change.get('change_code')}` matches window. Rollback ready: {suspected_change.get('rollback_plan')}"
        if suspected_change
        else "No recent ITIL deployment matched within the active change-correlation window."
    )

    steps = [
        f"1. Preserve volatile telemetry & review linked Runbook `{ticket.runbook_ref}` with owner `{ticket.asset_owner}`.",
    ]
    if suspected_change:
        steps.append(f"2. Validate `{suspected_change.get('change_code')}` health or execute rollback: {suspected_change.get('rollback_plan')}.")
    elif noc_diag:
        steps.append(f"2. Inspect read-only NOC diagnostics snapshot ({noc_diag.get('top_process', 'system metrics')}) before any service restart.")
    else:
        steps.append(f"2. Verify host heartbeat ({asset.agent_status if asset else 'UNKNOWN'}) and baseline compliance ({asset.drift_status if asset else 'N/A'}).")

    if ledger_match:
        steps.append(
            f"3. Institutional Memory ({ledger_match.ticket_code}): Previous proven fix was '{ledger_match.resolution_action}'."
        )
    else:
        steps.append("3. Document verified 5-Whys RCA and preventive CAPA in Decision Ledger once resolved.")

    suggested_guardrail = None
    if threat_intel and threat_intel.get("ip") and ticket.severity in {"P1", "P2"}:
        suggested_guardrail = {
            "recommended_action_type": "BLOCK_IP_FORTIGATE",
            "target": threat_intel["ip"],
            "ttl_hours": 12,
            "requires_human_approval": True,
        }
    elif src_ips and ticket.category in {"SOC", "SNOC_CORRELATED"}:
        suggested_guardrail = {
            "recommended_action_type": "BLOCK_IP_FORTIGATE",
            "target": src_ips[0],
            "ttl_hours": 4,
            "requires_human_approval": True,
        }

    exec_summary = (
        f"[{ticket.severity} | {ticket.category} | MITRE {ticket.mitre_technique_id or 'N/A'} | Triage: {ticket.triage_disposition}] "
        f"{ticket.ticket_code} on `{ticket.host}` ({ticket.site_code}): "
        f"{ticket.event_count} compressed event(s), SLA {ticket.sla_minutes}m ({'BREACHED' if ticket.sla_breached else 'ON TRACK'}). "
        f"Advisor hypothesis: {root_cause}"
    )

    return {
        "engine": "LOCAL_DETERMINISTIC_SYNTHESIZER",
        "model": "snoc-rule-evidence-v8",
        "executive_summary": exec_summary,
        "suspected_root_cause": root_cause,
        "change_correlation_note": change_note,
        "recommended_steps": steps,
        "suggested_guardrail": suggested_guardrail,
        "evidence_sources": {
            "alerts_analyzed": len(alerts),
            "rules": rules,
            "threat_intel_present": bool(threat_intel),
            "noc_diagnostics_present": bool(noc_diag),
            "suspected_change_present": bool(suspected_change),
            "historical_ledger_ref": ledger_match.ticket_code if ledger_match else None,
        },
    }


def _try_optional_byo_llm(base_advisory: dict, ticket) -> dict:
    """Enhance executive summary using operator-configured external LLM when explicitly enabled."""
    settings = get_settings()
    url = settings.snoc_copilot_llm_url.strip()
    api_key = settings.snoc_copilot_llm_api_key.strip()
    if not url or not api_key:
        return base_advisory

    try:
        validated_url = validate_outbound_url(
            url,
            allow_http_dev=not settings.is_production,
            allowed_internal_hosts=settings.allowed_connector_host_set,
        )
        prompt = (
            f"Summarize in 2 concise sentences for a 24/7 SNOC supervisor:\n"
            f"Ticket {ticket.ticket_code} ({ticket.severity}, {ticket.host}): {base_advisory['suspected_root_cause']}\n"
            f"Change context: {base_advisory['change_correlation_note']}"
        )
        with httpx.Client(timeout=8.0) as client:
            resp = client.post(
                validated_url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": settings.snoc_copilot_llm_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 180,
                },
            )
            if resp.status_code == 200:
                data = resp.json()
                content = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                    .strip()
                )
                if content:
                    base_advisory["executive_summary"] = content
                    base_advisory["engine"] = "BYO_LLM_ADVISORY"
                    base_advisory["model"] = settings.snoc_copilot_llm_model
    except Exception as exc:  # noqa: BLE001
        logger.warning("BYO-LLM advisory call skipped/fallback to local synthesizer: %s", exc)
    return base_advisory


def generate_advisory_triage(
    db: Session,
    ticket_id: int,
    user: User,
    request_id: str,
) -> dict:
    """Generate an evidence-grounded advisory triage brief for a ticket (zero side-effects on containment)."""
    repo = SnocRepository(db)
    ticket = repo.get_ticket_by_id(ticket_id)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tiket tidak ditemukan")

    enforce_site_access(user, ticket.site_code)

    alerts = repo.list_alerts_for_ticket(ticket.id)
    try:
        enrich = json.loads(ticket.enrichment_json) if ticket.enrichment_json else {}
    except json.JSONDecodeError:
        enrich = {}

    asset = repo.get_asset_by_host(ticket.host)
    primary_rule = alerts[0].rule_id if alerts else ""
    ledger_match = repo.find_latest_ledger_recall(ticket.site_code, primary_rule, ticket.host)

    advisory = _build_local_advisory(ticket, alerts, enrich, asset, ledger_match)
    advisory = _try_optional_byo_llm(advisory, ticket)
    advisory.update(
        {
            "ticket_id": ticket.id,
            "ticket_code": ticket.ticket_code,
            "site_code": ticket.site_code,
            "advisory_only": True,
            "auto_block_executed": False,
        }
    )

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=ticket.site_code,
        action="COPILOT_TRIAGE_GENERATED",
        resource_type="TICKET",
        resource_id=ticket.ticket_code,
        outcome="SUCCESS",
        details={"engine": advisory["engine"], "alerts_analyzed": len(alerts), "advisory_only": True},
    )
    db.commit()
    return advisory
