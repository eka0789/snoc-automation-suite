"""
Declarative YAML Workflow Engine (inspired by Keep AIOps & StackStorm).
Evaluates incoming alerts against `workflows/snoc_playbooks.yml` and executes
configured enrichment steps + guarded action recommendations.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from sqlalchemy.orm import Session

from backend.adapters.enrichment_adapters import NocAutoDiagnosticAdapter, ThreatIntelAdapter
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import WebhookAlertIn

WORKFLOW_FILE = Path(__file__).resolve().parent.parent.parent / "workflows" / "snoc_playbooks.yml"


def get_raw_yaml() -> str:
    """Return raw YAML source for audit & dashboard inspection."""
    if not WORKFLOW_FILE.exists():
        return "version: '1.0'\nworkflows: []\n"
    return WORKFLOW_FILE.read_text(encoding="utf-8")


def load_workflows() -> list[dict[str, Any]]:
    """Parse enabled declarative playbooks safely with yaml.safe_load."""
    if not WORKFLOW_FILE.exists():
        return []
    parsed = yaml.safe_load(WORKFLOW_FILE.read_text(encoding="utf-8")) or {}
    return [wf for wf in parsed.get("workflows", []) if wf.get("enabled", True)]


def evaluate_workflows(db: Session, payload: WebhookAlertIn) -> dict[str, Any]:
    """Match alert against YAML workflows and run enrichment / recall steps."""
    workflows = load_workflows()
    repo = SnocRepository(db)

    matched_ids: list[str] = []
    threat_intel: dict[str, Any] | None = None
    noc_diagnostics: dict[str, Any] | None = None
    historical_guidance: dict[str, Any] | None = None
    guardrail_proposal_spec: dict[str, Any] | None = None

    for wf in workflows:
        trig = wf.get("trigger", {})
        if trig.get("source_type") and trig["source_type"] != payload.source_type:
            continue
        allowed_rules = trig.get("rule_ids") or []
        if allowed_rules and payload.rule_id not in allowed_rules:
            continue
        if payload.rule_level < int(trig.get("min_level", 1)):
            continue

        matched_ids.append(wf["id"])
        steps = wf.get("steps", [])

        if "threat_intel_lookup" in steps and payload.src_ip and threat_intel is None:
            threat_intel = ThreatIntelAdapter.lookup_ip(payload.src_ip)

        if "noc_readonly_diagnostics" in steps and noc_diagnostics is None:
            noc_diagnostics = NocAutoDiagnosticAdapter.collect_readonly_snapshot(payload.host, payload.rule_id)

        if "historical_ledger_recall" in steps and historical_guidance is None:
            prior = repo.find_latest_ledger_recall(payload.site_code, payload.rule_id, payload.host)
            if prior:
                historical_guidance = {
                    "ledger_id": prior.id,
                    "from_ticket": prior.ticket_code,
                    "rule_id": prior.rule_id,
                    "root_cause_5whys": prior.root_cause_5whys,
                    "proven_resolution": prior.resolution_action,
                    "preventive_capa": prior.preventive_capa,
                    "recorded_by": prior.recorded_by,
                }

        g_act = wf.get("guarded_action", {})
        if g_act.get("propose_guardrail_block") and payload.src_ip:
            min_lvl = int(g_act.get("min_level_for_block", 12))
            min_score = int(g_act.get("min_abuse_score", 85))
            score = int(threat_intel["abuse_score"]) if threat_intel else 0
            if payload.rule_level >= min_lvl and score >= min_score:
                guardrail_proposal_spec = {
                    "workflow_id": wf["id"],
                    "action_type": g_act.get("action_type", "BLOCK_IP_FORTIGATE"),
                    "target": payload.src_ip,
                    "ttl_hours": int(g_act.get("ttl_hours", 12)),
                    "reason": f"YAML Playbook {wf['id']}: rule {payload.rule_id} (level {payload.rule_level}) + ThreatIntel score {score}/100",
                }

    return {
        "matched_workflows": matched_ids,
        "threat_intel": threat_intel,
        "noc_diagnostics": noc_diagnostics,
        "historical_guidance": historical_guidance,
        "guardrail_proposal_spec": guardrail_proposal_spec,
    }
