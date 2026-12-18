"""
Declarative YAML Workflow Engine (inspired by Keep AIOps & StackStorm).
Evaluates incoming alerts against `workflows/snoc_playbooks.yml` and executes
configured enrichment steps + guarded action recommendations.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.adapters.enrichment_adapters import NocAutoDiagnosticAdapter, ThreatIntelAdapter
from backend.config import get_settings
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import WebhookAlertIn

WORKFLOW_FILE = Path(__file__).resolve().parent.parent.parent / "workflows" / "snoc_playbooks.yml"
ALLOWED_WORKFLOW_STEPS = {"threat_intel_lookup", "noc_readonly_diagnostics", "historical_ledger_recall"}
ALLOWED_GUARDRAIL_ACTIONS = {
    "BLOCK_IP_FORTIGATE",
    "BLOCK_IP_MIKROTIK",
    "BLOCK_IP_CLOUDFLARE_WAF",
    "ISOLATE_CLOUD_INSTANCE",
    "ISOLATE_HOST_EDR",
    "DISABLE_AD_ACCOUNT",
}


def _resolve_workflow_file() -> Path:
    custom = get_settings().snoc_workflows_path.strip()
    return Path(custom) if custom else WORKFLOW_FILE


def get_raw_yaml() -> str:
    """Return raw YAML source for audit & dashboard inspection."""
    wf_file = _resolve_workflow_file()
    if not wf_file.exists():
        if WORKFLOW_FILE.exists():
            return WORKFLOW_FILE.read_text(encoding="utf-8")
        return "version: '1.0'\nworkflows: []\n"
    return wf_file.read_text(encoding="utf-8")


def load_workflows() -> list[dict[str, Any]]:
    """Parse enabled declarative playbooks safely with yaml.safe_load."""
    wf_file = _resolve_workflow_file()
    source = wf_file if wf_file.exists() else WORKFLOW_FILE
    if not source.exists():
        return []
    parsed = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    return [wf for wf in parsed.get("workflows", []) if wf.get("enabled", True)]


def evaluate_workflows(db: Session, payload: WebhookAlertIn, workflows_override: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Match alert against YAML workflows and run enrichment / recall steps."""
    workflows = workflows_override if workflows_override is not None else load_workflows()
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


def validate_workflows_yaml(raw_yaml: str) -> list[dict[str, Any]]:
    """Parse and strictly validate SNOC playbook YAML structure before save or dry-run."""
    code_422 = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=code_422, detail=f"Sintaks YAML tidak valid: {exc}") from exc

    if not isinstance(parsed, dict) or not isinstance(parsed.get("workflows"), list):
        raise HTTPException(status_code=code_422, detail="YAML harus berupa object dengan daftar 'workflows'")

    seen_ids: set[str] = set()
    enabled_workflows: list[dict[str, Any]] = []
    for idx, wf in enumerate(parsed["workflows"]):
        if not isinstance(wf, dict):
            raise HTTPException(status_code=code_422, detail=f"Workflow index #{idx} harus berupa object")
        wf_id = str(wf.get("id", "")).strip()
        wf_name = str(wf.get("name", "")).strip()
        if not wf_id or not wf_name:
            raise HTTPException(status_code=code_422, detail=f"Workflow #{idx} wajib memiliki 'id' dan 'name'")
        if wf_id in seen_ids:
            raise HTTPException(status_code=code_422, detail=f"Duplikat workflow id: {wf_id}")
        seen_ids.add(wf_id)

        trig = wf.get("trigger")
        if not isinstance(trig, dict):
            raise HTTPException(status_code=code_422, detail=f"Workflow '{wf_id}' wajib memiliki section 'trigger'")
        src_type = trig.get("source_type")
        if src_type and src_type not in {"NOC", "SOC"}:
            raise HTTPException(status_code=code_422, detail=f"Workflow '{wf_id}': source_type harus NOC atau SOC")
        min_level = int(trig.get("min_level", 1))
        if min_level < 1 or min_level > 15:
            raise HTTPException(status_code=code_422, detail=f"Workflow '{wf_id}': min_level harus antara 1 dan 15")

        steps = wf.get("steps") or []
        if not isinstance(steps, list) or any(s not in ALLOWED_WORKFLOW_STEPS for s in steps):
            raise HTTPException(
                status_code=code_422,
                detail=f"Workflow '{wf_id}': steps hanya boleh berisi {sorted(ALLOWED_WORKFLOW_STEPS)}",
            )

        g_act = wf.get("guarded_action")
        if g_act is not None:
            if not isinstance(g_act, dict):
                raise HTTPException(status_code=code_422, detail=f"Workflow '{wf_id}': guarded_action harus object")
            act_type = g_act.get("action_type", "BLOCK_IP_FORTIGATE")
            if act_type not in ALLOWED_GUARDRAIL_ACTIONS:
                raise HTTPException(status_code=code_422, detail=f"Workflow '{wf_id}': action_type '{act_type}' tidak diizinkan")
            ttl = int(g_act.get("ttl_hours", 4))
            if ttl < 1 or ttl > 72:
                raise HTTPException(status_code=code_422, detail=f"Workflow '{wf_id}': ttl_hours harus antara 1 dan 72")

        if wf.get("enabled", True):
            enabled_workflows.append(wf)

    return enabled_workflows


def save_workflows_yaml(
    db: Session,
    raw_yaml: str,
    actor: User,
    request_id: str,
    target_path: Path | None = None,
) -> dict[str, Any]:
    """Validate and atomically persist updated playbooks YAML (Manager only) with audit trail."""
    resolved_target = target_path or _resolve_workflow_file()
    enabled_workflows = validate_workflows_yaml(raw_yaml)
    resolved_target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = resolved_target.with_suffix(".yml.tmp")
    normalized = raw_yaml.rstrip() + "\n"
    tmp_path.write_text(normalized, encoding="utf-8")
    tmp_path.replace(resolved_target)

    SnocRepository(db).write_audit_log(
        request_id=request_id,
        actor_email=actor.email,
        actor_role=actor.role,
        site_code=actor.site_code,
        action="PLAYBOOK_YAML_UPDATED",
        resource_type="WORKFLOW_YAML",
        resource_id=resolved_target.name,
        outcome="SUCCESS",
        details={"enabled_workflows": [w["id"] for w in enabled_workflows], "bytes": len(normalized)},
    )
    db.commit()
    return {"status": "saved", "workflows": enabled_workflows, "raw_yaml": normalized}


def dry_run_workflows(db: Session, payload: WebhookAlertIn, raw_yaml: str | None = None) -> dict[str, Any]:
    """Evaluate sample alert against candidate or live YAML playbooks with zero DB mutations."""
    workflows_override = validate_workflows_yaml(raw_yaml) if raw_yaml and raw_yaml.strip() else None
    evaluation = evaluate_workflows(db, payload, workflows_override=workflows_override)
    return {
        "dry_run": True,
        "alert": {
            "site_code": payload.site_code,
            "host": payload.host,
            "source_type": payload.source_type,
            "rule_id": payload.rule_id,
            "rule_level": payload.rule_level,
        },
        **evaluation,
    }
