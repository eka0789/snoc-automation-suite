"""SNOC-Flow v7.0 Routes: Real Analytics, CMDB Topology, Advisory AI Triage Copilot & Escalation Policies."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import EscalationPolicy, User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import EscalationPolicyCreateIn, EscalationPolicyOut, EscalationPolicyUpdateIn
from backend.security import get_current_user, require_roles
from backend.services.copilot_service import generate_advisory_triage
from backend.services.v7_analytics_service import get_analytics_overview, get_cmdb_topology

router = APIRouter(prefix="/api/v1", tags=["v7-operations"])


@router.get("/analytics/overview")
def analytics_overview(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return get_analytics_overview(db, current_user, requested_site=site)


@router.get("/ops/topology")
def cmdb_topology(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return get_cmdb_topology(db, current_user, requested_site=site)


@router.post("/tickets/{ticket_id}/copilot-triage")
def run_advisory_copilot(
    ticket_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "copilot")
    return generate_advisory_triage(db, ticket_id, current_user, request_id)


@router.get("/ops/escalation-policies", response_model=list[EscalationPolicyOut])
def list_escalation_policies(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[EscalationPolicy]:
    return SnocRepository(db).list_escalation_policies(site_scope=current_user.site_code)


@router.post("/ops/escalation-policies", response_model=EscalationPolicyOut, status_code=status.HTTP_201_CREATED)
def create_escalation_policy(
    payload: EscalationPolicyCreateIn,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> EscalationPolicy:
    if not (payload.tier1_minutes <= payload.tier2_minutes <= payload.tier3_minutes):
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="Urutan eskalasi harus Tier 1 <= Tier 2 <= Tier 3 menit",
        )
    policy = EscalationPolicy(
        name=payload.name,
        site_code=payload.site_code,
        severity=payload.severity,
        tier1_minutes=payload.tier1_minutes,
        tier2_minutes=payload.tier2_minutes,
        tier3_minutes=payload.tier3_minutes,
        notify_channels=payload.notify_channels,
        is_enabled=payload.is_enabled,
        updated_by=manager.email,
    )
    db.add(policy)
    db.flush()
    SnocRepository(db).write_audit_log(
        request_id=getattr(request.state, "request_id", "esc-create"),
        actor_email=manager.email,
        actor_role=manager.role,
        site_code=manager.site_code,
        action="ESCALATION_POLICY_CREATED",
        resource_type="ESCALATION_POLICY",
        resource_id=str(policy.id),
        outcome="SUCCESS",
        details={"name": policy.name, "site_code": policy.site_code, "severity": policy.severity},
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.patch("/ops/escalation-policies/{policy_id}", response_model=EscalationPolicyOut)
def update_escalation_policy(
    policy_id: int,
    payload: EscalationPolicyUpdateIn,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> EscalationPolicy:
    repo = SnocRepository(db)
    policy = repo.get_escalation_policy_by_id(policy_id)
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Kebijakan eskalasi tidak ditemukan")

    if payload.name is not None:
        policy.name = payload.name
    if payload.tier1_minutes is not None:
        policy.tier1_minutes = payload.tier1_minutes
    if payload.tier2_minutes is not None:
        policy.tier2_minutes = payload.tier2_minutes
    if payload.tier3_minutes is not None:
        policy.tier3_minutes = payload.tier3_minutes
    if payload.notify_channels is not None:
        policy.notify_channels = payload.notify_channels
    if payload.is_enabled is not None:
        policy.is_enabled = payload.is_enabled

    if not (policy.tier1_minutes <= policy.tier2_minutes <= policy.tier3_minutes):
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="Urutan eskalasi harus Tier 1 <= Tier 2 <= Tier 3 menit",
        )
    policy.updated_by = manager.email
    repo.write_audit_log(
        request_id=getattr(request.state, "request_id", "esc-update"),
        actor_email=manager.email,
        actor_role=manager.role,
        site_code=manager.site_code,
        action="ESCALATION_POLICY_UPDATED",
        resource_type="ESCALATION_POLICY",
        resource_id=str(policy.id),
        outcome="SUCCESS",
        details={"is_enabled": policy.is_enabled},
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.delete("/ops/escalation-policies/{policy_id}")
def delete_escalation_policy(
    policy_id: int,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    repo = SnocRepository(db)
    policy = repo.get_escalation_policy_by_id(policy_id)
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Kebijakan eskalasi tidak ditemukan")
    name = policy.name
    db.delete(policy)
    repo.write_audit_log(
        request_id=getattr(request.state, "request_id", "esc-del"),
        actor_email=manager.email,
        actor_role=manager.role,
        site_code=manager.site_code,
        action="ESCALATION_POLICY_DELETED",
        resource_type="ESCALATION_POLICY",
        resource_id=str(policy_id),
        outcome="SUCCESS",
        details={"name": name},
    )
    db.commit()
    return {"status": "deleted", "id": policy_id}
