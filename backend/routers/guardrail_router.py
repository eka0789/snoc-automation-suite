"""Guardrail approval queue and Allowlist inspection endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    AllowlistCreateIn,
    AllowlistEntryOut,
    GuardrailActionOut,
    GuardrailDecisionIn,
    GuardrailRequestIn,
)
from backend.security import get_current_user, require_roles
from backend.services.snoc_engine import (
    add_allowlist_entry,
    decide_guardrail_action,
    delete_allowlist_entry,
    request_guardrail_action,
)

router = APIRouter(prefix="/api/v1", tags=["guardrails"])


@router.get("/guardrails", response_model=list[GuardrailActionOut])
def list_guardrails(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_guardrails(site_scope=current_user.site_code, requested_site=site)


@router.post("/guardrails/request", response_model=GuardrailActionOut, status_code=status.HTTP_201_CREATED)
def create_guardrail_request(
    payload: GuardrailRequestIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "req")
    return request_guardrail_action(db, payload, current_user, request_id)


@router.post("/guardrails/{guardrail_id}/decision", response_model=GuardrailActionOut)
def decide_guardrail(
    guardrail_id: int,
    payload: GuardrailDecisionIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "req")
    return decide_guardrail_action(db, guardrail_id, payload, current_user, request_id)


@router.get("/allowlist", response_model=list[AllowlistEntryOut])
def list_allowlist(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_allowlist()


@router.post("/allowlist", response_model=AllowlistEntryOut, status_code=status.HTTP_201_CREATED)
def create_allowlist(
    payload: AllowlistCreateIn,
    request: Request,
    current_user: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "req")
    return add_allowlist_entry(db, payload, current_user, request_id)


@router.delete("/allowlist/{entry_id}")
def remove_allowlist(
    entry_id: int,
    request: Request,
    current_user: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "req")
    return delete_allowlist_entry(db, entry_id, current_user, request_id)
