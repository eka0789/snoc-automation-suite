"""Universal Connector Hub Routes: Connector Registry, Health Test, Dynamic Ingest, Cloud CMDB & ITSM Sync."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.routers.enterprise_router import _extract_machine_auth
from backend.schemas import (
    CloudCmdbSyncIn,
    ConnectorCreateIn,
    ConnectorOut,
    ConnectorUpdateIn,
    ItsmSyncIn,
)
from backend.security import get_current_user
from backend.services.connector_service import (
    create_connector,
    delete_connector,
    ingest_via_dynamic_connector,
    serialize_connector,
    sync_cloud_cmdb_inventory,
    sync_itsm_ticket_status,
    test_connector_health,
    update_connector,
)

router = APIRouter(prefix="/api/v1", tags=["connectors-v6"])


@router.get("/connectors", response_model=list[ConnectorOut])
def get_connectors(
    category: Optional[str] = Query(default=None),
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    repo = SnocRepository(db)
    recs = repo.list_connectors(current_user.site_code, category=category, requested_site=site)
    return [serialize_connector(r) for r in recs]


@router.post("/connectors", response_model=ConnectorOut, status_code=status.HTTP_201_CREATED)
def post_connector(
    payload: ConnectorCreateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "conn-create")
    rec = create_connector(db, payload, current_user, request_id)
    return serialize_connector(rec)


@router.patch("/connectors/{connector_id}", response_model=ConnectorOut)
def patch_connector(
    connector_id: int,
    payload: ConnectorUpdateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "conn-update")
    rec = update_connector(db, connector_id, payload, current_user, request_id)
    return serialize_connector(rec)


@router.delete("/connectors/{connector_id}")
def remove_connector(
    connector_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "conn-del")
    return delete_connector(db, connector_id, current_user, request_id)


@router.post("/connectors/{connector_id}/test", response_model=ConnectorOut)
def post_test_connector(
    connector_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "conn-test")
    rec = test_connector_health(db, connector_id, current_user, request_id)
    return serialize_connector(rec)


@router.post("/ingest/connector/{slug}", status_code=status.HTTP_202_ACCEPTED)
async def ingest_dynamic_connector(
    slug: str,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    raw_body = await request.body()
    actor_email, _, _ = _extract_machine_auth(
        request,
        raw_body,
        db,
        required_scope="ingest:alert",
        hmac_source=slug,
    )
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail="Payload JSON tidak valid") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail="Payload JSON harus berupa object")
    request_id = getattr(request.state, "request_id", "conn-ingest")
    return ingest_via_dynamic_connector(db, slug, parsed, actor_email, request_id)


@router.post("/ingest/cloud-cmdb/{provider}", status_code=status.HTTP_200_OK)
async def ingest_cloud_cmdb(
    provider: str,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    raw_body = await request.body()
    actor_email, actor_role, site_scope = _extract_machine_auth(
        request,
        raw_body,
        db,
        required_scope="sync:cmdb",
        hmac_source=f"cloud-cmdb-{provider}",
    )
    try:
        batch = CloudCmdbSyncIn.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail=str(exc)) from exc
    request_id = getattr(request.state, "request_id", "cloud-cmdb")
    return sync_cloud_cmdb_inventory(db, provider, batch.resources, actor_email, actor_role, site_scope, request_id)


@router.post("/ingest/itsm-sync", status_code=status.HTTP_200_OK)
async def ingest_itsm_sync(
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    raw_body = await request.body()
    actor_email, _, site_scope = _extract_machine_auth(
        request,
        raw_body,
        db,
        required_scope="ingest:alert",
        hmac_source="itsm-sync",
    )
    try:
        payload = ItsmSyncIn.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail=str(exc)) from exc
    request_id = getattr(request.state, "request_id", "itsm-sync")
    return sync_itsm_ticket_status(db, payload, actor_email, site_scope, request_id)
