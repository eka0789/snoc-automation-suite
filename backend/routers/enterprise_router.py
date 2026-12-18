"""Enterprise v5.0 Routes: Real-Time SSE Stream, 1-Click PIR, Change Mgmt, Shadow IT, API Keys, Async Queue, WORM Audit & SSO."""

from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database import get_db
from backend.events import event_hub, format_sse_frame
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    ChangeCreateIn,
    ChangeOut,
    ChangeUpdateIn,
    CmdbSyncBatchIn,
    ServiceApiKeyCreateIn,
    ServiceApiKeyOut,
    ShadowAssetOut,
    ShadowOnboardIn,
    WebhookAlertIn,
)
from backend.security import get_current_user, require_roles, verify_webhook_hmac
from backend.services.enterprise_service import (
    create_change_record,
    create_service_api_key,
    export_worm_audit_archive,
    onboard_shadow_asset,
    revoke_service_api_key,
    sync_cmdb_assets,
    update_change_record,
    verify_service_api_key,
)
from backend.services.ingest_queue import drain_ingest_queue, enqueue_alert_payload
from backend.services.pir_service import generate_ticket_pir

router = APIRouter(prefix="/api/v1", tags=["enterprise-v5"])


def _extract_machine_auth(
    request: Request,
    raw_body: bytes,
    db: Session,
    required_scope: str,
    hmac_source: str,
) -> tuple[str, str, str]:
    """Authenticate machine endpoint via Scoped Service API Key OR Webhook HMAC."""
    api_key_hdr = request.headers.get("X-API-Key", "").strip()
    if api_key_hdr:
        key_rec = verify_service_api_key(db, api_key_hdr, required_scope=required_scope)
        if not key_rec:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service API Key tidak valid atau kurang scope")
        return f"apikey:{key_rec.key_prefix}@transcosmos.local", "SYSTEM_CI", key_rec.site_code

    verify_webhook_hmac(
        raw_body,
        request.headers.get("X-Webhook-Signature"),
        request.headers.get("X-Webhook-Timestamp"),
        source_header=request.headers.get("X-Webhook-Source") or hmac_source,
    )
    return f"hmac:{hmac_source}@transcosmos.local", "SYSTEM_CI", "ALL"


# --- 1. Real-Time SSE Event Stream ---
@router.get("/events/stream")
async def stream_snoc_events(
    request: Request,
    once: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
) -> StreamingResponse:
    """Stream real-time incident & change events isolated by user site scope."""
    queue, _loop = event_hub.subscribe(current_user.site_code)

    async def event_generator():
        try:
            yield format_sse_frame(
                "connected",
                {
                    "site_scope": current_user.site_code,
                    "role": current_user.role,
                    "subscribers": event_hub.subscriber_count(),
                },
            )
            if once:
                return
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield format_sse_frame(event["type"], event)
                except asyncio.TimeoutError:
                    yield format_sse_frame("heartbeat", {"ok": True})
        finally:
            event_hub.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- 2. 1-Click Post-Incident Report (PIR) ---
@router.get("/tickets/{ticket_id}/pir")
def get_ticket_pir(
    ticket_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return generate_ticket_pir(db, ticket_id, current_user)


@router.get("/tickets/{ticket_id}/pir/download")
def download_ticket_pir(
    ticket_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    pir = generate_ticket_pir(db, ticket_id, current_user)
    filename = f"PIR-{pir['ticket_code']}.md"
    return Response(
        content=pir["markdown_report"],
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --- 3. ITIL Change Management & CI/CD Webhook ---
@router.get("/changes", response_model=list[ChangeOut])
def list_changes(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return SnocRepository(db).list_changes(site_scope=current_user.site_code, requested_site=site)


@router.post("/changes", response_model=ChangeOut, status_code=status.HTTP_201_CREATED)
def create_change(
    payload: ChangeCreateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "chg-create")
    return create_change_record(
        db,
        payload,
        actor_email=current_user.email,
        actor_role=current_user.role,
        site_scope=current_user.site_code,
        request_id=request_id,
    )


@router.patch("/changes/{change_id}", response_model=ChangeOut)
def patch_change(
    change_id: int,
    payload: ChangeUpdateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "chg-patch")
    return update_change_record(db, change_id, payload, current_user, request_id)


@router.post("/ingest/change", response_model=ChangeOut, status_code=status.HTTP_201_CREATED)
async def ingest_cicd_change(request: Request, db: Session = Depends(get_db)) -> object:
    """Machine endpoint for CI/CD (GitHub Actions/Ansible) to record deploys for Change Correlation."""
    raw_body = await request.body()
    actor_email, actor_role, site_scope = _extract_machine_auth(
        request, raw_body, db, required_scope="record:change", hmac_source="cicd"
    )
    try:
        payload = ChangeCreateIn.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=exc.errors(),
        )
    request_id = getattr(request.state, "request_id", "chg-ingest")
    return create_change_record(
        db,
        payload,
        actor_email=actor_email,
        actor_role=actor_role,
        site_scope=site_scope,
        request_id=request_id,
    )


# --- 4. CMDB Auto-Discovery & Shadow IT ---
@router.post("/cmdb/sync")
async def cmdb_discovery_sync(request: Request, db: Session = Depends(get_db)) -> dict:
    """Sync assets from user session (Supervisor/Manager), Service API Key, or HMAC."""
    raw_body = await request.body()
    actor_email: str
    actor_role: str
    site_scope: str

    if request.headers.get("X-API-Key") or request.headers.get("X-Webhook-Signature"):
        actor_email, actor_role, site_scope = _extract_machine_auth(
            request, raw_body, db, required_scope="sync:cmdb", hmac_source="cmdb"
        )
    else:
        user = get_current_user(request, db)
        if user.role not in {"SUPERVISOR", "MANAGER"}:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya Supervisor/Manager yang berwenang sync CMDB")
        actor_email, actor_role, site_scope = user.email, user.role, user.site_code

    try:
        batch = CmdbSyncBatchIn.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=exc.errors(),
        )
    request_id = getattr(request.state, "request_id", "cmdb-sync")
    return sync_cmdb_assets(
        db,
        items=batch.assets,
        source_tool=batch.source_tool,
        actor_email=actor_email,
        actor_role=actor_role,
        site_scope=site_scope,
        request_id=request_id,
    )


@router.get("/ops/shadow-assets", response_model=list[ShadowAssetOut])
def list_shadow_assets(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return SnocRepository(db).list_shadow_assets(site_scope=current_user.site_code, requested_site=site)


@router.post("/ops/shadow-assets/{shadow_id}/onboard")
def onboard_shadow(
    shadow_id: int,
    payload: ShadowOnboardIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "shadow-onboard")
    asset = onboard_shadow_asset(db, shadow_id, payload, current_user, request_id)
    return {"status": "onboarded", "asset_id": asset.id, "hostname": asset.hostname}


# --- 5. Async Event Ingestion Queue & Worker Drain ---
@router.post("/ingest/alert/async", status_code=status.HTTP_202_ACCEPTED)
async def async_webhook_ingest(request: Request, db: Session = Depends(get_db)) -> dict:
    raw_body = await request.body()
    actor_email, _, _ = _extract_machine_auth(
        request, raw_body, db, required_scope="ingest:alert", hmac_source="async"
    )
    try:
        payload = WebhookAlertIn.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=exc.errors(),
        )
    return enqueue_alert_payload(payload.model_dump(), source_label=actor_email)


@router.post("/ops/queue/drain")
def manual_drain_queue(
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "queue-drain")
    return drain_ingest_queue(db, max_items=100, request_id=request_id)


# --- 6. Scoped Service API Keys (Manager Only) ---
@router.get("/auth/api-keys", response_model=list[ServiceApiKeyOut])
def list_service_api_keys(
    _manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> list:
    return SnocRepository(db).list_api_keys()


@router.post("/auth/api-keys", status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ServiceApiKeyCreateIn,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "apikey-create")
    rec, plaintext_key = create_service_api_key(db, payload, manager, request_id)
    return {
        "api_key": ServiceApiKeyOut.model_validate(rec),
        "plaintext_token": plaintext_key,
        "warning": "Simpan token ini sekarang; hanya hash SHA-256 yang disimpan di server.",
    }


@router.delete("/auth/api-keys/{key_id}", response_model=ServiceApiKeyOut)
def revoke_api_key(
    key_id: int,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "apikey-revoke")
    return revoke_service_api_key(db, key_id, manager, request_id)


# --- 7. WORM Audit Archive Export & Enterprise SSO Readiness ---
@router.get("/ops/audit-archive/export")
def download_worm_audit_archive(
    _manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    res = export_worm_audit_archive(db, out_dir=None)
    return res


@router.get("/auth/sso/providers")
def get_sso_provider_metadata() -> dict:
    settings = get_settings()
    return {
        "oidc_enabled": settings.snoc_oidc_enabled,
        "oidc_jwks_configured": bool(settings.snoc_oidc_jwks_url.strip()),
        "issuer_url": settings.snoc_oidc_issuer_url if settings.snoc_oidc_enabled else "",
        "role_claim": settings.snoc_oidc_role_claim,
        "group_role_mapping": settings.oidc_group_map,
    }
