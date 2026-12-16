"""SNOC telemetry ingestion (HMAC-authenticated) and ticket management routes."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import TicketOut, TicketStatusUpdateIn, WebhookAlertIn
from backend.security import enforce_site_access, get_current_user, verify_webhook_hmac
from backend.services.ops_audit_service import get_dashboard_summary
from backend.services.snoc_engine import ingest_alert, update_ticket_status

router = APIRouter(prefix="/api/v1", tags=["snoc"])


@router.get("/dashboard/summary")
def dashboard_summary(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return get_dashboard_summary(db, current_user, requested_site=site)


@router.post("/ingest/alert", status_code=status.HTTP_202_ACCEPTED)
async def webhook_ingest_alert(request: Request, db: Session = Depends(get_db)) -> dict:
    raw_body = await request.body()
    verify_webhook_hmac(
        raw_body,
        request.headers.get("X-Webhook-Signature"),
        request.headers.get("X-Webhook-Timestamp"),
        source_header=request.headers.get("X-Webhook-Source"),
    )
    try:
        payload = WebhookAlertIn.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail=exc.errors())

    request_id = getattr(request.state, "request_id", "webhook")
    return ingest_alert(db, payload, request_id=request_id)


@router.get("/tickets", response_model=list[TicketOut])
def list_tickets(
    site: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = Query(default=None, max_length=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_tickets(
        site_scope=current_user.site_code,
        requested_site=site,
        severity=severity,
        category=category,
        status=status_filter,
        search=search,
    )


@router.get("/tickets/{ticket_id}")
def get_ticket_detail(
    ticket_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    repo = SnocRepository(db)
    ticket = repo.get_ticket_by_id(ticket_id)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tiket tidak ditemukan")

    enforce_site_access(current_user, ticket.site_code)
    alerts = repo.list_alerts_for_ticket(ticket.id)
    return {
        "ticket": TicketOut.model_validate(ticket),
        "alerts": [
            {
                "id": a.id,
                "external_id": a.external_id,
                "source_type": a.source_type,
                "source_tool": a.source_tool,
                "src_ip": a.src_ip,
                "rule_id": a.rule_id,
                "rule_level": a.rule_level,
                "title": a.title,
                "raw_summary": a.raw_summary,
                "is_duplicate": a.is_duplicate,
                "created_at": a.created_at,
            }
            for a in alerts[:25]
        ],
    }


@router.patch("/tickets/{ticket_id}/status", response_model=TicketOut)
def patch_ticket_status(
    ticket_id: int,
    payload: TicketStatusUpdateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "req")
    return update_ticket_status(db, ticket_id, payload.status, current_user, request_id)
