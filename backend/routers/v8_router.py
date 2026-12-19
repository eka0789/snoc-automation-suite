"""SNOC-Flow v8.0 Routes: MITRE ATT&CK, Triage TP/FP & Tuning, Threat Hunting, Public Asset Drift, Monthly Report, Call-Tree & Service Requests."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import User
from backend.schemas import (
    AlertOut,
    EscalationContactCreateIn,
    EscalationContactOut,
    PublicAssetCreateIn,
    PublicAssetOut,
    PublicAssetScanIn,
    PurpleTeamTestIn,
    ServiceRequestCreateIn,
    ServiceRequestOut,
    ServiceRequestUpdateIn,
    TicketOut,
    TicketTriageUpdateIn,
)
from backend.security import get_current_user, require_roles
from backend.services.soc_maturity_service import (
    accept_public_asset_baseline,
    create_call_tree_contact,
    create_public_asset_monitor,
    create_service_request,
    delete_call_tree_contact,
    generate_monthly_soc_report,
    get_mitre_coverage_matrix,
    get_siem_rule_tuning_report,
    hunt_raw_alerts,
    list_call_tree,
    list_public_assets,
    list_service_requests,
    run_purple_team_detection_test,
    scan_public_asset_monitors,
    update_service_request,
    update_ticket_triage,
)

router = APIRouter(prefix="/api/v1", tags=["soc-maturity-v8"])


@router.patch("/tickets/{ticket_id}/triage", response_model=TicketOut)
def patch_ticket_triage(
    ticket_id: int,
    payload: TicketTriageUpdateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "triage-update")
    return update_ticket_triage(db, ticket_id, payload, current_user, request_id)


@router.get("/soc/mitre-matrix")
def mitre_matrix(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return get_mitre_coverage_matrix(db, current_user.site_code, requested_site=site)


@router.get("/soc/rule-tuning")
def siem_rule_tuning(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return get_siem_rule_tuning_report(db, current_user.site_code, requested_site=site)


@router.get("/soc/hunt/alerts", response_model=list[AlertOut])
def threat_hunt_alerts(
    site: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    src_ip: Optional[str] = Query(default=None),
    host: Optional[str] = Query(default=None),
    rule_id: Optional[str] = Query(default=None),
    mitre: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=250),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return hunt_raw_alerts(
        db,
        current_user.site_code,
        requested_site=site,
        q=q,
        src_ip=src_ip,
        host=host,
        rule_id=rule_id,
        mitre=mitre,
        limit=limit,
    )


@router.post("/soc/detection-test")
def purple_team_detection_test(
    payload: PurpleTeamTestIn,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    return run_purple_team_detection_test(db, current_user, hypothesis_ids=payload.hypothesis_ids)


@router.get("/soc/public-assets", response_model=list[PublicAssetOut])
def get_public_assets(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return list_public_assets(db, current_user.site_code, requested_site=site)


@router.post("/soc/public-assets", response_model=PublicAssetOut, status_code=status.HTTP_201_CREATED)
def add_public_asset(
    payload: PublicAssetCreateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "pub-asset-create")
    return create_public_asset_monitor(db, payload, current_user, request_id)


@router.post("/soc/public-assets/scan")
def trigger_public_asset_scan(
    payload: PublicAssetScanIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "pub-asset-scan")
    return scan_public_asset_monitors(
        db,
        current_user,
        request_id,
        requested_site=payload.site_code,
        simulate_drift_id=payload.simulate_drift_id,
    )


@router.post("/soc/public-assets/{asset_id}/accept-baseline", response_model=PublicAssetOut)
def accept_baseline(
    asset_id: int,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "pub-asset-baseline")
    return accept_public_asset_baseline(db, asset_id, current_user, request_id)


@router.get("/soc/reports/monthly")
def monthly_soc_report(
    month: Optional[str] = Query(default=None),
    site: Optional[str] = Query(default=None),
    format: str = Query(default="json"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = generate_monthly_soc_report(db, current_user, month=month, requested_site=site)
    if format.lower() == "markdown":
        filename = f"snoc-monthly-soc-report-{report['month']}.md"
        return Response(
            content=report["markdown"],
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    return report


@router.get("/soc/call-tree", response_model=list[EscalationContactOut])
def get_call_tree(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return list_call_tree(db, current_user.site_code, requested_site=site)


@router.post("/soc/call-tree", response_model=EscalationContactOut, status_code=status.HTTP_201_CREATED)
def add_call_tree_contact(
    payload: EscalationContactCreateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "calltree-create")
    return create_call_tree_contact(db, payload, current_user, request_id)


@router.delete("/soc/call-tree/{contact_id}")
def remove_call_tree_contact(
    contact_id: int,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "calltree-delete")
    return delete_call_tree_contact(db, contact_id, current_user, request_id)


@router.get("/soc/service-requests", response_model=list[ServiceRequestOut])
def get_service_requests(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return list_service_requests(db, current_user.site_code, requested_site=site)


@router.post("/soc/service-requests", response_model=ServiceRequestOut, status_code=status.HTTP_201_CREATED)
def add_service_request(
    payload: ServiceRequestCreateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "sr-create")
    return create_service_request(db, payload, current_user, request_id)


@router.patch("/soc/service-requests/{req_id}", response_model=ServiceRequestOut)
def patch_service_request(
    req_id: int,
    payload: ServiceRequestUpdateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "sr-update")
    return update_service_request(db, req_id, payload, current_user, request_id)
