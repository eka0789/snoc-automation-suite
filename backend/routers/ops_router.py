"""Operations health, shift handover, ISO compliance report, audit logs, and simulator routes."""

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    AssetOut,
    AuditLogOut,
    CustomAlertSimIn,
    DeadLetterOut,
    DecisionLedgerCreateIn,
    DecisionLedgerOut,
    HandoverConfirmIn,
    HandoverCreateIn,
    HandoverOut,
    MaintenanceCreateIn,
    MaintenanceWindowOut,
    NotificationLogOut,
    WebhookAlertIn,
    WorkflowDryRunIn,
    WorkflowUpdateIn,
)
from backend.security import enforce_site_access, get_current_user, require_roles
from backend.services.ledger_service import (
    append_decision_entry,
    cancel_maintenance_window,
    create_maintenance_window,
    verify_ledger_chain,
)
from backend.services.ops_audit_service import (
    build_compliance_report,
    confirm_shift_handover,
    create_shift_handover,
)
from backend.services.simulator_service import reset_demo_environment, run_simulation
from backend.services.snoc_engine import ingest_alert
from backend.services.watchdog_service import replay_dlq_event, run_watchdog_cycle
from backend.services.workflow_engine import dry_run_workflows, get_raw_yaml, load_workflows, save_workflows_yaml

router = APIRouter(prefix="/api/v1", tags=["operations"])


@router.get("/ops/assets", response_model=list[AssetOut])
def list_assets(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_assets(site_scope=current_user.site_code, requested_site=site)


@router.get("/ops/handovers", response_model=list[HandoverOut])
def list_handovers(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_handovers(site_scope=current_user.site_code, requested_site=site)


@router.post("/ops/handovers", response_model=HandoverOut, status_code=status.HTTP_201_CREATED)
def create_handover(
    payload: HandoverCreateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "req")
    return create_shift_handover(db, payload, current_user, request_id)


@router.post("/ops/handovers/{handover_id}/confirm", response_model=HandoverOut)
def confirm_handover(
    handover_id: int,
    payload: HandoverConfirmIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "req")
    return confirm_shift_handover(db, handover_id, payload, current_user, request_id)


@router.get("/ops/compliance-report")
def get_compliance_report(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return build_compliance_report(db, current_user, requested_site=site)


@router.get("/ops/compliance-report/download")
def download_compliance_report(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    report = build_compliance_report(db, current_user, requested_site=site)
    return Response(
        content=report["markdown_report"],
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="snoc-compliance-report.md"'},
    )


@router.get("/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_audit_logs(site_scope=current_user.site_code, requested_site=site, limit=100)


@router.get("/ops/audit-integrity")
def verify_audit_integrity(
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    return SnocRepository(db).verify_audit_chain()


@router.post("/simulator/run/{case_id}")
def trigger_case_simulation(
    case_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "sim")
    return run_simulation(db, case_id, current_user, request_id)


@router.post("/simulator/reset")
def reset_demo(
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "reset")
    return reset_demo_environment(db, current_user, request_id)


@router.post("/simulator/custom-alert", status_code=status.HTTP_202_ACCEPTED)
def custom_telemetry_playground(
    payload: CustomAlertSimIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    enforce_site_access(current_user, payload.site_code)
    request_id = getattr(request.state, "request_id", "custom-sim")
    webhook_payload = WebhookAlertIn(
        external_id=f"PLAY-{uuid.uuid4().hex[:8]}",
        **payload.model_dump(),
    )
    return ingest_alert(db, webhook_payload, request_id=request_id, actor_email=current_user.email)


@router.post("/ops/watchdog/run")
def manual_watchdog_trigger(
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "watchdog")
    return run_watchdog_cycle(db, request_id=request_id, actor_email=current_user.email)


@router.get("/ops/dlq", response_model=list[DeadLetterOut])
def list_dlq_events(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_dlq_events(site_scope=current_user.site_code, requested_site=site)


@router.post("/ops/dlq/{dlq_id}/replay", response_model=DeadLetterOut)
def replay_dlq(
    dlq_id: int,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "dlq-replay")
    return replay_dlq_event(db, dlq_id, current_user, request_id)


@router.get("/ops/notifications", response_model=list[NotificationLogOut])
def list_notification_logs(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_notifications(site_scope=current_user.site_code, requested_site=site, limit=40)


@router.get("/workflows")
def list_declarative_workflows(current_user: User = Depends(get_current_user)) -> dict:
    return {
        "workflows": load_workflows(),
        "raw_yaml": get_raw_yaml(),
    }


@router.put("/workflows")
def update_declarative_workflows(
    payload: WorkflowUpdateIn,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "wf-save")
    return save_workflows_yaml(db, payload.raw_yaml, manager, request_id)


@router.post("/workflows/dry-run")
def test_declarative_workflows(
    payload: WorkflowDryRunIn,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    enforce_site_access(current_user, payload.alert.site_code)
    alert_in = WebhookAlertIn(external_id="DRYRUN-PREVIEW", **payload.alert.model_dump())
    return dry_run_workflows(db, alert_in, raw_yaml=payload.raw_yaml)


@router.get("/ops/maintenance", response_model=list[MaintenanceWindowOut])
def list_maintenance(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_maintenance_windows(site_scope=current_user.site_code, requested_site=site)


@router.post("/ops/maintenance", response_model=MaintenanceWindowOut, status_code=status.HTTP_201_CREATED)
def create_maintenance(
    payload: MaintenanceCreateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "maint")
    return create_maintenance_window(db, payload, current_user, request_id)


@router.delete("/ops/maintenance/{window_id}", response_model=MaintenanceWindowOut)
def stop_maintenance(
    window_id: int,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "maint-stop")
    return cancel_maintenance_window(db, window_id, current_user, request_id)


@router.get("/ledger", response_model=list[DecisionLedgerOut])
def list_decision_ledger(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    repo = SnocRepository(db)
    return repo.list_ledger_entries(site_scope=current_user.site_code, requested_site=site)


@router.post("/ledger", response_model=DecisionLedgerOut, status_code=status.HTTP_201_CREATED)
def create_decision_ledger_entry(
    payload: DecisionLedgerCreateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "ledger")
    return append_decision_entry(db, payload, current_user, request_id)


@router.get("/ledger/verify-chain")
def verify_decision_ledger_chain(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return verify_ledger_chain(db)
