"""Full-stack SNOC v4.0 routes: Universal Webhooks, Synthetic Monitors, Vulnerability Management, CAPA, and Roster."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    CapaCreateIn,
    CapaOut,
    CapaUpdateIn,
    MonitorCreateIn,
    MonitorOut,
    MonitorToggleIn,
    RosterOut,
    RosterUpsertIn,
    VulnerabilityIn,
    VulnerabilityOut,
    VulnerabilityUpdateIn,
)
from backend.security import get_current_user, require_roles, verify_webhook_hmac
from backend.routers.enterprise_router import _extract_machine_auth
from backend.services.monitor_service import (
    create_synthetic_monitor,
    run_synthetic_probes,
    update_synthetic_monitor,
)
from backend.services.snoc_engine import ingest_alert
from backend.services.vuln_service import (
    create_capa_action,
    ingest_vulnerability,
    update_capa_action,
    update_vulnerability,
    upsert_roster_entry,
)
from backend.services.webhook_normalizer import (
    normalize_alertmanager_payload,
    normalize_aws_payload,
    normalize_azure_payload,
    normalize_cloudflare_payload,
    normalize_gcp_payload,
    normalize_grafana_payload,
    normalize_kubernetes_payload,
    normalize_sentinel_siem_payload,
    normalize_syslog_snmp_payload,
    normalize_trivy_payload,
)

router = APIRouter(prefix="/api/v1", tags=["fullstack-v4"])


@router.post("/ingest/universal/{provider}", status_code=status.HTTP_202_ACCEPTED)
async def universal_webhook_ingest(provider: str, request: Request, db: Session = Depends(get_db)) -> dict:
    """Ingest native payloads from Alertmanager, Grafana, Sentinel, K8s, Trivy, AWS, Azure, GCP, Cloudflare, or Syslog/SNMP."""
    raw_body = await request.body()
    prov = provider.strip().lower()
    _extract_machine_auth(
        request,
        raw_body,
        db,
        required_scope="ingest:alert",
        hmac_source=prov,
    )

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail="Payload JSON tidak valid") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail="Payload JSON harus berupa object")

    request_id = getattr(request.state, "request_id", "univ-webhook")

    if prov == "trivy":
        vulns = normalize_trivy_payload(parsed)
        ingested_cves: list[str] = []
        dedup_count = 0
        for v in vulns:
            rec, was_dup = ingest_vulnerability(
                db,
                v,
                actor_email="trivy-ci-scanner@transcosmos.local",
                actor_role="SYSTEM_SCANNER",
                request_id=request_id,
            )
            ingested_cves.append(rec.cve_id)
            if was_dup:
                dedup_count += 1
        return {
            "provider": prov,
            "kind": "vulnerability_findings",
            "processed": len(ingested_cves),
            "deduplicated": dedup_count,
            "cves": ingested_cves,
        }

    normalizers = {
        "alertmanager": normalize_alertmanager_payload,
        "grafana": normalize_grafana_payload,
        "sentinel": normalize_sentinel_siem_payload,
        "kubernetes": normalize_kubernetes_payload,
        "aws": normalize_aws_payload,
        "azure": normalize_azure_payload,
        "gcp": normalize_gcp_payload,
        "cloudflare": normalize_cloudflare_payload,
        "syslog_snmp": normalize_syslog_snmp_payload,
    }
    norm_fn = normalizers.get(prov)
    if not norm_fn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"Provider '{provider}' tidak didukung "
                "(gunakan: alertmanager, grafana, sentinel, kubernetes, trivy, aws, azure, gcp, cloudflare, syslog_snmp)"
            ),
        )

    alerts = norm_fn(parsed)
    results = [ingest_alert(db, alert, request_id=request_id, actor_email=f"webhook-{prov}@transcosmos.local") for alert in alerts]
    return {
        "provider": prov,
        "kind": "snoc_alerts",
        "processed": len(results),
        "results": results,
    }


# --- Synthetic Full-Stack Monitors ---
@router.get("/monitors", response_model=list[MonitorOut])
def list_monitors(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return SnocRepository(db).list_monitors(site_scope=current_user.site_code, requested_site=site)


@router.post("/monitors", response_model=MonitorOut, status_code=status.HTTP_201_CREATED)
def create_monitor(
    payload: MonitorCreateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "mon-create")
    return create_synthetic_monitor(db, payload, current_user, request_id)


@router.patch("/monitors/{monitor_id}", response_model=MonitorOut)
def patch_monitor(
    monitor_id: int,
    payload: MonitorToggleIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "mon-patch")
    return update_synthetic_monitor(db, monitor_id, payload, current_user, request_id)


@router.post("/monitors/run")
def run_monitors_now(
    request: Request,
    site: Optional[str] = Query(default=None),
    simulate_failure_id: Optional[int] = Query(default=None),
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "mon-run")
    return run_synthetic_probes(
        db,
        site_scope=current_user.site_code,
        requested_site=site,
        request_id=request_id,
        actor_email=current_user.email,
        force_simulate_failure_id=simulate_failure_id,
    )


# --- Vulnerability Management ---
@router.get("/vulnerabilities", response_model=list[VulnerabilityOut])
def list_vulnerabilities(
    site: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return SnocRepository(db).list_vulnerabilities(
        site_scope=current_user.site_code,
        requested_site=site,
        severity=severity,
        status=status_filter,
    )


@router.post("/vulnerabilities", response_model=VulnerabilityOut, status_code=status.HTTP_201_CREATED)
def create_vulnerability(
    payload: VulnerabilityIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "vuln-create")
    finding, _ = ingest_vulnerability(
        db,
        payload,
        actor_email=current_user.email,
        actor_role=current_user.role,
        request_id=request_id,
    )
    return finding


@router.patch("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def patch_vulnerability(
    vuln_id: int,
    payload: VulnerabilityUpdateIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "vuln-patch")
    return update_vulnerability(db, vuln_id, payload, current_user, request_id)


# --- ISO 9001 CAPA Tracker ---
@router.get("/capa", response_model=list[CapaOut])
def list_capa(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return SnocRepository(db).list_capa_actions(site_scope=current_user.site_code, requested_site=site)


@router.post("/capa", response_model=CapaOut, status_code=status.HTTP_201_CREATED)
def create_capa(
    payload: CapaCreateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "capa-create")
    return create_capa_action(db, payload, current_user, request_id)


@router.patch("/capa/{capa_id}", response_model=CapaOut)
def patch_capa(
    capa_id: int,
    payload: CapaUpdateIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "capa-patch")
    return update_capa_action(db, capa_id, payload, current_user, request_id)


# --- 24/7 Shift Escalation Roster ---
@router.get("/ops/roster", response_model=list[RosterOut])
def list_roster(
    site: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    return SnocRepository(db).list_roster_entries(site_scope=current_user.site_code, requested_site=site)


@router.post("/ops/roster", response_model=RosterOut, status_code=status.HTTP_201_CREATED)
def upsert_roster(
    payload: RosterUpsertIn,
    request: Request,
    current_user: User = Depends(require_roles("SUPERVISOR", "MANAGER")),
    db: Session = Depends(get_db),
) -> object:
    request_id = getattr(request.state, "request_id", "roster-upsert")
    return upsert_roster_entry(db, payload, current_user, request_id)
