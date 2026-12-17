"""Universal Connector Hub Service: Encrypted Registry, Health Probe, Dynamic Ingest, Cloud CMDB & Bidirectional ITSM."""

from __future__ import annotations

import json
from typing import Any

import httpx
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.events import publish_event
from backend.models import ConnectorEndpoint, User, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    CloudCmdbItemIn,
    CmdbSyncItemIn,
    ConnectorCreateIn,
    ConnectorUpdateIn,
    ItsmSyncIn,
)
from backend.security import (
    decrypt_connector_secret,
    encrypt_connector_secret,
    enforce_site_access,
    validate_outbound_url,
)
from backend.services.enterprise_service import sync_cmdb_assets
from backend.services.snoc_engine import ingest_alert
from backend.services.webhook_normalizer import normalize_dynamic_connector_payload


def serialize_connector(rec: ConnectorEndpoint) -> dict[str, Any]:
    """Serialize ConnectorEndpoint safely without ever leaking stored credentials."""
    try:
        mapping = json.loads(rec.mapping_json) if rec.mapping_json else {}
    except json.JSONDecodeError:
        mapping = {}
    return {
        "id": rec.id,
        "slug": rec.slug,
        "name": rec.name,
        "category": rec.category,
        "vendor_driver": rec.vendor_driver,
        "direction": rec.direction,
        "site_code": rec.site_code,
        "endpoint_url": rec.endpoint_url,
        "auth_type": rec.auth_type,
        "has_secret": bool(rec.secret_encrypted),
        "mapping": mapping if isinstance(mapping, dict) else {},
        "is_enabled": rec.is_enabled,
        "last_health_status": rec.last_health_status,
        "last_health_message": rec.last_health_message,
        "last_tested_at": rec.last_tested_at,
        "created_by": rec.created_by,
        "created_at": rec.created_at,
        "updated_at": rec.updated_at,
    }


def _validate_connector_endpoint_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    settings = get_settings()
    return validate_outbound_url(
        cleaned,
        allow_http_dev=False,
        allowed_internal_hosts=settings.allowed_connector_host_set,
    )


def create_connector(
    db: Session,
    payload: ConnectorCreateIn,
    user: User,
    request_id: str,
) -> ConnectorEndpoint:
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya Supervisor/Manager yang dapat mendaftarkan konektor")
    if (payload.site_code == "ALL" or payload.direction in {"OUTBOUND", "BIDIRECTIONAL"}) and user.role != "MANAGER":
        if payload.site_code == "ALL" or user.site_code != payload.site_code:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Konektor lintas site (ALL) wajib dibuat oleh Manager")
    if payload.site_code != "ALL":
        enforce_site_access(user, payload.site_code)

    safe_url = _validate_connector_endpoint_url(payload.endpoint_url)
    repo = SnocRepository(db)
    if repo.get_connector_by_slug(payload.slug):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Slug konektor '{payload.slug}' sudah terdaftar")

    enc_secret = encrypt_connector_secret(payload.secret_value) if payload.secret_value else None
    rec = ConnectorEndpoint(
        slug=payload.slug,
        name=payload.name,
        category=payload.category,
        vendor_driver=payload.vendor_driver,
        direction=payload.direction,
        site_code=payload.site_code,
        endpoint_url=safe_url,
        auth_type=payload.auth_type,
        secret_encrypted=enc_secret or None,
        mapping_json=json.dumps(payload.mapping, ensure_ascii=False),
        is_enabled=payload.is_enabled,
        last_health_status="UNCHECKED",
        created_by=user.email,
    )
    db.add(rec)
    db.flush()
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=payload.site_code,
        action="CONNECTOR_CREATED",
        resource_type="CONNECTOR",
        resource_id=rec.slug,
        outcome="SUCCESS",
        details={"category": rec.category, "driver": rec.vendor_driver, "direction": rec.direction},
    )
    db.commit()
    db.refresh(rec)
    return rec


def update_connector(
    db: Session,
    connector_id: int,
    payload: ConnectorUpdateIn,
    user: User,
    request_id: str,
) -> ConnectorEndpoint:
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya Supervisor/Manager yang dapat mengubah konektor")
    repo = SnocRepository(db)
    rec = repo.get_connector_by_id(connector_id)
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Konektor tidak ditemukan")
    if rec.site_code == "ALL" and user.role != "MANAGER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Konektor global (ALL) hanya dapat diubah Manager")
    if rec.site_code != "ALL":
        enforce_site_access(user, rec.site_code)

    if payload.name is not None:
        rec.name = payload.name
    if payload.endpoint_url is not None:
        rec.endpoint_url = _validate_connector_endpoint_url(payload.endpoint_url)
    if payload.auth_type is not None:
        rec.auth_type = payload.auth_type
    if payload.secret_value is not None and payload.secret_value.strip():
        rec.secret_encrypted = encrypt_connector_secret(payload.secret_value)
    if payload.mapping is not None:
        rec.mapping_json = json.dumps(payload.mapping, ensure_ascii=False)
    if payload.is_enabled is not None:
        rec.is_enabled = payload.is_enabled
    rec.updated_at = utc_now()

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=rec.site_code,
        action="CONNECTOR_UPDATED",
        resource_type="CONNECTOR",
        resource_id=rec.slug,
        outcome="SUCCESS",
        details={"is_enabled": rec.is_enabled, "endpoint_set": bool(rec.endpoint_url)},
    )
    db.commit()
    db.refresh(rec)
    return rec


def delete_connector(db: Session, connector_id: int, user: User, request_id: str) -> dict:
    if user.role != "MANAGER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya Manager yang berwenang menghapus konektor")
    repo = SnocRepository(db)
    rec = repo.get_connector_by_id(connector_id)
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Konektor tidak ditemukan")
    slug = rec.slug
    site = rec.site_code
    db.delete(rec)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=site,
        action="CONNECTOR_DELETED",
        resource_type="CONNECTOR",
        resource_id=slug,
        outcome="SUCCESS",
        details={"connector_id": connector_id},
    )
    db.commit()
    return {"status": "deleted", "slug": slug}


def test_connector_health(
    db: Session,
    connector_id: int,
    user: User,
    request_id: str,
) -> ConnectorEndpoint:
    if user.role not in {"SUPERVISOR", "MANAGER"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Hanya Supervisor/Manager yang dapat menguji konektor")
    repo = SnocRepository(db)
    rec = repo.get_connector_by_id(connector_id)
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Konektor tidak ditemukan")
    if rec.site_code != "ALL":
        enforce_site_access(user, rec.site_code)

    settings = get_settings()
    now = utc_now()
    rec.last_tested_at = now

    if settings.snoc_execution_mode == "DRY_RUN":
        if rec.endpoint_url:
            _validate_connector_endpoint_url(rec.endpoint_url)
        rec.last_health_status = "DRY_RUN_OK"
        rec.last_health_message = (
            f"Validasi skema & anti-SSRF lulus (driver={rec.vendor_driver}, secret={'tersedia' if rec.secret_encrypted else 'kosong'})"
        )
    else:
        if not rec.endpoint_url:
            rec.last_health_status = "HEALTHY"
            rec.last_health_message = f"Konektor inbound {rec.slug} aktif siap menerima webhook/kolektor"
        else:
            try:
                safe_url = _validate_connector_endpoint_url(rec.endpoint_url)
                headers: dict[str, str] = {}
                if rec.secret_encrypted and rec.auth_type == "BEARER":
                    headers["Authorization"] = f"Bearer {decrypt_connector_secret(rec.secret_encrypted)}"
                elif rec.secret_encrypted and rec.auth_type == "API_KEY":
                    headers["X-API-Key"] = decrypt_connector_secret(rec.secret_encrypted)
                verify = settings.snoc_outbound_ca_bundle.strip() or True
                with httpx.Client(timeout=5.0, verify=verify) as client:
                    resp = client.get(safe_url, headers=headers)
                    resp.raise_for_status()
                rec.last_health_status = "HEALTHY"
                rec.last_health_message = f"Koneksi LIVE OK (HTTP {resp.status_code})"
            except Exception as exc:  # noqa: BLE001
                rec.last_health_status = "ERROR"
                rec.last_health_message = f"Koneksi gagal: {str(exc)[:180]}"

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=rec.site_code,
        action="CONNECTOR_TESTED",
        resource_type="CONNECTOR",
        resource_id=rec.slug,
        outcome="SUCCESS" if rec.last_health_status != "ERROR" else "FAILED",
        details={"status": rec.last_health_status, "message": rec.last_health_message},
    )
    db.commit()
    db.refresh(rec)
    return rec


def ingest_via_dynamic_connector(
    db: Session,
    slug: str,
    parsed_payload: dict[str, Any],
    actor_email: str,
    request_id: str,
) -> dict[str, Any]:
    repo = SnocRepository(db)
    connector = repo.get_connector_by_slug(slug.strip().lower())
    if not connector:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Konektor '{slug}' tidak ditemukan")
    if not connector.is_enabled:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Konektor '{slug}' sedang dinonaktifkan")

    alert = normalize_dynamic_connector_payload(connector, parsed_payload)
    res = ingest_alert(db, alert, request_id=request_id, actor_email=actor_email)
    return {
        "connector": connector.slug,
        "driver": connector.vendor_driver,
        "result": res,
    }


def sync_cloud_cmdb_inventory(
    db: Session,
    provider: str,
    resources: list[CloudCmdbItemIn],
    actor_email: str,
    actor_role: str,
    site_scope: str,
    request_id: str,
) -> dict[str, Any]:
    prov = provider.strip().upper()
    if prov not in {"AWS", "AZURE", "GCP", "CLOUDFLARE", "HYBRID"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Provider cloud CMDB tidak dikenali")

    cmdb_items: list[CmdbSyncItemIn] = []
    for item in resources:
        hostname = (item.name or item.resource_id).strip()[:100]
        ip_val = (item.private_ip or item.public_ip or "cloud-ephemeral")[:64]
        cmdb_items.append(
            CmdbSyncItemIn(
                hostname=hostname,
                ip_address=ip_val,
                site_code=item.site_code,
                client_vlan=f"{prov}:{item.client_vlan}"[:64],
                asset_owner=item.owner,
                criticality=item.criticality,
            )
        )
    return sync_cmdb_assets(
        db,
        cmdb_items,
        source_tool=f"CloudCMDB-{prov}",
        actor_email=actor_email,
        actor_role=actor_role,
        site_scope=site_scope,
        request_id=request_id,
    )


def sync_itsm_ticket_status(
    db: Session,
    payload: ItsmSyncIn,
    actor_email: str,
    site_scope: str,
    request_id: str,
) -> dict[str, Any]:
    repo = SnocRepository(db)
    tickets = repo.list_tickets(site_scope)
    ticket = next((t for t in tickets if t.ticket_code == payload.ticket_code), None)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Tiket {payload.ticket_code} tidak ditemukan atau di luar site scope")

    status_map = {
        "OPEN": "OPEN",
        "IN_PROGRESS": "ACKNOWLEDGED",
        "MITIGATED": "MITIGATED",
        "RESOLVED": "RESOLVED",
        "CLOSED": "RESOLVED",
        "DONE": "RESOLVED",
    }
    target_status = status_map[payload.external_status]
    now = utc_now()
    ticket.status = target_status
    if target_status == "ACKNOWLEDGED" and not ticket.acknowledged_at:
        ticket.acknowledged_at = now
    if target_status == "RESOLVED":
        if not ticket.acknowledged_at:
            ticket.acknowledged_at = now
        ticket.resolved_at = now
    ticket.updated_at = now

    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor_email,
        actor_role="SYSTEM_ITSM",
        site_code=ticket.site_code,
        action="ITSM_BIDIRECTIONAL_SYNC",
        resource_type="TICKET",
        resource_id=ticket.ticket_code,
        outcome="SUCCESS",
        details={
            "external_system": payload.external_system,
            "external_id": payload.external_id,
            "mapped_status": target_status,
            "note": payload.note or "",
        },
    )
    db.commit()
    publish_event(
        "ticket_updated",
        ticket.site_code,
        {"ticket_code": ticket.ticket_code, "status": ticket.status, "external_system": payload.external_system},
    )
    return {
        "ticket_code": ticket.ticket_code,
        "status": ticket.status,
        "external_system": payload.external_system,
        "external_id": payload.external_id,
    }
