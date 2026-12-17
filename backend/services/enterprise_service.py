"""Enterprise v5.0 services: ITIL Change Management, CMDB/Shadow IT, Scoped API Keys, WORM Archive, and SSO Mapper."""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.events import publish_event
from backend.models import Asset, ChangeRecord, ServiceApiKey, ShadowAssetFinding, User, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    ChangeCreateIn,
    ChangeUpdateIn,
    CmdbSyncItemIn,
    ServiceApiKeyCreateIn,
    ShadowOnboardIn,
)
from backend.security import enforce_site_access


def create_change_record(
    db: Session,
    payload: ChangeCreateIn,
    actor_email: str,
    actor_role: str,
    site_scope: str,
    request_id: str,
) -> ChangeRecord:
    """Create an ITIL change/deployment record; HIGH-risk immediate deploy requires Manager."""
    if site_scope != "ALL" and site_scope != payload.site_code:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Akses lintas site ditolak")

    if payload.deploy_immediately and payload.risk_level == "HIGH" and actor_role not in {"MANAGER", "SYSTEM_CI"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Deploy langsung berisiko HIGH membutuhkan otorisasi Manager (CAB)",
        )

    repo = SnocRepository(db)
    now = utc_now()
    init_status = "DEPLOYED" if payload.deploy_immediately else "PLANNED"
    change = ChangeRecord(
        change_code=repo.next_change_code(),
        site_code=payload.site_code,
        title=payload.title,
        change_type=payload.change_type,
        target_host=payload.target_host,
        client_vlan=payload.client_vlan,
        commit_or_ref=payload.commit_or_ref,
        rollback_plan=payload.rollback_plan,
        risk_level=payload.risk_level,
        status=init_status,
        requested_by=actor_email,
        approved_by=actor_email if payload.deploy_immediately else None,
        deployed_at=now if payload.deploy_immediately else None,
    )
    db.add(change)
    db.flush()

    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor_email,
        actor_role=actor_role,
        site_code=payload.site_code,
        action="CHANGE_RECORD_CREATED",
        resource_type="CHANGE",
        resource_id=change.change_code,
        outcome="SUCCESS",
        details={"host": change.target_host, "risk": change.risk_level, "status": change.status},
    )
    db.commit()
    db.refresh(change)
    publish_event(
        "change_event",
        change.site_code,
        {"change_code": change.change_code, "status": change.status, "host": change.target_host},
    )
    return change


def update_change_record(
    db: Session,
    change_id: int,
    payload: ChangeUpdateIn,
    user: User,
    request_id: str,
) -> ChangeRecord:
    repo = SnocRepository(db)
    change = repo.get_change_by_id(change_id)
    if not change:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Catatan change tidak ditemukan")
    enforce_site_access(user, change.site_code)

    if change.risk_level == "HIGH" and payload.status in {"APPROVED", "DEPLOYED"} and user.role != "MANAGER":
        repo.write_audit_log(
            request_id=request_id,
            actor_email=user.email,
            actor_role=user.role,
            site_code=change.site_code,
            action="CHANGE_CAB_DENIED",
            resource_type="CHANGE",
            resource_id=change.change_code,
            outcome="DENIED",
            details={"reason": "high_risk_requires_manager"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Perubahan berisiko HIGH wajib disetujui oleh Manager",
        )

    now = utc_now()
    change.status = payload.status
    if payload.status in {"APPROVED", "DEPLOYED"} and not change.approved_by:
        change.approved_by = user.email
    if payload.status == "DEPLOYED" and not change.deployed_at:
        change.deployed_at = now

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=change.site_code,
        action="CHANGE_RECORD_UPDATED",
        resource_type="CHANGE",
        resource_id=change.change_code,
        outcome="SUCCESS",
        details={"status": change.status},
    )
    db.commit()
    db.refresh(change)
    publish_event(
        "change_event",
        change.site_code,
        {"change_code": change.change_code, "status": change.status, "host": change.target_host},
    )
    return change


def sync_cmdb_assets(
    db: Session,
    items: list[CmdbSyncItemIn],
    source_tool: str,
    actor_email: str,
    actor_role: str,
    site_scope: str,
    request_id: str,
) -> dict:
    """Upsert discovered assets into CMDB and resolve matching Shadow IT findings."""
    repo = SnocRepository(db)
    now = utc_now()
    created = 0
    updated = 0
    resolved_shadows = 0

    for item in items:
        if site_scope != "ALL" and item.site_code != site_scope:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Akses sync lintas site ditolak ({item.site_code})")

        existing = repo.get_asset_by_host(item.hostname)
        if existing:
            existing.ip_address = item.ip_address
            existing.client_vlan = item.client_vlan
            existing.asset_owner = item.asset_owner
            existing.criticality = item.criticality
            existing.agent_status = "ONLINE"
            existing.last_heartbeat_at = now
            updated += 1
        else:
            db.add(
                Asset(
                    hostname=item.hostname,
                    ip_address=item.ip_address,
                    site_code=item.site_code,
                    client_vlan=item.client_vlan,
                    asset_owner=item.asset_owner,
                    criticality=item.criticality,
                    agent_status="ONLINE",
                    last_heartbeat_at=now,
                    drift_status="COMPLIANT",
                    backup_last_restore_ok=True,
                )
            )
            created += 1

        shadow = repo.db.query(ShadowAssetFinding).filter(
            ShadowAssetFinding.hostname == item.hostname,
            ShadowAssetFinding.status == "UNMANAGED",
        ).first()
        if shadow:
            shadow.status = "ONBOARDED_TO_CMDB"
            shadow.resolved_by = actor_email
            resolved_shadows += 1

    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor_email,
        actor_role=actor_role,
        site_code=site_scope,
        action="CMDB_DISCOVERY_SYNC",
        resource_type="ASSET_CMDB",
        resource_id=source_tool,
        outcome="SUCCESS",
        details={"created": created, "updated": updated, "shadows_resolved": resolved_shadows},
    )
    db.commit()
    return {"created": created, "updated": updated, "shadows_resolved": resolved_shadows}


def onboard_shadow_asset(
    db: Session,
    shadow_id: int,
    payload: ShadowOnboardIn,
    user: User,
    request_id: str,
) -> Asset:
    repo = SnocRepository(db)
    shadow = repo.get_shadow_asset_by_id(shadow_id)
    if not shadow:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Temuan Shadow IT tidak ditemukan")
    enforce_site_access(user, shadow.site_code)

    existing = repo.get_asset_by_host(shadow.hostname)
    now = utc_now()
    if existing:
        asset = existing
    else:
        asset = Asset(
            hostname=shadow.hostname,
            ip_address=shadow.ip_address if shadow.ip_address != "unknown" else "10.0.0.0",
            site_code=shadow.site_code,
            client_vlan=payload.client_vlan,
            asset_owner=payload.asset_owner,
            criticality=payload.criticality,
            agent_status="ONLINE",
            last_heartbeat_at=now,
            drift_status="COMPLIANT",
            backup_last_restore_ok=True,
        )
        db.add(asset)
        db.flush()

    shadow.status = "ONBOARDED_TO_CMDB"
    shadow.resolved_by = user.email
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=shadow.site_code,
        action="SHADOW_IT_ONBOARDED",
        resource_type="ASSET",
        resource_id=shadow.hostname,
        outcome="SUCCESS",
        details={"vlan": payload.client_vlan, "owner": payload.asset_owner},
    )
    db.commit()
    db.refresh(asset)
    return asset


def create_service_api_key(
    db: Session,
    payload: ServiceApiKeyCreateIn,
    manager: User,
    request_id: str,
) -> tuple[ServiceApiKey, str]:
    """Generate a scoped machine API key; plaintext returned ONCE, SHA-256 hash persisted."""
    raw_token = f"snoc_live_{secrets.token_urlsafe(32)}"
    key_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = utc_now()
    rec = ServiceApiKey(
        name=payload.name,
        key_prefix=raw_token[:14],
        key_hash=key_hash,
        scopes=",".join(sorted(set(payload.scopes))),
        site_code=payload.site_code,
        created_by=manager.email,
        expires_at=now + timedelta(days=payload.expires_days),
    )
    db.add(rec)
    db.flush()
    repo = SnocRepository(db)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=manager.email,
        actor_role=manager.role,
        site_code=payload.site_code,
        action="SERVICE_API_KEY_CREATED",
        resource_type="API_KEY",
        resource_id=rec.key_prefix,
        outcome="SUCCESS",
        details={"name": rec.name, "scopes": rec.scopes},
    )
    db.commit()
    db.refresh(rec)
    return rec, raw_token


def revoke_service_api_key(db: Session, key_id: int, manager: User, request_id: str) -> ServiceApiKey:
    repo = SnocRepository(db)
    rec = repo.get_api_key_by_id(key_id)
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service API key tidak ditemukan")
    if rec.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="API key sudah dicabut sebelumnya")

    rec.revoked_at = utc_now()
    repo.write_audit_log(
        request_id=request_id,
        actor_email=manager.email,
        actor_role=manager.role,
        site_code=rec.site_code,
        action="SERVICE_API_KEY_REVOKED",
        resource_type="API_KEY",
        resource_id=rec.key_prefix,
        outcome="SUCCESS",
        details={"name": rec.name},
    )
    db.commit()
    db.refresh(rec)
    return rec


def verify_service_api_key(db: Session, raw_key: str, required_scope: str) -> Optional[ServiceApiKey]:
    """Validate active, non-expired Service API key and verify required scope."""
    if not raw_key or not raw_key.startswith("snoc_live_"):
        return None
    key_hash = hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()
    rec = SnocRepository(db).get_api_key_by_hash(key_hash)
    if not rec or rec.revoked_at is not None:
        return None
    now = utc_now()
    if rec.expires_at < now:
        return None
    scopes = {s.strip() for s in rec.scopes.split(",") if s.strip()}
    if required_scope not in scopes:
        return None
    rec.last_used_at = now
    db.commit()
    return rec


def export_worm_audit_archive(db: Session, out_dir: Path | None = None) -> dict:
    """Verify audit log hash chain and export canonical JSONL WORM archive + SHA-256 manifest."""
    repo = SnocRepository(db)
    chain_check = repo.verify_audit_chain()
    if not chain_check.get("valid"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Integritas rantai audit log tidak valid: {chain_check}",
        )

    entries = repo.list_audit_logs(site_scope="ALL", limit=10000)
    entries_asc = list(reversed(entries))
    lines = []
    for item in entries_asc:
        lines.append(
            json.dumps(
                {
                    "id": item.id,
                    "request_id": item.request_id,
                    "actor_email": item.actor_email,
                    "actor_role": item.actor_role,
                    "site_code": item.site_code,
                    "action": item.action,
                    "resource_type": item.resource_type,
                    "resource_id": item.resource_id,
                    "outcome": item.outcome,
                    "details_json": item.details_json,
                    "prev_hash": item.prev_hash,
                    "entry_hash": item.entry_hash,
                    "created_at": item.created_at.isoformat(),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
    jsonl_content = "\n".join(lines) + ("\n" if lines else "")
    archive_sha256 = hashlib.sha256(jsonl_content.encode("utf-8")).hexdigest()
    settings = get_settings()
    stamp = utc_now().strftime("%Y%m%d_%H%M%S")
    manifest = {
        "exported_at_utc": stamp,
        "records_count": len(lines),
        "chain_valid": True,
        "head_hash": chain_check.get("head_hash"),
        "archive_sha256": archive_sha256,
        "retention_days": settings.snoc_audit_retention_days,
    }

    written_files: dict[str, str] = {}
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        archive_path = out_dir / f"snoc_audit_worm_{stamp}.jsonl"
        manifest_path = out_dir / f"snoc_audit_worm_{stamp}.manifest.json"
        archive_path.write_text(jsonl_content, encoding="utf-8")
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        written_files = {"archive_file": str(archive_path), "manifest_file": str(manifest_path)}

    return {**manifest, **written_files, "jsonl_content": jsonl_content}


def map_sso_groups_to_role(groups: list[str]) -> str:
    """Map enterprise AD/OIDC group claims to highest matching SNOC RBAC role."""
    settings = get_settings()
    gmap = settings.oidc_group_map
    rank = {"L1_OPERATOR": 1, "SUPERVISOR": 2, "MANAGER": 3}
    best_role = "L1_OPERATOR"
    for grp in groups:
        mapped = gmap.get(str(grp).strip())
        if mapped and rank.get(mapped, 0) > rank.get(best_role, 0):
            best_role = mapped
    return best_role
