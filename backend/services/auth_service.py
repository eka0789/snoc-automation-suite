"""Authentication, refresh token rotation, reuse detection, and audit logging."""

from datetime import timedelta

import jwt
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models import User, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import UserCreateIn, UserUpdateIn
from backend.security import (
    build_totp_uri,
    create_access_token,
    generate_refresh_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    redact_sensitive,
    validate_outbound_url,
    validate_password_strength,
    verify_password,
    verify_totp_code,
)


def authenticate_user(
    db: Session,
    email: str,
    password: str,
    request_id: str,
    client_ip: str,
    totp_code: str | None = None,
) -> tuple[User, str, str]:
    """Authenticate credentials (plus TOTP MFA when enabled) and issue access + rotated refresh tokens."""
    repo = SnocRepository(db)
    user = repo.get_user_by_email(email)

    if not user or not user.is_active or not verify_password(password, user.password_hash):
        repo.write_audit_log(
            request_id=request_id,
            actor_email=email.lower(),
            actor_role="ANONYMOUS",
            site_code="ALL",
            action="AUTH_LOGIN",
            resource_type="USER_SESSION",
            resource_id="-",
            outcome="DENIED",
            details=redact_sensitive({"client_ip": client_ip, "reason": "invalid_credentials"}),
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email atau kata sandi salah",
        )

    if user.mfa_enabled:
        if not user.mfa_secret or not verify_totp_code(user.mfa_secret, totp_code):
            repo.write_audit_log(
                request_id=request_id,
                actor_email=user.email,
                actor_role=user.role,
                site_code=user.site_code,
                action="AUTH_MFA_FAILED",
                resource_type="USER_SESSION",
                resource_id=str(user.id),
                outcome="DENIED",
                details={"client_ip": client_ip, "reason": "missing_or_invalid_totp"},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Kode MFA (TOTP) diperlukan atau tidak valid",
            )

    settings = get_settings()
    access_token = create_access_token(user)
    raw_refresh = generate_refresh_token()
    expires_at = utc_now() + timedelta(days=settings.snoc_refresh_token_days)

    repo.create_refresh_token(user_id=user.id, token_hash=hash_token(raw_refresh), expires_at=expires_at)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="AUTH_LOGIN",
        resource_type="USER_SESSION",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={"client_ip": client_ip},
    )
    db.commit()
    return user, access_token, raw_refresh


def rotate_refresh_token(db: Session, raw_refresh: str | None, request_id: str) -> tuple[User, str, str]:
    """Validate and rotate refresh token; revoke all sessions if reuse is detected."""
    if not raw_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token tidak ditemukan")

    repo = SnocRepository(db)
    rec = repo.get_refresh_token_by_hash(hash_token(raw_refresh))
    if not rec:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token tidak valid")

    user = repo.get_user_by_id(rec.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Pengguna tidak aktif")

    if rec.revoked_at is not None:
        # Refresh token reuse detected -> revoke entire token family for safety.
        repo.revoke_all_user_refresh_tokens(user.id)
        repo.write_audit_log(
            request_id=request_id,
            actor_email=user.email,
            actor_role=user.role,
            site_code=user.site_code,
            action="REFRESH_REUSE_DETECTED",
            resource_type="USER_SESSION",
            resource_id=str(user.id),
            outcome="BLOCKED",
            details={"reason": "revoked_refresh_token_reused"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesi dicabut karena indikasi penggunaan ulang token",
        )

    if rec.expires_at < utc_now():
        rec.revoked_at = utc_now()
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token kedaluwarsa")

    settings = get_settings()
    rec.revoked_at = utc_now()
    new_raw_refresh = generate_refresh_token()
    new_expires = utc_now() + timedelta(days=settings.snoc_refresh_token_days)
    repo.create_refresh_token(user_id=user.id, token_hash=hash_token(new_raw_refresh), expires_at=new_expires)
    new_access = create_access_token(user)
    db.commit()
    return user, new_access, new_raw_refresh


def logout_user(db: Session, user: User | None, raw_refresh: str | None, request_id: str) -> None:
    """Revoke refresh token upon logout and record audit trail."""
    repo = SnocRepository(db)
    if raw_refresh:
        rec = repo.get_refresh_token_by_hash(hash_token(raw_refresh))
        if rec and rec.revoked_at is None:
            rec.revoked_at = utc_now()
    if user:
        repo.write_audit_log(
            request_id=request_id,
            actor_email=user.email,
            actor_role=user.role,
            site_code=user.site_code,
            action="AUTH_LOGOUT",
            resource_type="USER_SESSION",
            resource_id=str(user.id),
            outcome="SUCCESS",
            details={},
        )
    db.commit()


def change_user_password(
    db: Session,
    user: User,
    current_password: str,
    new_password: str,
    request_id: str,
) -> None:
    """Verify current password, enforce complexity policy, rotate hash, and revoke refresh tokens."""
    repo = SnocRepository(db)
    if not verify_password(current_password, user.password_hash):
        repo.write_audit_log(
            request_id=request_id,
            actor_email=user.email,
            actor_role=user.role,
            site_code=user.site_code,
            action="AUTH_PASSWORD_CHANGED",
            resource_type="USER",
            resource_id=str(user.id),
            outcome="DENIED",
            details={"reason": "invalid_current_password"},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Kata sandi saat ini tidak cocok")

    validate_password_strength(new_password)
    if verify_password(new_password, user.password_hash):
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="Kata sandi baru tidak boleh sama dengan kata sandi lama.",
        )

    user.password_hash = hash_password(new_password)
    repo.revoke_all_user_refresh_tokens(user.id)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="AUTH_PASSWORD_CHANGED",
        resource_type="USER",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={"sessions_revoked": True},
    )
    db.commit()


def setup_user_mfa(db: Session, user: User, request_id: str) -> dict:
    """Provision a pending TOTP secret for enrollment (remains inactive until confirmed)."""
    secret = generate_totp_secret()
    user.mfa_secret = secret
    user.mfa_enabled = False
    repo = SnocRepository(db)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="AUTH_MFA_SETUP_INIT",
        resource_type="USER",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={},
    )
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": build_totp_uri(user.email, secret),
        "mfa_enabled": False,
    }


def enable_user_mfa(db: Session, user: User, totp_code: str, request_id: str) -> User:
    """Verify initial TOTP code and activate MFA enforcement for the account."""
    if not user.mfa_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Jalankan inisialisasi MFA (/mfa/setup) terlebih dahulu",
        )
    if not verify_totp_code(user.mfa_secret, totp_code):
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail="Kode TOTP tidak valid")

    user.mfa_enabled = True
    repo = SnocRepository(db)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="AUTH_MFA_ENABLED",
        resource_type="USER",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={},
    )
    db.commit()
    db.refresh(user)
    return user


def disable_user_mfa(db: Session, user: User, current_password: str, request_id: str) -> User:
    """Verify user password and disable TOTP MFA."""
    if not verify_password(current_password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Kata sandi tidak valid")
    user.mfa_enabled = False
    user.mfa_secret = None
    repo = SnocRepository(db)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="AUTH_MFA_DISABLED",
        resource_type="USER",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={},
    )
    db.commit()
    db.refresh(user)
    return user


def create_operational_user(db: Session, payload: UserCreateIn, actor: User, request_id: str) -> User:
    """Manager-only creation of operational user accounts with password policy enforcement."""
    repo = SnocRepository(db)
    if repo.get_user_by_email(payload.email):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email pengguna sudah terdaftar")
    validate_password_strength(payload.password)

    new_user = repo.create_user(
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
        site_code=payload.site_code,
        is_active=True,
    )
    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor.email,
        actor_role=actor.role,
        site_code=actor.site_code,
        action="USER_CREATED",
        resource_type="USER",
        resource_id=str(new_user.id),
        outcome="SUCCESS",
        details={"email": new_user.email, "role": new_user.role, "target_site": new_user.site_code},
    )
    db.commit()
    db.refresh(new_user)
    return new_user


def update_operational_user(
    db: Session,
    target_user_id: int,
    payload: UserUpdateIn,
    actor: User,
    request_id: str,
) -> User:
    """Manager-only update of role, site boundary, or active status (blocks self-deactivation)."""
    repo = SnocRepository(db)
    target = repo.get_user_by_id(target_user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pengguna tidak ditemukan")

    if payload.is_active is False and target.id == actor.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tidak dapat menonaktifkan akun Anda sendiri",
        )

    changes: dict[str, object] = {}
    if payload.full_name is not None:
        target.full_name = payload.full_name
        changes["full_name"] = payload.full_name
    if payload.role is not None:
        target.role = payload.role
        changes["role"] = payload.role
    if payload.site_code is not None:
        target.site_code = payload.site_code
        changes["site_code"] = payload.site_code
    if payload.is_active is not None:
        target.is_active = payload.is_active
        changes["is_active"] = payload.is_active
        if payload.is_active is False:
            repo.revoke_all_user_refresh_tokens(target.id)

    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor.email,
        actor_role=actor.role,
        site_code=actor.site_code,
        action="USER_UPDATED",
        resource_type="USER",
        resource_id=str(target.id),
        outcome="SUCCESS",
        details=changes,
    )
    db.commit()
    db.refresh(target)
    return target


def list_active_sessions(db: Session) -> list[dict]:
    """List non-revoked, unexpired refresh sessions for Manager governance view."""
    rows = SnocRepository(db).list_active_refresh_sessions()
    return [
        {
            "session_id": tok.id,
            "user_id": usr.id,
            "email": usr.email,
            "full_name": usr.full_name,
            "role": usr.role,
            "site_code": usr.site_code,
            "created_at": tok.created_at,
            "expires_at": tok.expires_at,
        }
        for tok, usr in rows
    ]


def revoke_user_sessions(
    db: Session,
    target_user_id: int,
    actor: User,
    request_id: str,
) -> dict:
    """Manager-only forced revocation of all active refresh sessions for a user."""
    repo = SnocRepository(db)
    target = repo.get_user_by_id(target_user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pengguna tidak ditemukan")

    repo.revoke_all_user_refresh_tokens(target.id)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=actor.email,
        actor_role=actor.role,
        site_code=actor.site_code,
        action="USER_SESSIONS_REVOKED",
        resource_type="USER_SESSION",
        resource_id=str(target.id),
        outcome="SUCCESS",
        details={"target_email": target.email},
    )
    db.commit()
    return {"status": "revoked", "user_id": target.id, "email": target.email}


def exchange_oidc_token(
    db: Session,
    id_token: str,
    request_id: str,
    client_ip: str,
) -> tuple[User, str, str]:
    """Verify OIDC token claims and issue SNOC session cookies (fails closed when OIDC disabled)."""
    settings = get_settings()
    if not settings.snoc_oidc_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Enterprise OIDC SSO belum diaktifkan pada server ini (SNOC_OIDC_ENABLED=false)",
        )
    if not settings.snoc_oidc_issuer_url.strip() or not settings.snoc_oidc_client_id.strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Konfigurasi OIDC issuer/client_id belum lengkap",
        )

    jwks_url_raw = settings.snoc_oidc_jwks_url.strip()
    if settings.is_production and not jwks_url_raw:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SNOC_OIDC_JWKS_URL wajib diatur di production untuk verifikasi token RS256",
        )

    try:
        if jwks_url_raw:
            safe_jwks_url = validate_outbound_url(
                jwks_url_raw,
                allow_http_dev=not settings.is_production,
                allowed_internal_hosts=settings.allowed_connector_host_set,
            )
            signing_key = jwt.PyJWKClient(safe_jwks_url).get_signing_key_from_jwt(id_token)
            claims = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=["RS256", "ES256"],
                audience=settings.snoc_oidc_client_id,
                issuer=settings.snoc_oidc_issuer_url,
                options={"require": ["email", "exp", "iss", "aud"]},
            )
        else:
            claims = jwt.decode(
                id_token,
                settings.snoc_jwt_secret,
                algorithms=["HS256"],
                audience=settings.snoc_oidc_client_id,
                issuer=settings.snoc_oidc_issuer_url,
                options={"require": ["email", "exp", "iss", "aud"]},
            )
    except HTTPException:
        raise
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Token OIDC tidak valid: {exc}") from exc

    email = str(claims.get("email", "")).strip().lower()
    if not email:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Klaim email OIDC kosong")

    claim_key = settings.snoc_oidc_role_claim or "groups"
    raw_groups = claims.get(claim_key) or []
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    group_map = settings.oidc_group_map
    mapped_role = None
    for grp in raw_groups:
        if grp in group_map:
            mapped_role = group_map[grp]
            break
    if not mapped_role:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Grup OIDC tidak memiliki pemetaan role SNOC yang sah",
        )

    repo = SnocRepository(db)
    user = repo.get_user_by_email(email)
    site_claim = str(claims.get("site_code", "ALL" if mapped_role == "MANAGER" else "SEMARANG")).upper()
    if site_claim not in {"SEMARANG", "HQ_JAKARTA", "ALL"}:
        site_claim = "SEMARANG"

    if user is None:
        user = repo.create_user(
            email=email,
            full_name=str(claims.get("name") or email.split("@")[0]),
            password_hash=hash_password(generate_refresh_token()[:28] + "!Sso1"),
            role=mapped_role,
            site_code=site_claim,
            is_active=True,
        )
    elif not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Akun SSO dinonaktifkan oleh administrator")

    access_token = create_access_token(user)
    raw_refresh = generate_refresh_token()
    expires_at = utc_now() + timedelta(days=settings.snoc_refresh_token_days)
    repo.create_refresh_token(user_id=user.id, token_hash=hash_token(raw_refresh), expires_at=expires_at)
    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=user.site_code,
        action="OIDC_SSO_LOGIN",
        resource_type="USER_SESSION",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={"client_ip": client_ip, "issuer": settings.snoc_oidc_issuer_url, "mapped_role": mapped_role},
    )
    db.commit()
    return user, access_token, raw_refresh
