"""Administrative CLI for SNOC-Flow production bootstrap, password reset, and config audit."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from backend.config import get_settings
from backend.database import SessionLocal, init_db
from backend.repositories.snoc_repo import SnocRepository
from backend.security import hash_password, validate_password_strength
from backend.services.enterprise_service import export_worm_audit_archive


def cmd_create_admin(args: argparse.Namespace) -> int:
    init_db()
    password = args.password or os.environ.get("SNOC_BOOTSTRAP_PASSWORD", "").strip()
    if not password:
        password = getpass.getpass("Masukkan kata sandi admin baru (min 10 karakter + simbol): ")
    validate_password_strength(password)

    db = SessionLocal()
    try:
        repo = SnocRepository(db)
        existing = repo.get_user_by_email(args.email)
        if existing:
            print(json.dumps({"status": "already_exists", "email": existing.email, "role": existing.role}))
            return 0

        user = repo.create_user(
            email=args.email,
            full_name=args.name,
            password_hash=hash_password(password),
            role=args.role,
            site_code=args.site,
            is_active=True,
        )
        repo.write_audit_log(
            request_id="cli-bootstrap",
            actor_email="system-cli@transcosmos.local",
            actor_role="SYSTEM_CLI",
            site_code=args.site,
            action="CLI_USER_CREATED",
            resource_type="USER",
            resource_id=str(user.id),
            outcome="SUCCESS",
            details={"email": user.email, "role": user.role, "site_code": user.site_code},
        )
        db.commit()
        print(json.dumps({"status": "created", "id": user.id, "email": user.email, "role": user.role, "site": user.site_code}))
        return 0
    finally:
        db.close()


def cmd_reset_password(args: argparse.Namespace) -> int:
    init_db()
    password = args.password or os.environ.get("SNOC_BOOTSTRAP_PASSWORD", "").strip()
    if not password:
        password = getpass.getpass("Masukkan kata sandi baru (min 10 karakter + simbol): ")
    validate_password_strength(password)

    db = SessionLocal()
    try:
        repo = SnocRepository(db)
        user = repo.get_user_by_email(args.email)
        if not user:
            print(json.dumps({"status": "not_found", "email": args.email}), file=sys.stderr)
            return 1
        user.password_hash = hash_password(password)
        repo.revoke_all_user_refresh_tokens(user.id)
        repo.write_audit_log(
            request_id="cli-reset-password",
            actor_email="system-cli@transcosmos.local",
            actor_role="SYSTEM_CLI",
            site_code=user.site_code,
            action="CLI_PASSWORD_RESET",
            resource_type="USER",
            resource_id=str(user.id),
            outcome="SUCCESS",
            details={"email": user.email},
        )
        db.commit()
        print(json.dumps({"status": "password_reset", "email": user.email}))
        return 0
    finally:
        db.close()


def cmd_check_config(args: argparse.Namespace) -> int:
    settings = get_settings()
    issues: list[str] = []

    if settings.is_production:
        if settings.snoc_seed_demo_data:
            issues.append("SNOC_SEED_DEMO_DATA harus false di production.")
        if not settings.snoc_secure_cookies:
            issues.append("SNOC_SECURE_COOKIES harus true di production.")
        if not settings.snoc_metrics_token:
            issues.append("SNOC_METRICS_TOKEN wajib diisi agar endpoint /metrics terlindungi.")
        if not settings.snoc_enforce_four_eyes:
            issues.append("SNOC_ENFORCE_FOUR_EYES disarankan true di production.")
        if settings.snoc_db_url.startswith("sqlite"):
            issues.append("SNOC_DB_URL tidak disarankan memakai SQLite di production (gunakan PostgreSQL).")
        if not settings.snoc_redis_url:
            issues.append("SNOC_REDIS_URL belum diisi untuk rate limiter & distributed lock multi-worker.")
        if not settings.snoc_rpo_minutes or not settings.snoc_rto_minutes:
            issues.append("RPO dan RTO belum ditetapkan.")
        if settings.snoc_audit_retention_days < 365:
            issues.append("Retensi audit direkomendasikan minimal 365 hari sesuai kebijakan organisasi.")
        if settings.snoc_oidc_enabled and not settings.snoc_oidc_jwks_url.strip():
            issues.append("SNOC_OIDC_JWKS_URL wajib diisi saat SNOC_OIDC_ENABLED=true di production.")
        if not settings.snoc_connector_enc_key.strip():
            issues.append("SNOC_CONNECTOR_ENC_KEY wajib diisi dengan Fernet key agar credential connector terenkripsi stabil.")

    report = {
        "app_env": settings.snoc_app_env,
        "is_production": settings.is_production,
        "execution_mode": settings.snoc_execution_mode,
        "seed_demo_data": settings.snoc_seed_demo_data,
        "secure_cookies": settings.snoc_secure_cookies,
        "redis_configured": bool(settings.snoc_redis_url),
        "metrics_protected": bool(settings.snoc_metrics_token),
        "csrf_enforced": settings.snoc_enforce_csrf,
        "allowed_connector_hosts": sorted(settings.allowed_connector_host_set),
        "audit_retention_days": settings.snoc_audit_retention_days,
        "backup_retention_days": settings.snoc_backup_retention_days,
        "rpo_minutes": settings.snoc_rpo_minutes,
        "rto_minutes": settings.snoc_rto_minutes,
        "issues": issues,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.strict_prod and issues:
        return 2
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    init_db()
    db = SessionLocal()
    try:
        report = SnocRepository(db).verify_audit_chain()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if not report["valid"]:
            return 2
        return 0
    finally:
        db.close()


def cmd_export_audit_worm(args: argparse.Namespace) -> int:
    from pathlib import Path

    init_db()
    db = SessionLocal()
    try:
        res = export_worm_audit_archive(db, out_dir=Path(args.out_dir))
        printable = {k: v for k, v in res.items() if k != "jsonl_content"}
        print(json.dumps(printable, indent=2, ensure_ascii=False))
        return 0
    finally:
        db.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SNOC-Flow Production Admin & Diagnostics CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create-admin", help="Buat akun operational admin/manager awal di DB")
    p_create.add_argument("--email", required=True)
    p_create.add_argument("--name", required=True)
    p_create.add_argument("--password", default="")
    p_create.add_argument("--role", default="MANAGER", choices=["L1_OPERATOR", "SUPERVISOR", "MANAGER"])
    p_create.add_argument("--site", default="ALL", choices=["SEMARANG", "HQ_JAKARTA", "ALL"])

    p_reset = sub.add_parser("reset-password", help="Reset kata sandi akun SNOC-Flow via CLI")
    p_reset.add_argument("--email", required=True)
    p_reset.add_argument("--password", default="")

    p_check = sub.add_parser("check-config", help="Audit kesiapan konfigurasi environment")
    p_check.add_argument("--strict-prod", action="store_true", help="Exit 2 jika ada temuan konfigurasi production")
    p_ready = sub.add_parser("check-readiness", help="Alias check-config untuk audit kesiapan environment")
    p_ready.add_argument("--strict-prod", action="store_true", help="Exit 2 jika ada temuan konfigurasi production")
    p_verify = sub.add_parser("verify-audit", help="Verifikasi integritas chain audit log")
    p_verify.set_defaults()
    p_export = sub.add_parser("export-audit-worm", help="Ekspor arsip WORM JSONL audit log + manifest SHA-256")
    p_export.add_argument("--out-dir", default="./backups/audit_worm")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "create-admin":
        return cmd_create_admin(args)
    if args.command == "reset-password":
        return cmd_reset_password(args)
    if args.command in {"check-config", "check-readiness"}:
        return cmd_check_config(args)
    if args.command == "verify-audit":
        return cmd_verify_audit(args)
    if args.command == "export-audit-worm":
        return cmd_export_audit_worm(args)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
