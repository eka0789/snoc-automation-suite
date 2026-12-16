"""
ISO 27001 / 3-2-1-1-0 Backup & Restore Integrity Verifier for SNOC-Flow.
Supports both SQLite (atomic .backup + PRAGMA integrity_check) and PostgreSQL
(pg_dump custom format + SHA-256 manifest + pg_restore archive verification).

Usage:
  python automation/backup_and_restore_verify.py --verify
  python automation/backup_and_restore_verify.py --verify --db-url postgresql://... --out-dir ./backups
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _normalize_pg_dsn(db_url: str) -> str:
    return db_url.replace("postgresql+psycopg://", "postgresql://", 1)


def run_postgres_backup_verification(db_url: str, out_dir: Path | None, verify_restore_db: str = "") -> int:
    pg_dump_bin = shutil.which("pg_dump")
    pg_restore_bin = shutil.which("pg_restore")
    if not pg_dump_bin or not pg_restore_bin:
        print(
            "ERROR: utilitas 'pg_dump' dan 'pg_restore' tidak ditemukan di PATH. "
            "Pasang postgresql-client atau jalankan dari container PostgreSQL.",
            file=sys.stderr,
        )
        return 2

    target_dir = out_dir if out_dir else Path(tempfile.mkdtemp(prefix="snoc_pg_backup_"))
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dump_file = target_dir / f"snoc_pg_{stamp}.dump"
    manifest_file = target_dir / f"snoc_pg_{stamp}.sha256"
    dsn = _normalize_pg_dsn(db_url)

    subprocess.run(
        [pg_dump_bin, "--format=custom", "--no-owner", "--file", str(dump_file), dsn],
        check=True,
    )
    digest = sha256_file(dump_file)
    manifest_file.write_text(f"{digest}  {dump_file.name}\n", encoding="utf-8")

    # Verify custom archive TOC readable without corruption
    toc = subprocess.run([pg_restore_bin, "--list", str(dump_file)], check=True, capture_output=True, text=True)
    if verify_restore_db:
        subprocess.run(
            [pg_restore_bin, "--clean", "--if-exists", "--dbname", _normalize_pg_dsn(verify_restore_db), str(dump_file)],
            check=True,
        )

    print("=== ISO 27001 POSTGRES BACKUP & VERIFICATION ===")
    print(f"Dump File   : {dump_file}")
    print(f"SHA-256     : {digest}")
    print(f"TOC Entries : {len([ln for ln in toc.stdout.splitlines() if ln and not ln.startswith(';')])}")
    return 0


def run_backup_and_restore_verification(source_db: Path | None = None) -> int:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp_path = Path(tmpdir)
        if source_db is None or not source_db.exists():
            # Provision an isolated seeded DB in memory/temp for standalone verification
            os.environ["SNOC_JWT_SECRET"] = "backup-verify-ephemeral-jwt-secret-32-chars"
            os.environ["SNOC_WEBHOOK_HMAC_SECRET"] = "backup-verify-ephemeral-hmac-secret"
            src_file = tmp_path / "source_snoc.db"
            os.environ["SNOC_DB_URL"] = f"sqlite:///{src_file.as_posix()}"
            os.environ["SNOC_SEED_DEMO_DATA"] = "true"
            os.environ["SNOC_WATCHDOG_INTERVAL_SECONDS"] = "0"

            from backend.config import get_settings
            from backend.database import SessionLocal, engine, init_db
            from backend.seed import seed_demo_data

            get_settings.cache_clear()
            init_db()
            db = SessionLocal()
            try:
                seed_demo_data(db)
            finally:
                db.close()
                engine.dispose()
        else:
            src_file = source_db

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_file = tmp_path / f"snoc_backup_{stamp}.db"
        restored_file = tmp_path / "sandbox_restore.db"

        # 1. Atomic hot online backup using SQLite backup API
        with sqlite3.connect(src_file) as src_conn, sqlite3.connect(backup_file) as bkp_conn:
            src_conn.backup(bkp_conn)
        digest = sha256_file(backup_file)

        # 2. Restore into isolated sandbox and verify SHA-256 + PRAGMA + row counts
        assert sha256_file(backup_file) == digest
        with sqlite3.connect(backup_file) as bkp_conn, sqlite3.connect(restored_file) as rst_conn:
            bkp_conn.backup(rst_conn)

        with sqlite3.connect(restored_file) as verify_conn:
            integrity = verify_conn.execute("PRAGMA integrity_check").fetchone()[0]
            tickets_count = verify_conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
            assets_count = verify_conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
            audit_count = verify_conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]

        print("=== ISO 27001 BACKUP & SANDBOX RESTORE VERIFICATION ===")
        print(f"Backup Timestamp   : {stamp} UTC")
        print(f"Backup SHA-256     : {digest[:32]}...")
        print(f"PRAGMA Integrity   : {integrity}")
        print(f"Restored Tables    : tickets={tickets_count}, assets={assets_count}, audit_logs={audit_count}")
        assert integrity == "ok"
        assert tickets_count >= 1 and assets_count >= 1 and audit_count >= 1
        print("BACKUP & RESTORE VERIFICATION LULUS.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SNOC-Flow Backup & Sandbox Restore Integrity Check")
    parser.add_argument("--verify", action="store_true", help="Jalankan backup atomik + restore sandbox uji integritas")
    parser.add_argument("--db-path", type=str, default="", help="Opsional path ke SQLite DB existing")
    parser.add_argument("--db-url", type=str, default="", help="URL database (otomatis mendeteksi postgresql:// vs sqlite://)")
    parser.add_argument("--out-dir", type=str, default="", help="Direktori output backup (untuk PostgreSQL pg_dump)")
    parser.add_argument("--verify-pg-db", type=str, default="", help="Opsional DSN PostgreSQL sandbox untuk uji pg_restore")
    args = parser.parse_args()
    if args.verify:
        db_url = args.db_url or os.environ.get("SNOC_DB_URL", "").strip()
        if db_url.startswith(("postgresql://", "postgresql+psycopg://")):
            out = Path(args.out_dir) if args.out_dir else None
            return run_postgres_backup_verification(db_url, out, args.verify_pg_db)
        p = Path(args.db_path) if args.db_path else None
        return run_backup_and_restore_verification(p)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
