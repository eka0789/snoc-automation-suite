"""SQLAlchemy engine and session management with clean lifecycle helpers."""

from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all SNOC-Flow ORM models."""


def _build_engine():
    settings = get_settings()
    connect_args = {}
    if settings.snoc_db_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 15
    return create_engine(
        settings.snoc_db_url,
        connect_args=connect_args,
        future=True,
        pool_pre_ping=True,
    )


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    """Create database tables and safely apply lightweight additive SQLite migrations."""
    import backend.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    if engine.dialect.name == "sqlite":
        insp = inspect(engine)
        if insp.has_table("tickets"):
            cols = {c["name"] for c in insp.get_columns("tickets")}
            if "sla_breached" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN sla_breached BOOLEAN NOT NULL DEFAULT 0"))
            if "enrichment_json" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN enrichment_json TEXT"))
            if "escalation_level" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN escalation_level INTEGER NOT NULL DEFAULT 0"))
            if "mitre_tactic" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN mitre_tactic VARCHAR(64)"))
            if "mitre_technique_id" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN mitre_technique_id VARCHAR(32)"))
            if "triage_disposition" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN triage_disposition VARCHAR(24) NOT NULL DEFAULT 'PENDING'"))
            if "tuning_note" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN tuning_note TEXT"))
            if "war_room_url" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE tickets ADD COLUMN war_room_url VARCHAR(255)"))
        if insp.has_table("alerts"):
            acols = {c["name"] for c in insp.get_columns("alerts")}
            if "suppressed_reason" not in acols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN suppressed_reason VARCHAR(120)"))
            if "mitre_tactic" not in acols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN mitre_tactic VARCHAR(64)"))
            if "mitre_technique_id" not in acols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN mitre_technique_id VARCHAR(32)"))
        if insp.has_table("users"):
            ucols = {c["name"] for c in insp.get_columns("users")}
            if "mfa_enabled" not in ucols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE users ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT 0"))
            if "mfa_secret" not in ucols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE users ADD COLUMN mfa_secret VARCHAR(64)"))
        if insp.has_table("audit_logs"):
            acols = {c["name"] for c in insp.get_columns("audit_logs")}
            with engine.begin() as conn:
                if "prev_hash" not in acols:
                    conn.execute(text("ALTER TABLE audit_logs ADD COLUMN prev_hash VARCHAR(64)"))
                if "entry_hash" not in acols:
                    conn.execute(text("ALTER TABLE audit_logs ADD COLUMN entry_hash VARCHAR(64)"))

                null_count = int(
                    conn.execute(text("SELECT COUNT(*) FROM audit_logs WHERE entry_hash IS NULL")).scalar() or 0
                )
                if null_count > 0:
                    conn.execute(text("DROP TRIGGER IF EXISTS prevent_audit_update"))
                    last_hashed = conn.execute(
                        text("SELECT entry_hash FROM audit_logs WHERE entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1")
                    ).scalar()
                    prev = str(last_hashed) if last_hashed else "GENESIS"
                    rows = conn.execute(text(
                        "SELECT id, request_id, actor_email, actor_role, site_code, action, "
                        "resource_type, resource_id, outcome, details_json "
                        "FROM audit_logs WHERE entry_hash IS NULL ORDER BY id ASC"
                    )).mappings().all()
                    import hashlib
                    import json
                    for row in rows:
                        try:
                            details_text = json.dumps(
                                json.loads(row["details_json"]),
                                ensure_ascii=False,
                                sort_keys=True,
                            )
                        except Exception:
                            details_text = row["details_json"]
                        raw = "|".join([
                            prev,
                            row["request_id"],
                            row["actor_email"],
                            row["actor_role"],
                            row["site_code"],
                            row["action"],
                            row["resource_type"],
                            row["resource_id"],
                            row["outcome"],
                            details_text,
                        ])
                        entry_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                        conn.execute(text(
                            "UPDATE audit_logs SET prev_hash=:prev_hash, entry_hash=:entry_hash WHERE id=:id"
                        ), {"prev_hash": prev, "entry_hash": entry_hash, "id": row["id"]})
                        prev = entry_hash

                conn.execute(text(
                    "CREATE TRIGGER IF NOT EXISTS prevent_audit_update "
                    "BEFORE UPDATE ON audit_logs BEGIN "
                    "SELECT RAISE(ABORT, 'audit_logs are append-only'); END"
                ))
                conn.execute(text(
                    "CREATE TRIGGER IF NOT EXISTS prevent_audit_delete "
                    "BEFORE DELETE ON audit_logs BEGIN "
                    "SELECT RAISE(ABORT, 'audit_logs are append-only'); END"
                ))


def get_db() -> Generator[Session, None, None]:
    """Yield a transactional database session and ensure closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
