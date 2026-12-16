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
        if insp.has_table("alerts"):
            acols = {c["name"] for c in insp.get_columns("alerts")}
            if "suppressed_reason" not in acols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE alerts ADD COLUMN suppressed_reason VARCHAR(120)"))
        if insp.has_table("users"):
            ucols = {c["name"] for c in insp.get_columns("users")}
            if "mfa_enabled" not in ucols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE users ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT 0"))
            if "mfa_secret" not in ucols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE users ADD COLUMN mfa_secret VARCHAR(64)"))


def get_db() -> Generator[Session, None, None]:
    """Yield a transactional database session and ensure closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
