"""Add hash-chain fields and append-only SQLite triggers for ISO evidence records.

Revision ID: 20261216_0003
Revises: 20261216_0002
"""

from alembic import op
import sqlalchemy as sa
import hashlib
import json


revision = "20261216_0003"
down_revision = "20261216_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("audit_logs", sa.Column("prev_hash", sa.String(length=64), nullable=True))
    op.add_column("audit_logs", sa.Column("entry_hash", sa.String(length=64), nullable=True))

    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        op.create_unique_constraint("uq_audit_logs_entry_hash", "audit_logs", ["entry_hash"])
    rows = bind.execute(sa.text(
        "SELECT id, request_id, actor_email, actor_role, site_code, action, "
        "resource_type, resource_id, outcome, details_json "
        "FROM audit_logs ORDER BY id ASC"
    )).mappings().all()
    prev = "GENESIS"
    for row in rows:
        try:
            details_text = json.dumps(json.loads(row["details_json"]), ensure_ascii=False, sort_keys=True)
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
        bind.execute(sa.text(
            "UPDATE audit_logs SET prev_hash=:prev_hash, entry_hash=:entry_hash WHERE id=:id"
        ), {"prev_hash": prev, "entry_hash": entry_hash, "id": row["id"]})
        prev = entry_hash

    if bind.dialect.name == "sqlite":
        bind.execute(sa.text(
            "CREATE TRIGGER IF NOT EXISTS prevent_audit_update "
            "BEFORE UPDATE ON audit_logs BEGIN "
            "SELECT RAISE(ABORT, 'audit_logs are append-only'); END"
        ))
        bind.execute(sa.text(
            "CREATE TRIGGER IF NOT EXISTS prevent_audit_delete "
            "BEFORE DELETE ON audit_logs BEGIN "
            "SELECT RAISE(ABORT, 'audit_logs are append-only'); END"
        ))
    elif bind.dialect.name == "postgresql":
        bind.execute(sa.text(
            "CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation() "
            "RETURNS trigger LANGUAGE plpgsql AS $$ "
            "BEGIN RAISE EXCEPTION 'audit_logs are append-only'; END; $$;"
        ))
        bind.execute(sa.text(
            "CREATE TRIGGER prevent_audit_mutation "
            "BEFORE UPDATE OR DELETE ON audit_logs "
            "FOR EACH ROW EXECUTE FUNCTION prevent_audit_logs_mutation();"
        ))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        bind.execute(sa.text("DROP TRIGGER IF EXISTS prevent_audit_update"))
        bind.execute(sa.text("DROP TRIGGER IF EXISTS prevent_audit_delete"))
        with op.batch_alter_table("audit_logs") as batch_op:
            batch_op.drop_column("entry_hash")
            batch_op.drop_column("prev_hash")
    else:
        if bind.dialect.name == "postgresql":
            bind.execute(sa.text("DROP TRIGGER IF EXISTS prevent_audit_mutation ON audit_logs"))
            bind.execute(sa.text("DROP FUNCTION IF EXISTS prevent_audit_logs_mutation()"))
        op.drop_constraint("uq_audit_logs_entry_hash", "audit_logs", type_="unique")
        op.drop_column("audit_logs", "entry_hash")
        op.drop_column("audit_logs", "prev_hash")
