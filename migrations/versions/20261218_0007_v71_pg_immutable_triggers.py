"""Add PostgreSQL append-only immutability triggers for audit_logs and decision_ledger_entries.

Revision ID: 20261218_0007
Revises: 20261218_0006
Create Date: 2026-12-18
"""

from alembic import op

revision = "20261218_0007"
down_revision = "20261218_0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION snoc_prevent_immutable_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'Table % is append-only (ISO 27001 WORM enforcement)', TG_TABLE_NAME;
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        op.execute(
            "CREATE TRIGGER prevent_audit_mutation_pg BEFORE UPDATE OR DELETE ON audit_logs "
            "FOR EACH ROW EXECUTE FUNCTION snoc_prevent_immutable_mutation();"
        )
        op.execute(
            "CREATE TRIGGER prevent_ledger_mutation_pg BEFORE UPDATE OR DELETE ON decision_ledger_entries "
            "FOR EACH ROW EXECUTE FUNCTION snoc_prevent_immutable_mutation();"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS prevent_ledger_mutation_pg ON decision_ledger_entries;")
        op.execute("DROP TRIGGER IF EXISTS prevent_audit_mutation_pg ON audit_logs;")
        op.execute("DROP FUNCTION IF EXISTS snoc_prevent_immutable_mutation();")
