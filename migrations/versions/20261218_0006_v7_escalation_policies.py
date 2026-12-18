"""Add v7.0 escalation_policies table and ticket escalation_level column.

Revision ID: 20261218_0006
Revises: 20261217_0005
Create Date: 2026-12-18
"""

from alembic import op
import sqlalchemy as sa

revision = "20261218_0006"
down_revision = "20261217_0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "escalation_policies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=8), nullable=False),
        sa.Column("tier1_minutes", sa.Integer(), nullable=False),
        sa.Column("tier2_minutes", sa.Integer(), nullable=False),
        sa.Column("tier3_minutes", sa.Integer(), nullable=False),
        sa.Column("notify_channels", sa.String(length=120), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("updated_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_escalation_policies_site_code", "escalation_policies", ["site_code"], unique=False)

    with op.batch_alter_table("tickets") as batch_op:
        batch_op.add_column(sa.Column("escalation_level", sa.Integer(), server_default="0", nullable=False))


def downgrade() -> None:
    with op.batch_alter_table("tickets") as batch_op:
        batch_op.drop_column("escalation_level")

    op.drop_index("ix_escalation_policies_site_code", table_name="escalation_policies")
    op.drop_table("escalation_policies")
