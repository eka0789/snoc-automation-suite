"""Add v6.0 Universal Connector Hub endpoint registry table.

Revision ID: 20261217_0005
Revises: 20261217_0004
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa

revision = "20261217_0005"
down_revision = "20261217_0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "connector_endpoints",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("vendor_driver", sa.String(length=48), nullable=False),
        sa.Column("direction", sa.String(length=16), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("endpoint_url", sa.String(length=255), nullable=False),
        sa.Column("auth_type", sa.String(length=24), nullable=False),
        sa.Column("secret_encrypted", sa.Text(), nullable=True),
        sa.Column("mapping_json", sa.Text(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("last_health_status", sa.String(length=24), nullable=False),
        sa.Column("last_health_message", sa.String(length=255), nullable=True),
        sa.Column("last_tested_at", sa.DateTime(), nullable=True),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug"),
    )
    op.create_index("ix_connector_endpoints_slug", "connector_endpoints", ["slug"], unique=True)
    op.create_index("ix_connector_endpoints_site_code", "connector_endpoints", ["site_code"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_connector_endpoints_site_code", table_name="connector_endpoints")
    op.drop_index("ix_connector_endpoints_slug", table_name="connector_endpoints")
    op.drop_table("connector_endpoints")
