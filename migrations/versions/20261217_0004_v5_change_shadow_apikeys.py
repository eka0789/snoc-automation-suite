"""Add ITIL Change Management, Shadow IT discovery, and Scoped Service API Keys.

Revision ID: 20261217_0004
Revises: 20261216_0003
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa

revision = "20261217_0004"
down_revision = "20261216_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "change_records",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("change_code", sa.String(length=32), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("change_type", sa.String(length=32), nullable=False),
        sa.Column("target_host", sa.String(length=100), nullable=False),
        sa.Column("client_vlan", sa.String(length=64), nullable=False),
        sa.Column("commit_or_ref", sa.String(length=120), nullable=False),
        sa.Column("rollback_plan", sa.Text(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("requested_by", sa.String(length=120), nullable=False),
        sa.Column("approved_by", sa.String(length=120), nullable=True),
        sa.Column("deployed_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("change_code"),
    )
    op.create_index("ix_change_records_change_code", "change_records", ["change_code"], unique=True)
    op.create_index("ix_change_records_site_code", "change_records", ["site_code"], unique=False)
    op.create_index("ix_change_records_target_host", "change_records", ["target_host"], unique=False)

    op.create_table(
        "shadow_asset_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("hostname", sa.String(length=100), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("detected_from_tool", sa.String(length=48), nullable=False),
        sa.Column("detection_count", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("resolved_by", sa.String(length=120), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_shadow_asset_findings_hostname", "shadow_asset_findings", ["hostname"], unique=False)
    op.create_index("ix_shadow_asset_findings_site_code", "shadow_asset_findings", ["site_code"], unique=False)

    op.create_table(
        "service_api_keys",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("scopes", sa.String(length=255), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key_hash"),
    )
    op.create_index("ix_service_api_keys_key_hash", "service_api_keys", ["key_hash"], unique=True)


def downgrade() -> None:
    op.drop_table("service_api_keys")
    op.drop_table("shadow_asset_findings")
    op.drop_table("change_records")
