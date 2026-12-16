"""Add v4.0 full-stack monitors, vulnerability management, ISO 9001 CAPA, and shift roster.

Revision ID: 20261216_0002
Revises: 20261216_0001
Create Date: 2026-12-16
"""

from alembic import op
import sqlalchemy as sa

revision = "20261216_0002"
down_revision = "20261216_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "synthetic_monitors",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("target_type", sa.String(length=24), nullable=False),
        sa.Column("target_endpoint", sa.String(length=255), nullable=False),
        sa.Column("host", sa.String(length=100), nullable=False),
        sa.Column("expected_status", sa.Integer(), nullable=False),
        sa.Column("timeout_ms", sa.Integer(), nullable=False),
        sa.Column("ssl_min_days", sa.Integer(), nullable=False),
        sa.Column("last_status", sa.String(length=24), nullable=False),
        sa.Column("last_latency_ms", sa.Integer(), nullable=True),
        sa.Column("ssl_days_remaining", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.String(length=255), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_synthetic_monitors_host", "synthetic_monitors", ["host"], unique=False)
    op.create_index("ix_synthetic_monitors_site_code", "synthetic_monitors", ["site_code"], unique=False)

    op.create_table(
        "vulnerability_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cve_id", sa.String(length=64), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("asset_host", sa.String(length=100), nullable=False),
        sa.Column("scanner_source", sa.String(length=32), nullable=False),
        sa.Column("target_layer", sa.String(length=32), nullable=False),
        sa.Column("package_or_resource", sa.String(length=160), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("sla_due_at", sa.DateTime(), nullable=False),
        sa.Column("sla_breached", sa.Boolean(), nullable=False),
        sa.Column("owner_team", sa.String(length=120), nullable=False),
        sa.Column("remediation_note", sa.Text(), nullable=True),
        sa.Column("risk_approved_by", sa.String(length=120), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("closed_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vuln_site_status", "vulnerability_findings", ["site_code", "status"], unique=False)
    op.create_index("ix_vulnerability_findings_asset_host", "vulnerability_findings", ["asset_host"], unique=False)
    op.create_index("ix_vulnerability_findings_cve_id", "vulnerability_findings", ["cve_id"], unique=False)
    op.create_index("ix_vulnerability_findings_site_code", "vulnerability_findings", ["site_code"], unique=False)

    op.create_table(
        "capa_actions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("ledger_entry_id", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("owner_team", sa.String(length=120), nullable=False),
        sa.Column("pic_email", sa.String(length=120), nullable=False),
        sa.Column("due_date", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("verification_evidence", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("closed_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["ledger_entry_id"], ["decision_ledger_entries.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_capa_actions_site_code", "capa_actions", ["site_code"], unique=False)

    op.create_table(
        "shift_roster_entries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("shift_name", sa.String(length=16), nullable=False),
        sa.Column("l1_lead", sa.String(length=120), nullable=False),
        sa.Column("l2_specialist", sa.String(length=120), nullable=False),
        sa.Column("supervisor_oncall", sa.String(length=120), nullable=False),
        sa.Column("escalation_channel", sa.String(length=120), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_shift_roster_entries_site_code", "shift_roster_entries", ["site_code"], unique=False)


def downgrade() -> None:
    op.drop_table("shift_roster_entries")
    op.drop_table("capa_actions")
    op.drop_table("vulnerability_findings")
    op.drop_table("synthetic_monitors")
