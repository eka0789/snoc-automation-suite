"""Add v8.0 SOC maturity columns (MITRE ATT&CK, triage disposition, war-room) and tables."""

from alembic import op
import sqlalchemy as sa


revision = "20261219_0008"
down_revision = "20261218_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("tickets") as batch_op:
        batch_op.add_column(sa.Column("mitre_tactic", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("mitre_technique_id", sa.String(length=32), nullable=True))
        batch_op.add_column(
            sa.Column("triage_disposition", sa.String(length=24), nullable=False, server_default="PENDING")
        )
        batch_op.add_column(sa.Column("tuning_note", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("war_room_url", sa.String(length=255), nullable=True))

    with op.batch_alter_table("alerts") as batch_op:
        batch_op.add_column(sa.Column("mitre_tactic", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("mitre_technique_id", sa.String(length=32), nullable=True))

    op.create_table(
        "public_asset_monitors",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("url", sa.String(length=255), nullable=False),
        sa.Column("domain", sa.String(length=160), nullable=False),
        sa.Column("baseline_body_sha256", sa.String(length=64), nullable=True),
        sa.Column("baseline_headers_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("baseline_dns_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("last_status", sa.String(length=24), nullable=False, server_default="BASELINE_OK"),
        sa.Column("last_diff_summary", sa.Text(), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_public_asset_monitors_site_code", "public_asset_monitors", ["site_code"])
    op.create_index("ix_public_asset_monitors_domain", "public_asset_monitors", ["domain"])

    op.create_table(
        "escalation_contacts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False, server_default="ALL"),
        sa.Column("priority_order", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("role_title", sa.String(length=120), nullable=False),
        sa.Column("phone", sa.String(length=48), nullable=False),
        sa.Column("email", sa.String(length=120), nullable=False),
        sa.Column("notify_method", sa.String(length=32), nullable=False, server_default="PHONE_AND_EMAIL"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_escalation_contacts_site_code", "escalation_contacts", ["site_code"])

    op.create_table(
        "security_service_requests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("request_code", sa.String(length=32), nullable=False),
        sa.Column("site_code", sa.String(length=32), nullable=False),
        sa.Column("request_type", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("requester_email", sa.String(length=120), nullable=False),
        sa.Column("assigned_to", sa.String(length=120), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="OPEN"),
        sa.Column("first_response_sla_hours", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("completion_sla_hours", sa.Integer(), nullable=False, server_default="24"),
        sa.Column("first_responded_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("request_code"),
    )
    op.create_index("ix_security_service_requests_request_code", "security_service_requests", ["request_code"])
    op.create_index("ix_security_service_requests_site_code", "security_service_requests", ["site_code"])


def downgrade() -> None:
    op.drop_index("ix_security_service_requests_site_code", table_name="security_service_requests")
    op.drop_index("ix_security_service_requests_request_code", table_name="security_service_requests")
    op.drop_table("security_service_requests")

    op.drop_index("ix_escalation_contacts_site_code", table_name="escalation_contacts")
    op.drop_table("escalation_contacts")

    op.drop_index("ix_public_asset_monitors_domain", table_name="public_asset_monitors")
    op.drop_index("ix_public_asset_monitors_site_code", table_name="public_asset_monitors")
    op.drop_table("public_asset_monitors")

    with op.batch_alter_table("alerts") as batch_op:
        batch_op.drop_column("mitre_technique_id")
        batch_op.drop_column("mitre_tactic")

    with op.batch_alter_table("tickets") as batch_op:
        batch_op.drop_column("war_room_url")
        batch_op.drop_column("tuning_note")
        batch_op.drop_column("triage_disposition")
        batch_op.drop_column("mitre_technique_id")
        batch_op.drop_column("mitre_tactic")
