"""Persist demo account identities, audit events, and temporary restrictions."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0015_security_events"
down_revision = "0014_drop_external_data"
branch_labels = None
depends_on = None


def upgrade():
    accounts = op.create_table(
        "demo_accounts",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False, unique=True),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("campaign_id", sa.String(64), nullable=False),
        sa.Column("candidate_id", sa.String(64)),
    )
    op.bulk_insert(accounts, [
        {"id": "demo-alice", "username": "alice", "role": "applicant", "campaign_id": "2026", "candidate_id": "A"},
        {"id": "demo-bob", "username": "bob", "role": "applicant", "campaign_id": "2026", "candidate_id": "B"},
        {"id": "demo-staff", "username": "staff", "role": "staff", "campaign_id": "2026", "candidate_id": None},
        {"id": "demo-admin", "username": "admin", "role": "admin", "campaign_id": "2026", "candidate_id": None},
    ])
    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("account_id", sa.String(64), sa.ForeignKey("demo_accounts.id"), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("role_at_event", sa.String(16), nullable=False),
        sa.Column("details", sa.JSON().with_variant(JSONB(), "postgresql"), nullable=False),
        sa.UniqueConstraint("account_id", "request_id", "event_type", name="uq_security_event_request"),
    )
    op.create_index("ix_security_events_account_time", "security_events", ["account_id", "occurred_at"])
    op.create_table(
        "account_restrictions",
        sa.Column("account_id", sa.String(64), sa.ForeignKey("demo_accounts.id"), primary_key=True),
        sa.Column("imposed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("blocked_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("triggering_event_id", sa.Uuid(), sa.ForeignKey("security_events.id"), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
    )


def downgrade():
    op.drop_table("account_restrictions")
    op.drop_index("ix_security_events_account_time", table_name="security_events")
    op.drop_table("security_events")
    op.drop_table("demo_accounts")
