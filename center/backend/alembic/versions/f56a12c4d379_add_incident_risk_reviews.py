"""Append-only local risk reviews bound to a specific incident and evidence revision."""
from alembic import op
import sqlalchemy as sa

revision = "f56a12c4d379"
down_revision = "e3d8c51b9f62"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incident_risk_reviews",
        sa.Column("incident_id", sa.String(64), sa.ForeignKey("incidents.incident_id"), primary_key=True),
        sa.Column("version", sa.Integer(), primary_key=True),
        sa.Column("evidence_revision", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(128), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.String(64), nullable=False),
        sa.Column("target_id", sa.String(64), nullable=False),
        sa.Column("actor_id", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(32), nullable=False),
        sa.Column("reason", sa.String(48), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verification_run_id", sa.String(64), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("incident_risk_reviews")
