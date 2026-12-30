"""Retain review history and the original observation for each risk revision."""
from alembic import op
import sqlalchemy as sa

revision = "b0f739ad4c62"
down_revision = "91a175f836ae"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "inspection_finding_events",
        sa.Column("event_id", sa.String(64), primary_key=True),
        sa.Column("finding_id", sa.String(64), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.String(64), nullable=False),
        sa.Column("job_id", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.Integer()),
        sa.Column("reason", sa.String(32)),
        sa.Column("until", sa.DateTime()),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_inspection_finding_time", "inspection_finding_events", ["finding_id", "occurred_at"])
    op.create_index("ix_inspection_event_time", "inspection_finding_events", ["occurred_at"])


def downgrade():
    op.drop_table("inspection_finding_events")
