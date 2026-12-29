"""Keep a scoped authentication log cursor without copying raw messages."""
from alembic import op
import sqlalchemy as sa

revision = "d31b60a574ef"
down_revision = "a15d79ef238c"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "auth_log_checkpoints",
        sa.Column("run_id", sa.String(64), sa.ForeignKey("collection_runs.run_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("asset_id", sa.String(64), primary_key=True),
        sa.Column("target_id", sa.String(64), nullable=False),
        sa.Column("window_hash", sa.String(64), nullable=False),
        sa.Column("last_fingerprint", sa.String(64)),
        sa.Column("continuity", sa.String(24), nullable=False),
        sa.Column("new_records", sa.Integer()),
    )
    op.create_index("ix_collection_runs_job_time", "collection_runs", ["job_id", "created_at", "run_id"])


def downgrade() -> None:
    op.drop_index("ix_collection_runs_job_time", table_name="collection_runs")
    op.drop_table("auth_log_checkpoints")
