"""Opt-in Linux file integrity jobs and immutable, manually approved baselines."""
from alembic import op
import sqlalchemy as sa

revision = "e3d8c51b9f62"
down_revision = "a4c9f71d258b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing inspections do not gain consent for any new collection.
    op.add_column("collection_jobs", sa.Column("baseline_targets", sa.JSON(), nullable=True))
    op.create_table(
        "host_baseline_versions",
        sa.Column("asset_id", sa.String(64), primary_key=True),
        sa.Column("version", sa.Integer(), primary_key=True),
        sa.Column("target_id", sa.String(64), nullable=False),
        sa.Column("source_type", sa.String(64), nullable=False),
        sa.Column("run_id", sa.String(64), nullable=False),
        sa.Column("file_hashes", sa.JSON(), nullable=False),
        sa.Column("actor_id", sa.Integer(), nullable=False),
        sa.Column("restored_from", sa.Integer(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("host_baseline_versions")
    with op.batch_alter_table("collection_jobs") as batch:
        batch.drop_column("baseline_targets")
