"""Record source time separately from the existing collection timestamp."""

from alembic import op
import sqlalchemy as sa

revision = "c14e5f9a827d"
down_revision = "b8e2d4f6a901"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # No inferred timestamps for historical observations.
    op.add_column("log_events", sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("log_events", sa.Column("source_timezone", sa.String(6), nullable=True))
    op.create_index("ix_log_events_source_occurred", "log_events", ["source_type", "occurred_at"])


def downgrade() -> None:
    op.drop_index("ix_log_events_source_occurred", table_name="log_events")
    with op.batch_alter_table("log_events") as batch:
        batch.drop_column("source_timezone")
        batch.drop_column("occurred_at")
