"""Preserve the original incident delivery language across retries."""

from alembic import op
import sqlalchemy as sa

revision = "a4c9f71d258b"
down_revision = "c14e5f9a827d"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("im_channels", "notification_outbox_deliveries"):
        op.add_column(table, sa.Column("locale", sa.String(5), nullable=False, server_default="zh-CN"))
    op.add_column("notification_policy_configurations", sa.Column("event_locales", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("notification_policy_configurations") as batch:
        batch.drop_column("event_locales")
    for table in ("notification_outbox_deliveries", "im_channels"):
        with op.batch_alter_table(table) as batch:
            batch.drop_column("locale")
