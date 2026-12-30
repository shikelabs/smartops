"""Link a summary to the originating collection instead of a synthetic incident."""
from alembic import op
import sqlalchemy as sa

revision = "38a4d80f72b1"
down_revision = "b0f739ad4c62"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("notification_outbox_events") as batch:
        batch.alter_column("incident_id", existing_type=sa.String(64), nullable=True)
        batch.create_check_constraint(
            "ck_notification_source",
            "(event_kind = 'inspection' AND incident_id IS NULL AND source_run_id IS NOT NULL "
            "AND approval_request_id IS NULL) OR (event_kind <> 'inspection' AND incident_id IS NOT NULL)",
        )


def downgrade():
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM notification_outbox_events WHERE incident_id IS NULL LIMIT 1"
    )).first():
        raise RuntimeError("Downgrade would discard inspection notification history")
    with op.batch_alter_table("notification_outbox_events") as batch:
        batch.drop_constraint("ck_notification_source", type_="check")
        batch.alter_column("incident_id", existing_type=sa.String(64), nullable=False)
