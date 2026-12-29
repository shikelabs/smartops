"""Bind outgoing reminders to evidence revisions and approval requests."""
from alembic import op
import sqlalchemy as sa


revision = "b219ac673f40"
down_revision = "f30ec254d80a"
branch_labels = None
depends_on = None

_EVENTS = "notification_outbox_events"
_DELIVERIES = "notification_outbox_deliveries"


def upgrade() -> None:
    # Preserve original run IDs, event IDs and per-channel retry state. The old
    # records have no trustworthy revision, so never infer one from today's row.
    with op.batch_alter_table(_EVENTS) as batch:
        batch.drop_constraint("uq_notification_outbox_event_identity", type_="unique")
        batch.alter_column("source_run_id", existing_type=sa.String(64), nullable=True)
        batch.add_column(sa.Column("evidence_revision", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("approval_request_id", sa.String(64), nullable=True))
        batch.create_foreign_key("fk_notification_approval", "approval_requests",
                                 ["approval_request_id"], ["approval_request_id"])
        batch.create_unique_constraint("uq_notification_approval", ["approval_request_id"])
    op.create_index("ix_notification_source_run", _EVENTS, ["source_run_id"])
    op.create_index("ix_notification_channel_created", _DELIVERIES, ["channel_id", "created_at"])


def downgrade() -> None:
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM notification_outbox_events WHERE evidence_revision IS NOT NULL "
        "OR approval_request_id IS NOT NULL OR source_run_id IS NULL LIMIT 1"
    )).first():
        raise RuntimeError("Downgrade would discard notification history")
    op.drop_index("ix_notification_channel_created", table_name=_DELIVERIES)
    op.drop_index("ix_notification_source_run", table_name=_EVENTS)
    with op.batch_alter_table(_EVENTS) as batch:
        batch.drop_constraint("uq_notification_approval", type_="unique")
        batch.drop_constraint("fk_notification_approval", type_="foreignkey")
        batch.drop_column("approval_request_id")
        batch.drop_column("evidence_revision")
        batch.alter_column("source_run_id", existing_type=sa.String(64), nullable=False)
        batch.create_unique_constraint("uq_notification_outbox_event_identity",
                                       ["incident_id", "source_run_id", "event_kind", "severity"])
