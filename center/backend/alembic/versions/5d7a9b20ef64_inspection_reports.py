"""Keep a local summary only for the lifetime of the authorized inspection assignment."""
from alembic import op
import sqlalchemy as sa

revision = "5d7a9b20ef64"
down_revision = "38a4d80f72b1"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "inspection_reports",
        sa.Column("asset_id", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("tier", sa.String(24), nullable=False),
        sa.Column("job_id", sa.String(64), nullable=False),
        sa.Column("target_id", sa.String(64), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("observed_at", sa.DateTime()),
        sa.Column("imported_at", sa.DateTime(), nullable=False),
        sa.Column("imported_by", sa.Integer(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("asset_id", "kind"),
        sa.ForeignKeyConstraint(
            ["asset_id", "tier"], ["inspection_assignments.asset_id", "inspection_assignments.tier"],
            ondelete="CASCADE",
        ),
    )


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM inspection_reports LIMIT 1")).first():
        raise RuntimeError("Downgrade would discard imported inspection summaries")
    op.drop_table("inspection_reports")
