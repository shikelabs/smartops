"""Review independent scopes and find the latest completed evidence without history scans."""
from alembic import op
import sqlalchemy as sa

revision = "91a175f836ae"
down_revision = "d72f914bc361"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("inspection_assignments", sa.Column("last_run_id", sa.String(64), nullable=True))
    op.execute("""
        UPDATE inspection_assignments SET last_run_id = (
            SELECT r.run_id FROM inspection_check_results AS r
            WHERE r.job_id = inspection_assignments.job_id AND r.target_id = inspection_assignments.target_id
                AND r.asset_id = inspection_assignments.asset_id
            ORDER BY r.observed_at DESC, r.run_id DESC LIMIT 1
        )
    """)
    op.create_table(
        "inspection_baselines",
        sa.Column("target_id", sa.String(64), primary_key=True),
        sa.Column("job_id", sa.String(64), primary_key=True),
        sa.Column("check_id", sa.String(64), primary_key=True),
        sa.Column("version", sa.Integer(), primary_key=True),
        sa.Column("run_id", sa.String(64), nullable=False),
        sa.Column("facts", sa.JSON(), nullable=False),
        sa.Column("approved_by", sa.Integer(), nullable=False),
        sa.Column("approved_at", sa.DateTime(), nullable=False),
        sa.Column("restored_from", sa.Integer()),
    )


def downgrade() -> None:
    op.drop_table("inspection_baselines")
    op.drop_column("inspection_assignments", "last_run_id")
