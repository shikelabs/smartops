"""Opt-in host inspections. Historical jobs and credentials are unchanged."""
from alembic import op
import sqlalchemy as sa


revision = "d72f914bc361"
down_revision = "b219ac673f40"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inspection_previews",
        sa.Column("preview_id", sa.String(64), primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "inspection_profiles",
        sa.Column("profile_id", sa.String(length=64), primary_key=True),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("jobs", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "inspection_assignments",
        sa.Column("asset_id", sa.String(length=64), primary_key=True),
        sa.Column("tier", sa.String(length=24), primary_key=True),
        sa.Column("profile_id", sa.String(length=64), sa.ForeignKey("inspection_profiles.profile_id"), nullable=False),
        sa.Column("job_id", sa.String(length=64), sa.ForeignKey("collection_jobs.job_id"), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
    )
    op.create_index("ix_inspection_assignments_job_id", "inspection_assignments", ['job_id'])
    op.create_index("ix_inspection_assignments_profile_id", "inspection_assignments", ['profile_id'])
    op.create_table(
        "inspection_check_results",
        sa.Column("run_id", sa.String(length=64), sa.ForeignKey("collection_runs.run_id"), primary_key=True),
        sa.Column("asset_id", sa.String(length=64), primary_key=True),
        sa.Column("check_id", sa.String(length=64), primary_key=True),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
    )
    op.create_index("ix_inspection_check_history", "inspection_check_results", ['target_id', 'check_id', 'observed_at'])
    op.create_index("ix_inspection_job_time", "inspection_check_results", ['job_id', 'observed_at'])
    op.create_table(
        "software_inventory",
        sa.Column("target_id", sa.String(length=64), primary_key=True),
        sa.Column("asset_id", sa.String(length=64), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("platform", sa.JSON(), nullable=False),
        sa.Column("packages", sa.JSON(), nullable=False),
        sa.Column("components", sa.JSON(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
    )
    op.create_index("ix_software_inventory_asset_id", "software_inventory", ['asset_id'])
    op.create_table(
        "software_inventory_changes",
        sa.Column("target_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), primary_key=True),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("changes", sa.JSON(), nullable=False),
    )
    op.create_index("ix_sw_change_time", "software_inventory_changes", ['target_id', 'observed_at'])
    op.create_table(
        "host_metric_samples",
        sa.Column("target_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), primary_key=True),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("values_json", sa.JSON(), nullable=False),
    )
    op.create_index("ix_metric_target_time", "host_metric_samples", ['target_id', 'observed_at'])
    op.create_table(
        "log_source_checkpoints",
        sa.Column("target_id", sa.String(length=64), primary_key=True),
        sa.Column("job_id", sa.String(length=64), primary_key=True),
        sa.Column("source", sa.String(length=32), primary_key=True),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("state", sa.JSON(), nullable=False),
    )
    op.create_table(
        "security_update_snapshots",
        sa.Column("version", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("issued_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("installed_at", sa.DateTime(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=24), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("signature", sa.String(length=128), nullable=False),
    )
    op.create_table(
        "security_advisories",
        sa.Column("version", sa.Integer(), sa.ForeignKey("security_update_snapshots.version"), primary_key=True, autoincrement=False),
        sa.Column("distro", sa.String(length=32), primary_key=True),
        sa.Column("release", sa.String(length=32), primary_key=True),
        sa.Column("package", sa.String(length=192), primary_key=True),
        sa.Column("notices", sa.JSON(), nullable=False),
    )
    op.create_table(
        "software_advisory_matches",
        sa.Column("target_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(), nullable=False),
        sa.Column("matches", sa.JSON(), nullable=False),
    )
    op.create_table(
        "detection_findings",
        sa.Column("finding_id", sa.String(length=64), primary_key=True),
        sa.Column("asset_id", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("subject", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=24), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("until", sa.DateTime()),
        sa.Column("reviewed_by", sa.Integer()),
    )
    op.create_index("ix_finding_run", "detection_findings", ['run_id'])
    op.create_index("ix_finding_target_time", "detection_findings", ['target_id', 'updated_at'])
    op.create_table(
        "inspection_digests",
        sa.Column("run_id", sa.String(length=64), primary_key=True),
        sa.Column("findings", sa.JSON(), nullable=False),
    )


def downgrade() -> None:
    if op.get_bind().execute(sa.text("SELECT 1 FROM inspection_profiles UNION ALL SELECT 1 FROM security_update_snapshots LIMIT 1")).first():
        raise RuntimeError("Downgrade would discard inspection history")
    op.drop_table("inspection_digests")
    op.drop_table("detection_findings")
    op.drop_table("software_advisory_matches")
    op.drop_table("security_advisories")
    op.drop_table("security_update_snapshots")
    op.drop_table("log_source_checkpoints")
    op.drop_table("host_metric_samples")
    op.drop_table("software_inventory_changes")
    op.drop_table("software_inventory")
    op.drop_table("inspection_check_results")
    op.drop_table("inspection_assignments")
    op.drop_table("inspection_profiles")
    op.drop_table("inspection_previews")
