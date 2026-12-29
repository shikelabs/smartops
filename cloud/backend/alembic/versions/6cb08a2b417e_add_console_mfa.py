"""Add opt-in authenticator codes and invalidate sessions on factor changes."""

from alembic import op
import sqlalchemy as sa

revision = "6cb08a2b417e"
down_revision = "d9e0f1a2b3c4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cloud_admin_users", sa.Column("encrypted_totp", sa.String(512)))
    op.add_column("cloud_admin_users", sa.Column("totp_step", sa.Integer()))
    op.add_column("cloud_admin_users", sa.Column("totp_failures", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("cloud_admin_users", sa.Column("totp_retry_at", sa.BigInteger()))
    for table in ("cloud_admin_users", "cloud_auth_sessions"):
        op.add_column(table, sa.Column("mfa_revision", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    if (
        op.get_bind()
        .execute(sa.text("SELECT 1 FROM cloud_admin_users WHERE encrypted_totp IS NOT NULL LIMIT 1"))
        .first()
    ):
        raise RuntimeError("MFA is enabled. Refusing to remove sign-in protection.")
    op.drop_column("cloud_auth_sessions", "mfa_revision")
    for field in ("mfa_revision", "totp_retry_at", "totp_failures", "totp_step", "encrypted_totp"):
        op.drop_column("cloud_admin_users", field)
