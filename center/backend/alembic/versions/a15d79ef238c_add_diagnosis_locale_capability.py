"""Remember Cloud diagnosis protocol support on the current installation."""
from alembic import op
import sqlalchemy as sa

revision = "a15d79ef238c"
down_revision = "f56a12c4d379"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("license_status", sa.Column(
        "supports_diagnosis_locale", sa.Boolean(), nullable=False, server_default=sa.false(),
    ))


def downgrade() -> None:
    op.drop_column("license_status", "supports_diagnosis_locale")
