"""The table of the conformance plugin: the readings of get-status."""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'conformance_readings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.Integer(), nullable=False),
        sa.Column('collected_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('ok', sa.Boolean(), nullable=False),
        sa.Column('summary', sa.String(length=200), nullable=True),
        sa.ForeignKeyConstraint(
            ['device_id'], ['targets.id'],
            name=op.f('fk_conformance_readings_device_id_targets'),
            ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_conformance_readings')))


def downgrade():
    op.drop_table('conformance_readings')
