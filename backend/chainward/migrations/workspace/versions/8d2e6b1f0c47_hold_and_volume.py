"""temporary hold and rolling volume"""
import sqlalchemy as sa
from alembic import op

import chainward.db

revision = '8d2e6b1f0c47'
down_revision = '73f9a1fae114'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('agents', schema=None) as batch_op:
        batch_op.add_column(sa.Column('held_until', chainward.db.UTCDateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('volume_used', sa.Float(), server_default=sa.text('0'), nullable=False))
        batch_op.add_column(sa.Column('volume_at', chainward.db.UTCDateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('agents', schema=None) as batch_op:
        batch_op.drop_column('volume_at')
        batch_op.drop_column('volume_used')
        batch_op.drop_column('held_until')
