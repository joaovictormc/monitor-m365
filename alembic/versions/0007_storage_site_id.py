"""storage_usage: site identificado pelo Site Id

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-16 14:00:00

A Microsoft devolve a coluna "Site URL" vazia em getSharePointSiteUsageDetail e
getOneDriveUsageAccountDetail; o site passa a ser identificado pela coluna "Site Id".
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0007'
down_revision: Union[str, Sequence[str], None] = '0006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('storage_usage', schema=None) as batch_op:
        batch_op.drop_constraint('uq_storage_usage', type_='unique')
        batch_op.add_column(sa.Column('site_id', sa.String(length=64), nullable=True))
        batch_op.alter_column('site_url', existing_type=sa.String(length=1000), nullable=True)


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("DELETE FROM storage_usage WHERE site_url IS NULL")
    with op.batch_alter_table('storage_usage', schema=None) as batch_op:
        batch_op.alter_column('site_url', existing_type=sa.String(length=1000), nullable=False)
        batch_op.drop_column('site_id')
        batch_op.create_unique_constraint('uq_storage_usage', ['tenant_id', 'report_date', 'kind', 'site_url'])
