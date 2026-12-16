"""Análises da IA (explicação de alertas e parecer semanal)

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-16 20:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0009'
down_revision: Union[str, Sequence[str], None] = '0008'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'ai_analyses',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('tenants.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(20), nullable=False),
        sa.Column('alert_id', sa.Integer(), sa.ForeignKey('health_alerts.id', ondelete='SET NULL'), nullable=True),
        sa.Column('fingerprint', sa.String(64), nullable=True),
        sa.Column('content', sa.JSON(), nullable=False),
        sa.Column('model', sa.String(100), nullable=False),
        sa.Column('input_tokens', sa.Integer(), nullable=False),
        sa.Column('output_tokens', sa.Integer(), nullable=False),
        sa.Column('requested_by', sa.String(320), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_ai_analyses_tenant_alert', 'ai_analyses', ['tenant_id', 'kind', 'alert_id'])
    op.create_index('ix_ai_analyses_tenant_created', 'ai_analyses', ['tenant_id', 'created_at'])


def downgrade() -> None:
    op.drop_index('ix_ai_analyses_tenant_created', table_name='ai_analyses')
    op.drop_index('ix_ai_analyses_tenant_alert', table_name='ai_analyses')
    op.drop_table('ai_analyses')
