"""Segurança: fotos por coleta, Secure Score, eventos do Exchange e logins

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-16 18:00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0008'
down_revision: Union[str, Sequence[str], None] = '0007'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _tenant() -> sa.Column:
    return sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('tenants.id', ondelete='CASCADE'), nullable=False)


def _job_run() -> sa.Column:
    return sa.Column('job_run_id', sa.Integer(), sa.ForeignKey('job_runs.id', ondelete='SET NULL'), nullable=True)


def upgrade() -> None:
    op.create_table(
        'security_snapshots',
        sa.Column('id', sa.Integer(), primary_key=True), _tenant(), _job_run(),
        sa.Column('collected_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('parts', sa.JSON(), nullable=False),
        sa.Column('security_defaults', sa.Boolean(), nullable=True),
        sa.Column('admins', sa.JSON(), nullable=True),
        sa.Column('forwarding', sa.JSON(), nullable=True),
        sa.Column('service_health', sa.JSON(), nullable=True),
        sa.Column('service_issues', sa.JSON(), nullable=True),
        sa.Column('service_messages', sa.JSON(), nullable=True),
        sa.Column('score_actions', sa.JSON(), nullable=True),
    )
    op.create_index('ix_security_snapshots_tenant', 'security_snapshots', ['tenant_id', 'collected_at'])
    op.create_table(
        'secure_scores',
        sa.Column('id', sa.Integer(), primary_key=True), _tenant(),
        sa.Column('score_date', sa.Date(), nullable=False),
        sa.Column('current', sa.Float(), nullable=False),
        sa.Column('maximum', sa.Float(), nullable=False),
        sa.Column('average_all', sa.Float(), nullable=True),
        sa.UniqueConstraint('tenant_id', 'score_date', name='uq_secure_score'),
    )
    op.create_table(
        'exchange_events',
        sa.Column('id', sa.Integer(), primary_key=True), _tenant(),
        sa.Column('record_id', sa.String(64), nullable=False),
        sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('operation', sa.String(80), nullable=False),
        sa.Column('user_upn', sa.String(320), nullable=True),
        sa.Column('target', sa.String(500), nullable=True),
        sa.Column('client_ip', sa.String(64), nullable=True),
        sa.Column('item_count', sa.Integer(), nullable=False),
        sa.Column('audit_data', sa.JSON(), nullable=True),
        _job_run(),
        sa.UniqueConstraint('tenant_id', 'record_id', name='uq_exchange_event'),
    )
    op.create_index('ix_exchange_events_tenant_time', 'exchange_events', ['tenant_id', 'occurred_at'])
    op.create_table(
        'sign_in_events',
        sa.Column('id', sa.Integer(), primary_key=True), _tenant(),
        sa.Column('record_id', sa.String(64), nullable=False),
        sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('user_upn', sa.String(320), nullable=True),
        sa.Column('success', sa.Boolean(), nullable=False),
        sa.Column('client_ip', sa.String(64), nullable=True),
        sa.Column('error_code', sa.String(40), nullable=True),
        sa.Column('user_agent', sa.String(500), nullable=True),
        _job_run(),
        sa.UniqueConstraint('tenant_id', 'record_id', name='uq_sign_in_event'),
    )
    op.create_index('ix_sign_in_events_tenant_time', 'sign_in_events', ['tenant_id', 'occurred_at'])
    op.create_index('ix_sign_in_events_tenant_user', 'sign_in_events', ['tenant_id', 'user_upn'])


def downgrade() -> None:
    op.drop_index('ix_sign_in_events_tenant_user', table_name='sign_in_events')
    op.drop_index('ix_sign_in_events_tenant_time', table_name='sign_in_events')
    op.drop_table('sign_in_events')
    op.drop_index('ix_exchange_events_tenant_time', table_name='exchange_events')
    op.drop_table('exchange_events')
    op.drop_table('secure_scores')
    op.drop_index('ix_security_snapshots_tenant', table_name='security_snapshots')
    op.drop_table('security_snapshots')
