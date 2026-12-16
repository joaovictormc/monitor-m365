"""health module: saúde do ambiente e alertas

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-16 10:00:00

Armazenamento (caixas, SharePoint, OneDrive), apps de e-mail, foto das contas do diretório, alertas e os
destinatários dos alertas por e-mail no cadastro do cliente.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0006'
down_revision: Union[str, Sequence[str], None] = '0005'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _tenant_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name=op.f(f'fk_{table}_tenant_id_tenants'),
                                   ondelete='CASCADE')


def _job_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(['job_run_id'], ['job_runs.id'], name=op.f(f'fk_{table}_job_run_id_job_runs'),
                                   ondelete='SET NULL')


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('mailbox_usage',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('tenant_id', sa.Integer(), nullable=False),
    sa.Column('report_date', sa.Date(), nullable=False),
    sa.Column('upn', sa.String(length=320), nullable=False),
    sa.Column('display_name', sa.String(length=300), nullable=True),
    sa.Column('last_activity_date', sa.Date(), nullable=True),
    sa.Column('item_count', sa.Integer(), nullable=True),
    sa.Column('storage_used', sa.BigInteger(), nullable=True),
    sa.Column('warning_quota', sa.BigInteger(), nullable=True),
    sa.Column('send_quota', sa.BigInteger(), nullable=True),
    sa.Column('send_receive_quota', sa.BigInteger(), nullable=True),
    sa.Column('has_archive', sa.Boolean(), nullable=True),
    sa.Column('job_run_id', sa.Integer(), nullable=True),
    _tenant_fk('mailbox_usage'),
    _job_fk('mailbox_usage'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_mailbox_usage')),
    sa.UniqueConstraint('tenant_id', 'report_date', 'upn', name='uq_mailbox_usage')
    )
    op.create_index('ix_mailbox_usage_tenant_date', 'mailbox_usage', ['tenant_id', 'report_date'], unique=False)

    op.create_table('storage_usage',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('tenant_id', sa.Integer(), nullable=False),
    sa.Column('report_date', sa.Date(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('site_url', sa.String(length=1000), nullable=False),
    sa.Column('owner_name', sa.String(length=300), nullable=True),
    sa.Column('owner_upn', sa.String(length=320), nullable=True),
    sa.Column('last_activity_date', sa.Date(), nullable=True),
    sa.Column('file_count', sa.Integer(), nullable=True),
    sa.Column('active_file_count', sa.Integer(), nullable=True),
    sa.Column('storage_used', sa.BigInteger(), nullable=True),
    sa.Column('storage_allocated', sa.BigInteger(), nullable=True),
    sa.Column('template', sa.String(length=100), nullable=True),
    sa.Column('job_run_id', sa.Integer(), nullable=True),
    _tenant_fk('storage_usage'),
    _job_fk('storage_usage'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_storage_usage')),
    sa.UniqueConstraint('tenant_id', 'report_date', 'kind', 'site_url', name='uq_storage_usage')
    )
    op.create_index('ix_storage_usage_tenant_date', 'storage_usage', ['tenant_id', 'report_date'], unique=False)

    op.create_table('email_app_usage',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('tenant_id', sa.Integer(), nullable=False),
    sa.Column('report_date', sa.Date(), nullable=False),
    sa.Column('upn', sa.String(length=320), nullable=False),
    sa.Column('display_name', sa.String(length=300), nullable=True),
    sa.Column('last_activity_date', sa.Date(), nullable=True),
    sa.Column('apps', sa.JSON(), nullable=False),
    sa.Column('job_run_id', sa.Integer(), nullable=True),
    _tenant_fk('email_app_usage'),
    _job_fk('email_app_usage'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_email_app_usage')),
    sa.UniqueConstraint('tenant_id', 'report_date', 'upn', name='uq_email_app_usage')
    )
    op.create_index('ix_email_app_usage_tenant_date', 'email_app_usage', ['tenant_id', 'report_date'], unique=False)

    op.create_table('directory_accounts',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('tenant_id', sa.Integer(), nullable=False),
    sa.Column('entra_id', sa.String(length=36), nullable=False),
    sa.Column('upn', sa.String(length=320), nullable=False),
    sa.Column('display_name', sa.String(length=300), nullable=True),
    sa.Column('mail', sa.String(length=320), nullable=True),
    sa.Column('account_enabled', sa.Boolean(), nullable=True),
    sa.Column('user_type', sa.String(length=20), nullable=True),
    sa.Column('license_count', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('password_changed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('external_user_state', sa.String(length=40), nullable=True),
    sa.Column('collected_at', sa.DateTime(timezone=True), nullable=False),
    _tenant_fk('directory_accounts'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_directory_accounts')),
    sa.UniqueConstraint('tenant_id', 'entra_id', name='uq_directory_account')
    )

    op.create_table('health_alerts',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('tenant_id', sa.Integer(), nullable=False),
    sa.Column('key', sa.String(length=400), nullable=False),
    sa.Column('category', sa.String(length=40), nullable=False),
    sa.Column('severity', sa.String(length=20), nullable=False),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('notified_at', sa.DateTime(timezone=True), nullable=True),
    _tenant_fk('health_alerts'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_health_alerts')),
    sa.UniqueConstraint('tenant_id', 'key', name='uq_health_alert')
    )
    op.create_index('ix_health_alerts_tenant_open', 'health_alerts', ['tenant_id', 'resolved_at'], unique=False)

    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.add_column(sa.Column('alerts_enabled', sa.Boolean(), nullable=False, server_default=sa.true()))
        batch_op.add_column(sa.Column('alert_emails_lab', sa.JSON(), nullable=False, server_default='[]'))
        batch_op.add_column(sa.Column('alert_emails_client', sa.JSON(), nullable=False, server_default='[]'))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.drop_column('alert_emails_client')
        batch_op.drop_column('alert_emails_lab')
        batch_op.drop_column('alerts_enabled')
    op.drop_index('ix_health_alerts_tenant_open', table_name='health_alerts')
    op.drop_table('health_alerts')
    op.drop_table('directory_accounts')
    op.drop_index('ix_email_app_usage_tenant_date', table_name='email_app_usage')
    op.drop_table('email_app_usage')
    op.drop_index('ix_storage_usage_tenant_date', table_name='storage_usage')
    op.drop_table('storage_usage')
    op.drop_index('ix_mailbox_usage_tenant_date', table_name='mailbox_usage')
    op.drop_table('mailbox_usage')
