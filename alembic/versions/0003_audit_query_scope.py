"""audit query scope (sites e ações de cada consulta)

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-15 09:30:00

Cada consulta passa a guardar os sites monitorados e as ações pedidas. Consultas antigas ficam sem esse
registro e por isso não contam para a janela: a próxima coleta busca de novo os últimos 30 dias.
Os eventos de páginas do SharePoint (.aspx: telas de biblioteca e páginas do site) deixam de ser
gravados; os já gravados são removidos (continuam disponíveis no log do Purview).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('audit_query_runs', sa.Column('monitored_sites', sa.JSON(), nullable=True))
    op.add_column('audit_query_runs', sa.Column('operations', sa.JSON(), nullable=True))
    op.execute("DELETE FROM file_events WHERE lower(file_name) LIKE '%.aspx'")


def downgrade() -> None:
    op.drop_column('audit_query_runs', 'operations')
    op.drop_column('audit_query_runs', 'monitored_sites')
