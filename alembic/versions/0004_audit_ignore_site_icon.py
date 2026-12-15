"""audit: remove eventos do ícone do site

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-15 11:00:00

O navegador carrega o ícone do site (SiteAssets/__siteIcon__*.png) a cada visita, e isso aparece no log
como FileAccessed. A coleta passa a ignorá-lo; os eventos já gravados são removidos (seguem no Purview).
"""
from typing import Sequence, Union

from alembic import op


revision: str = '0004'
down_revision: Union[str, Sequence[str], None] = '0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("DELETE FROM file_events WHERE lower(file_name) LIKE '\\_\\_siteicon\\_\\_%' ESCAPE '\\'")


def downgrade() -> None:
    pass
