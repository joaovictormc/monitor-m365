"""Recalcula os campos derivados dos eventos já gravados (biblioteca, pasta, nome, Empresa, Ano e usuário),
dos módulos 2 (file_events) e 3 (permission_events).

Usa o caminho e o auditData guardados: não chama a Microsoft. Rode depois de mudar as
regras de interpretação do caminho:

    python -m app.modules.audit.reparse
"""

from __future__ import annotations

import logging
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import Database
from app.core.models import Tenant
from app.modules.audit.collector import normalize_upn
from app.modules.audit.models import FileEvent
from app.modules.audit.operations import is_folder_operation
from app.modules.audit.paths import parse_location
from app.modules.permissions.reparse import reparse_permission_events

logger = logging.getLogger(__name__)

BATCH = 1000
FIELDS = ("site_url", "library", "folder_path", "file_name", "company", "year")


def reparse_events(session: Session, tenant_id: int) -> int:
    """Atualiza os eventos do cliente e devolve quantos mudaram. O commit fica com quem chama."""
    tenant = session.get(Tenant, tenant_id)
    sites = list(tenant.monitored_sites or []) if tenant else []
    changed = 0
    events = session.scalars(select(FileEvent).where(FileEvent.tenant_id == tenant_id)
                             .order_by(FileEvent.id).execution_options(yield_per=BATCH))
    for event in events:
        data = event.audit_data if isinstance(event.audit_data, dict) else {}
        location = parse_location(event.object_id, data, sites, is_folder=is_folder_operation(event.operation))
        updates = {field: getattr(location, field) for field in FIELDS}
        updates["user_upn"] = normalize_upn(event.user_upn)
        diff = {k: v for k, v in updates.items() if getattr(event, k) != v}
        if diff:
            for key, value in diff.items():
                setattr(event, key, value)
            changed += 1
    return changed


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    database = Database(get_settings().database_url)
    with database.session() as session:
        tenant_ids = list(session.scalars(select(Tenant.id)))
        for tenant_id in tenant_ids:
            changed = reparse_events(session, tenant_id)
            changed_permissions = reparse_permission_events(session, tenant_id)
            session.commit()
            logger.info("Cliente %s: %s evento(s) de arquivo e %s de permissão atualizado(s)", tenant_id, changed,
                        changed_permissions)
    return 0


if __name__ == "__main__":
    sys.exit(main())
