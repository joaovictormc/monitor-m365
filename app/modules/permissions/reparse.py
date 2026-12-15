"""Recalcula os campos derivados dos eventos de permissão já gravados, a partir do caminho e do auditData.

Não chama a Microsoft. Roda junto com o recálculo do módulo 2: python -m app.modules.audit.reparse
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.audit.collector import normalize_upn
from app.modules.permissions.models import PermissionEvent
from app.modules.permissions.parsing import parse_permission

BATCH = 1000
FIELDS = ("site_url", "item_type", "item_path", "library", "item_name", "target_name", "target_type",
          "permission", "sharepoint_group", "sharing_id")


def reparse_permission_events(session: Session, tenant_id: int) -> int:
    """Atualiza os eventos do cliente e devolve quantos mudaram. O commit fica com quem chama."""
    changed = 0
    events = session.scalars(select(PermissionEvent).where(PermissionEvent.tenant_id == tenant_id)
                             .order_by(PermissionEvent.id).execution_options(yield_per=BATCH))
    for event in events:
        data = event.audit_data if isinstance(event.audit_data, dict) else {}
        fields = parse_permission(event.object_id, data)
        updates = {name: getattr(fields, name) for name in FIELDS}
        updates["user_upn"] = normalize_upn(event.user_upn)
        diff = {k: v for k, v in updates.items() if getattr(event, k) != v}
        if diff:
            for key, value in diff.items():
                setattr(event, key, value)
            changed += 1
    return changed
