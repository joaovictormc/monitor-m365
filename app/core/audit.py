"""Registro na trilha de auditoria (audit_log)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.auth import Principal
from app.core.models import AuditLog

SYSTEM_ACTOR = "sistema"


def record(
    session: Session,
    principal: Principal | None,
    action: str,
    *,
    tenant_id: int | None = None,
    target: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Adiciona o registro na sessão; o commit fica com quem chama (mesma transação da ação).

    principal=None marca ações do próprio sistema (ex.: sincronização do cliente a partir do .env).
    """
    entry = AuditLog(
        tenant_id=tenant_id,
        actor=principal.username if principal else SYSTEM_ACTOR,
        actor_tenant_id=principal.entra_tenant_id if principal else None,
        action=action,
        target=target,
        details=details or {},
    )
    session.add(entry)
    return entry
