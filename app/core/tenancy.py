"""Cliente da instalação e contexto da requisição.

Cada instalação atende um único cliente, definido no .env (TENANT_ID). O registro do cliente no banco
é sincronizado com o .env na subida; o navegador nunca escolhe o cliente.
As tabelas de dados mantêm tenant_id e toda consulta filtra por ele (defesa em profundidade).
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import dataclass

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import AccessDenied, Principal, role_group
from app.core.config import Settings
from app.core.db import Database
from app.core.delegated import DelegatedToken, DelegatedTokenStore
from app.core.models import Tenant

SESSION_PRINCIPAL = "principal"
# Chave (aleatória) do token delegado do técnico no DelegatedTokenStore; o token não vai para o cookie
SESSION_DELEGATED = "delegated_key"
# Último uso da sessão (segundos desde 1970), para encerrar por inatividade
SESSION_LAST_SEEN = "last_seen"
# O navegador avisa a atividade do usuário no máximo a cada minuto; esta folga evita encerrar antes do aviso
IDLE_GRACE_SECONDS = 60
# Requisições automáticas (ex.: acompanhar uma coleta) não contam como uso
BACKGROUND_HEADER = "X-Background"
REASON_IDLE = "inatividade"
REASON_EXPIRED = "expirada"


class NotAuthenticated(Exception):
    """Sessão ausente, expirada ou encerrada. `reason` explica o motivo na tela de entrada."""

    def __init__(self, reason: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class TenantContext:
    tenant_id: int
    name: str
    inactive_days: int
    names_concealed: bool
    principal: Principal


def ensure_tenant(database: Database, settings: Settings) -> int:
    """Cria ou atualiza o cliente desta instalação a partir do .env e desativa qualquer outro registro.

    Outro registro só existe se o TENANT_ID do .env mudou: os dados antigos ficam no banco, mas
    deixam de ser coletados e exibidos.
    """
    with database.session() as session:
        tenant = session.scalar(select(Tenant).where(Tenant.entra_tenant_id == settings.tenant_id))
        if tenant is None:
            tenant = Tenant(name=settings.tenant_name, entra_tenant_id=settings.tenant_id,
                            manager_group_id=settings.manager_group_id, monitored_sites=[],
                            inactive_days=settings.default_inactive_days, is_active=True)
            session.add(tenant)
            session.flush()
            audit.record(session, None, "tenant.create", tenant_id=tenant.id, target=tenant.name,
                         details={"origem": ".env", "entra_tenant_id": settings.tenant_id})
        else:
            _sync_from_env(session, tenant, settings)
        others = session.scalars(select(Tenant).where(Tenant.id != tenant.id, Tenant.is_active.is_(True)))
        for other in others:
            other.is_active = False
            audit.record(session, None, "tenant.deactivate", tenant_id=other.id, target=other.name,
                         details={"motivo": "TENANT_ID do .env aponta para outro ambiente"})
        session.commit()
        return tenant.id


def _sync_from_env(session: Session, tenant: Tenant, settings: Settings) -> None:
    wanted = {"name": settings.tenant_name, "manager_group_id": settings.manager_group_id, "is_active": True}
    changes = {k: {"de": getattr(tenant, k), "para": v} for k, v in wanted.items() if getattr(tenant, k) != v}
    if not changes:
        return
    for key, value in wanted.items():
        setattr(tenant, key, value)
    audit.record(session, None, "tenant.update", tenant_id=tenant.id, target=tenant.name,
                 details={"origem": ".env", **changes})


def clear_session(request: Request) -> None:
    """Encerra a sessão e descarta o token delegado do técnico (se houver)."""
    store: DelegatedTokenStore | None = getattr(request.app.state, "delegated_tokens", None)
    if store is not None:
        store.discard(request.session.get(SESSION_DELEGATED))
    request.session.clear()


def get_db(request: Request) -> Iterator[Session]:
    database: Database = request.app.state.database
    session = database.session()
    try:
        yield session
    finally:
        session.close()


def get_principal(request: Request) -> Principal:
    data = request.session.get(SESSION_PRINCIPAL)
    if not data:
        raise NotAuthenticated()
    try:
        principal = Principal.from_session(data)
    except (KeyError, ValueError) as exc:
        clear_session(request)
        raise NotAuthenticated() from exc
    settings: Settings = request.app.state.settings
    # Duração absoluta: o cookie é renovado a cada resposta, então a idade conta a partir do login
    now = time.time()
    if now - principal.auth_time > settings.session_max_age_seconds:
        clear_session(request)
        raise NotAuthenticated(REASON_EXPIRED)
    _check_idle(request, settings, now)
    # Revalida a cada requisição: troca de ambiente ou de grupo no .env encerra a sessão
    if principal.entra_tenant_id != settings.tenant_id or principal.group_id != role_group(settings, principal.role):
        clear_session(request)
        raise AccessDenied("Sessão inválida para a configuração atual. Entre novamente.")
    return principal


def _check_idle(request: Request, settings: Settings, now: float) -> None:
    """Encerra a sessão sem uso por SESSION_IDLE_MINUTES; qualquer requisição do usuário renova o prazo."""
    if settings.session_idle_minutes <= 0:
        return
    last_seen = request.session.get(SESSION_LAST_SEEN)
    limit = settings.session_idle_minutes * 60 + IDLE_GRACE_SECONDS
    # Sessão antiga, sem o registro de uso: conta a partir de agora em vez de derrubar quem já estava logado
    if isinstance(last_seen, (int, float)) and now - last_seen > limit:
        clear_session(request)
        raise NotAuthenticated(REASON_IDLE)
    if request.headers.get(BACKGROUND_HEADER) != "1" or not isinstance(last_seen, (int, float)):
        request.session[SESSION_LAST_SEEN] = int(now)


def require_lab_staff(principal: Principal = Depends(get_principal)) -> Principal:
    if not principal.is_lab_staff:
        raise AccessDenied("Área restrita aos técnicos da LAB")
    return principal


def get_delegated_token(request: Request, principal: Principal = Depends(require_lab_staff)) -> DelegatedToken | None:
    """Token delegado válido do técnico logado, ou None se ainda não autorizou (ou expirou)."""
    store: DelegatedTokenStore = request.app.state.delegated_tokens
    return store.get(request.session.get(SESSION_DELEGATED), principal.oid)


def get_tenant_context(
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> TenantContext:
    settings: Settings = request.app.state.settings
    tenant = db.scalar(select(Tenant).where(Tenant.entra_tenant_id == settings.tenant_id))
    if tenant is None or not tenant.is_active or tenant.id != principal.tenant_id:
        clear_session(request)
        raise AccessDenied("Cliente não configurado ou sessão inválida")
    return TenantContext(tenant.id, tenant.name, tenant.inactive_days, tenant.reports_names_concealed, principal)
