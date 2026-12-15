"""Coleta do módulo 2: eventos de arquivo do log de auditoria do Purview (Graph v1.0), por cliente.

A pesquisa no log (consulta assíncrona, espera e janela) fica em app/modules/audit/search.py.
Registros repetidos (mesmo id) não duplicam.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import Database
from app.core.graph_client import ROLE_AUDIT_SHAREPOINT, AuditRecord
from app.core.jobs import GraphFactory, SkipCollection, TenantCollector, TenantRef
from app.modules.audit.models import FileEvent
from app.modules.audit.operations import AUDITED_OPERATIONS, is_folder_operation
from app.modules.audit.paths import data_get, matching_site, parse_location, site_of
from app.modules.audit.search import (  # noqa: F401 - AuditQueryTimeout reexportado
    FIRST_WINDOW,
    POLL_START_SECONDS,
    QUERY_TIMEOUT,
    AuditQueryTimeout,
    AuditSearch,
    SearchResult,
    SearchSpec,
)

logger = logging.getLogger(__name__)

JOB_AUDIT = "audit_collection"
FILE_SEARCH = SearchSpec("files", ("SharePointFileOperation",), AUDITED_OPERATIONS)
# Páginas do SharePoint (telas de biblioteca como Forms/AllItems.aspx e páginas do site) e o ícone do site,
# que o navegador carrega sozinho, também geram FileAccessed, mas não são arquivos de trabalho: ficam de fora
# e só são contados.
IGNORED_EXTENSIONS = (".aspx",)
IGNORED_PREFIXES = ("__siteicon__",)
OUTSIDE_SITES_SHOWN = 10  # sites fora do monitoramento listados no detalhe da coleta
MISSING_PERMISSION = f"Falta a permissão de aplicativo {ROLE_AUDIT_SHAREPOINT} (consentimento de administrador)."


class AuditCollector(TenantCollector):
    JOB = JOB_AUDIT
    LABEL = "Coleta de auditoria"

    def __init__(self, database: Database, graph_factory: GraphFactory, *, sleep: Any = asyncio.sleep,
                 poll_start: float = POLL_START_SECONDS, timeout: timedelta = QUERY_TIMEOUT,
                 first_window: timedelta = FIRST_WINDOW) -> None:
        super().__init__(database, graph_factory)
        self._search = AuditSearch(database, sleep=sleep, poll_start=poll_start, timeout=timeout,
                                   first_window=first_window)

    async def _run(self, tenant: TenantRef, job_run_id: int) -> dict[str, Any]:
        async with self._graph.open(tenant.entra_tenant_id) as graph:
            if ROLE_AUDIT_SHAREPOINT not in await asyncio.to_thread(graph.granted_app_roles):
                raise SkipCollection(MISSING_PERMISSION)
            found = await self._search.run(graph, tenant, job_run_id, FILE_SEARCH)
        result = await asyncio.to_thread(self._persist, tenant, job_run_id, found)
        return {
            "window_start": found.start.isoformat(), "window_end": found.end.isoformat(),
            "query_id": found.state.query_id, "records_received": len(found.records), "new_events": result.stored,
            "ignored_pages": result.ignored_pages,
            "outside_monitored_sites": sum(result.outside.values()),
            "outside_sites": dict(result.outside.most_common(OUTSIDE_SITES_SHOWN)),
            "operations": dict(result.operations),
            "record_limit_exceeded": found.state.record_limit_exceeded,
        }

    def _persist(self, tenant: TenantRef, job_run_id: int, found: SearchResult) -> StoreResult:
        with self._db.session() as session:
            result = _store_events(session, tenant, job_run_id, found.records)
            AuditSearch.mark_succeeded(session, found, result.stored)
            session.commit()
        return result


@dataclass
class StoreResult:
    stored: int = 0
    ignored_pages: int = 0
    outside: Counter[str] = field(default_factory=Counter)
    operations: Counter[str] = field(default_factory=Counter)


def _store_events(session: Session, tenant: TenantRef, job_run_id: int, records: list[AuditRecord]) -> StoreResult:
    """Grava os eventos novos dos sites monitorados (todos, se nenhum site estiver configurado).

    Conta, para diagnóstico, as ações recebidas, as páginas ignoradas e o que ficou fora dos sites.
    """
    sites = list(tenant.monitored_sites)
    existing = _existing_record_ids(session, tenant.id, [r.record_id for r in records])
    result = StoreResult()
    for record in records:
        result.operations[record.operation] += 1
        if record.record_id in existing or record.operation not in AUDITED_OPERATIONS or not record.object_id:
            continue
        if _is_page(record):
            result.ignored_pages += 1
            continue
        if sites and matching_site(record.object_id, sites) is None:
            result.outside[site_of(record.object_id, record.data) or "?"] += 1
            continue
        location = parse_location(record.object_id, record.data, sites,
                                  is_folder=is_folder_operation(record.operation))
        session.add(FileEvent(
            tenant_id=tenant.id, record_id=record.record_id, occurred_at=record.created,
            operation=record.operation, user_upn=normalize_upn(record.user_upn),
            client_ip=record.client_ip or _str_or_none(data_get(record.data, "ClientIP")), object_id=record.object_id, site_url=location.site_url,
            library=location.library, folder_path=location.folder_path, file_name=location.file_name,
            company=location.company, year=location.year, audit_data=record.data, job_run_id=job_run_id,
        ))
        existing.add(record.record_id)
        result.stored += 1
    return result


def normalize_upn(upn: str | None) -> str | None:
    """E-mail do usuário em minúsculas. Envios feitos por migração vêm no formato de declaração do
    SharePoint (i:0#.f|membership|fulano@org): fica só o que vem depois da última barra vertical."""
    value = (upn or "").strip().lower()
    if "|" in value:
        value = value.rsplit("|", 1)[-1]
    return value or None


def _is_page(record: AuditRecord) -> bool:
    if is_folder_operation(record.operation):
        return False
    name = data_get(record.data, "SourceFileName")
    name = (name if isinstance(name, str) and name else (record.object_id or "").rsplit("/", 1)[-1]).lower()
    return name.endswith(IGNORED_EXTENSIONS) or name.startswith(IGNORED_PREFIXES)


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


ID_LOOKUP_BATCH = 500


def _existing_record_ids(session: Session, tenant_id: int, record_ids: list[str]) -> set[str]:
    """Ids já gravados, consultados em lotes (limite de parâmetros por consulta no banco)."""
    found: set[str] = set()
    unique = sorted(set(record_ids))
    for i in range(0, len(unique), ID_LOOKUP_BATCH):
        batch = unique[i:i + ID_LOOKUP_BATCH]
        found.update(session.scalars(select(FileEvent.record_id).where(
            FileEvent.tenant_id == tenant_id, FileEvent.record_id.in_(batch))))
    return found
