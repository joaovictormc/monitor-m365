"""Pesquisa no log de auditoria do Purview (Graph v1.0), compartilhada pelos módulos 2 e 3.

Fluxo da API (assíncrona do lado da Microsoft): cria a consulta (POST /security/auditLog/queries),
acompanha a situação até 'succeeded' e lê os registros (GET .../records, com paginação).

Janela: continua da última consulta concluída do mesmo tipo, com os mesmos sites e ações (1 dia de
sobreposição); senão, busca o período inicial. Assim, mudar os sites monitorados ou incluir uma ação busca o
período de novo, mesmo que a mudança aconteça com uma coleta em andamento.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import Database, utcnow
from app.core.graph_client import AuditQueryState, AuditRecord, GraphError, GraphGateway
from app.core.jobs import TenantRef
from app.modules.audit.models import AuditQueryRun
from app.modules.audit.paths import site_root

FIRST_WINDOW = timedelta(days=180)  # padrão; o app usa AUDIT_FIRST_WINDOW_DAYS
WINDOW_OVERLAP = timedelta(days=1)
AUDIT_RETENTION = timedelta(days=180)  # Audit (Standard)
POLL_START_SECONDS = 20.0
POLL_MAX_SECONDS = 120.0
QUERY_TIMEOUT = timedelta(minutes=45)
SCOPE_LOOKBACK = 50  # consultas concluídas examinadas para achar uma do mesmo escopo
DEFAULT_KIND = "files"


class AuditQueryTimeout(TimeoutError):
    pass


@dataclass(frozen=True)
class SearchSpec:
    kind: str  # "files" (módulo 2) | "permissions" (módulo 3)
    record_types: tuple[str, ...]
    operations: tuple[str, ...]


@dataclass(frozen=True)
class SearchResult:
    run_id: int
    start: datetime
    end: datetime
    state: AuditQueryState
    records: list[AuditRecord]


class AuditSearch:
    def __init__(self, database: Database, *, sleep: Any = asyncio.sleep, poll_start: float = POLL_START_SECONDS,
                 timeout: timedelta = QUERY_TIMEOUT, first_window: timedelta = FIRST_WINDOW) -> None:
        self._db = database
        self._sleep = sleep
        self._poll_start = poll_start
        self._timeout = timeout
        self._first_window = min(first_window, AUDIT_RETENTION)

    async def run(self, graph: GraphGateway, tenant: TenantRef, job_run_id: int, spec: SearchSpec) -> SearchResult:
        """Cria a consulta, espera concluir e lê os registros. Em erro, marca a consulta e propaga."""
        start, end = await asyncio.to_thread(self._window, tenant, spec)
        state = await graph.create_audit_query(f"monitor-m365 {spec.kind} {start:%Y-%m-%d}..{end:%Y-%m-%d}",
                                               start, end, list(spec.operations),
                                               record_types=list(spec.record_types))
        run_id = await asyncio.to_thread(self._start_query, tenant, job_run_id, spec, state.query_id, start, end)
        try:
            state = await self._wait(graph, state)
            records = await graph.list_audit_records(state.query_id)
        except Exception as exc:
            status = "timeout" if isinstance(exc, AuditQueryTimeout) else "failed"
            await asyncio.to_thread(self._close_query, run_id, status)
            raise
        return SearchResult(run_id, start, end, state, records)

    @staticmethod
    def mark_succeeded(session: Session, result: SearchResult, stored: int) -> None:
        """Na mesma transação que grava os eventos: a janela só avança se os eventos foram gravados."""
        run = session.get(AuditQueryRun, result.run_id)
        if run is not None:
            run.status = "succeeded"
            run.records_received = len(result.records)
            run.records_stored = stored
            run.record_limit_exceeded = result.state.record_limit_exceeded
            run.finished_at = utcnow()

    async def _wait(self, graph: GraphGateway, state: AuditQueryState) -> AuditQueryState:
        """Acompanha a consulta com espera crescente até concluir, falhar ou estourar o tempo."""
        waited = 0.0
        interval = self._poll_start
        while state.status != "succeeded":
            if state.status in ("failed", "cancelled"):
                raise GraphError(f"Consulta de auditoria terminou como '{state.status}'")
            if waited >= self._timeout.total_seconds():
                minutes = int(waited // 60)
                raise AuditQueryTimeout(f"Consulta de auditoria ainda em andamento após {minutes} min; "
                                        "a próxima coleta repete a janela")
            await self._sleep(interval)
            waited += interval
            interval = min(interval * 1.5, POLL_MAX_SECONDS)
            state = await graph.get_audit_query(state.query_id)
        return state

    # ---------- Banco (executado em thread) ----------

    def _window(self, tenant: TenantRef, spec: SearchSpec) -> tuple[datetime, datetime]:
        end = datetime.now(UTC).replace(microsecond=0)
        with self._db.session() as session:
            runs = session.execute(
                select(AuditQueryRun.window_end, AuditQueryRun.kind, AuditQueryRun.monitored_sites,
                       AuditQueryRun.operations)
                .where(AuditQueryRun.tenant_id == tenant.id, AuditQueryRun.status == "succeeded")
                .order_by(AuditQueryRun.window_end.desc()).limit(SCOPE_LOOKBACK)).all()
        last_end = next((r.window_end for r in runs
                         if _same_scope(r.kind, r.monitored_sites, r.operations, tenant, spec)), None)
        if last_end is None:
            start = end - self._first_window
        else:
            last_end = last_end if last_end.tzinfo else last_end.replace(tzinfo=UTC)
            start = last_end - WINDOW_OVERLAP
        return max(start, end - AUDIT_RETENTION), end

    def _start_query(self, tenant: TenantRef, job_run_id: int, spec: SearchSpec, query_id: str, start: datetime,
                     end: datetime) -> int:
        with self._db.session() as session:
            run = AuditQueryRun(tenant_id=tenant.id, job_run_id=job_run_id, graph_query_id=query_id,
                                window_start=start, window_end=end, status="running", kind=spec.kind,
                                monitored_sites=site_scope(tenant.monitored_sites),
                                operations=list(spec.operations))
            session.add(run)
            session.commit()
            return run.id

    def _close_query(self, run_id: int, status: str) -> None:
        with self._db.session() as session:
            run = session.get(AuditQueryRun, run_id)
            if run is not None and run.status == "running":
                run.status = status
                run.finished_at = utcnow()
                session.commit()


def site_scope(sites: tuple[str, ...] | list[str]) -> list[str]:
    return sorted({site_root(site).lower() for site in sites})


def _same_scope(kind: str | None, sites: list[str] | None, operations: list[str] | None, tenant: TenantRef,
                spec: SearchSpec) -> bool:
    """Consulta antiga (sem registro de escopo) não conta: força a busca do período inicial."""
    if sites is None or operations is None or (kind or DEFAULT_KIND) != spec.kind:
        return False
    return sites == site_scope(tenant.monitored_sites) and set(spec.operations) <= set(operations)
