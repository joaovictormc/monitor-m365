"""Base das coletas por cliente (módulo 1: uso; módulo 2: auditoria de arquivos).

Cada execução gera um registro em job_runs. Um erro em um cliente fica registrado e não interrompe
os demais. Um cliente só tem uma coleta de cada tipo por vez (reserve/is_running).
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import Database, utcnow
from app.core.graph_client import GraphGateway
from app.core.models import JobRun, Tenant

logger = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 2000


class GraphFactory(Protocol):
    def open(self, entra_tenant_id: str) -> AbstractAsyncContextManager[GraphGateway]: ...


@dataclass(frozen=True)
class CollectionOutcome:
    tenant_id: int
    status: str  # success | error | skipped
    job_run_id: int | None = None
    error: str | None = None


@dataclass(frozen=True)
class TenantRef:
    id: int
    entra_tenant_id: str
    is_active: bool
    monitored_sites: tuple[str, ...] = ()


class SkipCollection(Exception):
    """A coleta não se aplica agora (ex.: permissão opcional não concedida). Vira status 'skipped'."""


class TenantCollector:
    """Molde de uma coleta por cliente. Subclasses definem JOB e implementam _run."""

    JOB: ClassVar[str] = ""
    LABEL: ClassVar[str] = "coleta"

    def __init__(self, database: Database, graph_factory: GraphFactory) -> None:
        self._db = database
        self._graph = graph_factory
        self._running: set[int] = set()

    # ---------- API pública ----------

    def is_running(self, tenant_id: int) -> bool:
        return tenant_id in self._running

    def reserve(self, tenant_id: int) -> bool:
        """Marca o cliente como em coleta já no clique (antes de a tarefa começar). False se já estiver."""
        if tenant_id in self._running:
            return False
        self._running.add(tenant_id)
        return True

    async def collect_all(self, trigger: str = "scheduled") -> list[CollectionOutcome]:
        tenant_ids = await asyncio.to_thread(self._active_tenant_ids)
        outcomes = []
        for tenant_id in tenant_ids:
            # collect_tenant nunca propaga exceção: um cliente não derruba os outros
            outcomes.append(await self.collect_tenant(tenant_id, trigger=trigger))
        return outcomes

    async def collect_tenant(
        self, tenant_id: int, *, trigger: str = "manual", triggered_by: str | None = None,
        reserved: bool = False,
    ) -> CollectionOutcome:
        """reserved=True quando quem chama já fez reserve(tenant_id)."""
        if not reserved and not self.reserve(tenant_id):
            return CollectionOutcome(tenant_id, "skipped", error="Coleta já em andamento")
        job_run_id: int | None = None
        try:
            tenant = await asyncio.to_thread(self._load_tenant, tenant_id)
            if tenant is None or not tenant.is_active:
                return CollectionOutcome(tenant_id, "skipped", error="Cliente inexistente ou inativo")
            job_run_id = await asyncio.to_thread(self._start_job, tenant_id, trigger, triggered_by)
            details = await self._run(tenant, job_run_id)
            await asyncio.to_thread(self._finish_job, job_run_id, "success", None, details)
            return CollectionOutcome(tenant_id, "success", job_run_id)
        except SkipCollection as exc:
            message = str(exc)[:MAX_ERROR_LENGTH]
            logger.info("%s ignorada para o cliente %s: %s", self.LABEL, tenant_id, message)
            if job_run_id is not None:
                await asyncio.to_thread(self._finish_job, job_run_id, "skipped", message, {})
            return CollectionOutcome(tenant_id, "skipped", job_run_id, message)
        except Exception as exc:  # noqa: BLE001 - registrado em job_runs e no log
            message = f"{type(exc).__name__}: {exc}"[:MAX_ERROR_LENGTH]
            logger.exception("%s falhou para o cliente %s", self.LABEL, tenant_id)
            if job_run_id is not None:
                await asyncio.to_thread(self._finish_job, job_run_id, "error", message, {})
            return CollectionOutcome(tenant_id, "error", job_run_id, message)
        finally:
            self._running.discard(tenant_id)

    async def _run(self, tenant: TenantRef, job_run_id: int) -> dict[str, Any]:
        raise NotImplementedError

    # ---------- Banco (executado em thread) ----------

    def _active_tenant_ids(self) -> list[int]:
        with self._db.session() as session:
            return list(session.scalars(select(Tenant.id).where(Tenant.is_active.is_(True)).order_by(Tenant.id)))

    def _load_tenant(self, tenant_id: int) -> TenantRef | None:
        with self._db.session() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                return None
            return TenantRef(tenant.id, tenant.entra_tenant_id, tenant.is_active,
                             tuple(tenant.monitored_sites or ()))

    def _start_job(self, tenant_id: int, trigger: str, triggered_by: str | None) -> int:
        with self._db.session() as session:
            run = JobRun(tenant_id=tenant_id, job=self.JOB, trigger=trigger, triggered_by=triggered_by,
                         status="running", details={})
            session.add(run)
            session.commit()
            return run.id

    def _finish_job(self, job_run_id: int, status: str, error: str | None, details: dict[str, Any]) -> None:
        with self._db.session() as session:
            run = session.get(JobRun, job_run_id)
            if run is None:
                return
            run.status = status
            run.error = error
            run.details = details
            run.finished_at = utcnow()
            session.commit()


# ---------- Consultas de execuções (telas) ----------

def latest_job(session: Session, tenant_id: int, job: str, *, manual_only: bool = False) -> JobRun | None:
    query = select(JobRun).where(JobRun.tenant_id == tenant_id, JobRun.job == job)
    if manual_only:
        query = query.where(JobRun.trigger == "manual")
    return session.scalar(query.order_by(JobRun.started_at.desc(), JobRun.id.desc()).limit(1))


def in_manual_cooldown(session: Session, tenant_id: int, job: str, cooldown: timedelta) -> bool:
    """Gestores têm intervalo mínimo entre coletas manuais (evita throttling no ambiente do cliente)."""
    last = latest_job(session, tenant_id, job, manual_only=True)
    if last is None:
        return False
    started = last.started_at if last.started_at.tzinfo else last.started_at.replace(tzinfo=UTC)
    return datetime.now(UTC) - started < cooldown
