"""Jobs agendados (APScheduler dentro do app) e disparo de coletas sob demanda."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Protocol

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger

from app.core.config import Settings
from app.core.jobs import CollectionOutcome, TenantCollector

logger = logging.getLogger(__name__)

DAILY_JOB_ID = "usage_collection_daily"
DIGEST_JOB_ID = "alerts_digest_weekly"


class DigestSender(Protocol):
    async def digest_all(self) -> list[Any]: ...
MISFIRE_GRACE_SECONDS = 3600


class JobScheduler:
    """Coleta diária (uso, auditoria de arquivos e permissões, todos os clientes ativos) e disparos manuais."""

    def __init__(self, settings: Settings, usage_collector: TenantCollector,
                 audit_collector: TenantCollector | None = None,
                 permissions_collector: TenantCollector | None = None,
                 health_collector: TenantCollector | None = None,
                 digest_sender: DigestSender | None = None,
                 security_collector: TenantCollector | None = None) -> None:
        self._settings = settings
        self._collectors: dict[str, TenantCollector] = {"usage": usage_collector}
        if audit_collector is not None:
            self._collectors["audit"] = audit_collector
        if permissions_collector is not None:
            self._collectors["permissions"] = permissions_collector
        if security_collector is not None:
            # Antes da saúde: o aviso imediato de críticos (no fim da saúde) já inclui os de segurança
            self._collectors["security"] = security_collector
        if health_collector is not None:
            # Por último: os alertas usam as licenças e os usuários que a coleta de uso acabou de gravar
            self._collectors["health"] = health_collector
        self._digest_sender = digest_sender
        self._scheduler = AsyncIOScheduler(timezone=settings.timezone)
        self._background: set[asyncio.Task[CollectionOutcome]] = set()

    async def daily_collection(self, trigger: str = "scheduled") -> list[CollectionOutcome]:
        """Uma coleta depois da outra: menos chamadas simultâneas ao Graph de cada cliente."""
        outcomes: list[CollectionOutcome] = []
        for collector in self._collectors.values():
            outcomes.extend(await collector.collect_all(trigger=trigger))
        return outcomes

    def start(self) -> None:
        self._scheduler.add_job(
            self.daily_collection,
            CronTrigger(hour=self._settings.collection_hour, minute=self._settings.collection_minute,
                        timezone=self._settings.timezone),
            id=DAILY_JOB_ID,
            kwargs={"trigger": "scheduled"},
            coalesce=True,
            max_instances=1,
            misfire_grace_time=MISFIRE_GRACE_SECONDS,
            replace_existing=True,
        )
        if self._digest_sender is not None:
            self._scheduler.add_job(
                self._digest_sender.digest_all,
                CronTrigger(day_of_week=self._settings.alerts_digest_weekday, hour=self._settings.alerts_digest_hour,
                            timezone=self._settings.timezone),
                id=DIGEST_JOB_ID, coalesce=True, max_instances=1, misfire_grace_time=MISFIRE_GRACE_SECONDS,
                replace_existing=True,
            )
        self._scheduler.start()
        logger.info("Coleta diária agendada para %02d:%02d (%s)", self._settings.collection_hour,
                    self._settings.collection_minute, self._settings.timezone)

    def shutdown(self) -> None:
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)

    def collect_now(self, tenant_id: int, triggered_by: str, kind: str = "usage") -> bool:
        """Dispara a coleta (usage, audit, permissions, security ou health) de um cliente em segundo plano. False se já estiver em andamento."""
        collector = self._collectors[kind]
        # Reserva no ato: dois cliques seguidos não disparam duas coletas
        if not collector.reserve(tenant_id):
            return False
        task = asyncio.get_running_loop().create_task(
            collector.collect_tenant(tenant_id, trigger="manual", triggered_by=triggered_by, reserved=True)
        )
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return True
