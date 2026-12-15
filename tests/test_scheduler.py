"""Agendador: job diário registrado e disparo manual sem duplicar coleta em andamento."""

from __future__ import annotations

import asyncio

from app.core.config import Settings
from app.core.scheduler import DAILY_JOB_ID, JobScheduler
from app.modules.usage.collector import CollectionOutcome


class SlowCollector:
    def __init__(self) -> None:
        self.running: set[int] = set()
        self.calls: list[tuple[int, str]] = []
        self.release = asyncio.Event()

    def is_running(self, tenant_id: int) -> bool:
        return tenant_id in self.running

    def reserve(self, tenant_id: int) -> bool:
        if tenant_id in self.running:
            return False
        self.running.add(tenant_id)
        return True

    async def collect_all(self, trigger: str = "scheduled") -> list[CollectionOutcome]:
        return []

    async def collect_tenant(self, tenant_id: int, *, trigger: str, triggered_by: str | None,
                             reserved: bool = False) -> CollectionOutcome:
        assert reserved and tenant_id in self.running  # o disparo manual reserva antes de criar a tarefa
        self.calls.append((tenant_id, triggered_by or ""))
        await self.release.wait()
        self.running.discard(tenant_id)
        return CollectionOutcome(tenant_id, "success")


async def test_daily_job_registered_with_configured_time(settings: Settings) -> None:
    scheduler = JobScheduler(settings.model_copy(update={"collection_hour": 2, "collection_minute": 30}),
                             SlowCollector())  # type: ignore[arg-type]
    scheduler.start()
    try:
        job = scheduler._scheduler.get_job(DAILY_JOB_ID)
        fields = {f.name: str(f) for f in job.trigger.fields}
        assert (fields["hour"], fields["minute"]) == ("2", "30")
        assert job.kwargs == {"trigger": "scheduled"} and job.func == scheduler.daily_collection
    finally:
        scheduler.shutdown()


async def test_collect_now_does_not_start_duplicate(settings: Settings) -> None:
    collector = SlowCollector()
    scheduler = JobScheduler(settings, collector)  # type: ignore[arg-type]
    assert scheduler.collect_now(1, "tec@lab") is True
    # Sem ceder o loop: a tarefa ainda não começou, mas o cliente já está reservado
    assert collector.is_running(1)
    assert scheduler.collect_now(1, "tec@lab") is False
    collector.release.set()
    await asyncio.sleep(0.01)
    assert collector.calls == [(1, "tec@lab")]


class RecordingCollector:
    def __init__(self, name: str, log: list[str], outcome: str = "success") -> None:
        self.name, self.log, self.outcome = name, log, outcome

    async def collect_all(self, trigger: str = "scheduled") -> list[CollectionOutcome]:
        self.log.append(f"{self.name}:{trigger}")
        return [CollectionOutcome(1, self.outcome)]


async def test_daily_collection_runs_usage_then_audit(settings: Settings) -> None:
    log: list[str] = []
    scheduler = JobScheduler(settings, RecordingCollector("usage", log, "error"),  # type: ignore[arg-type]
                             RecordingCollector("audit", log))  # type: ignore[arg-type]
    outcomes = await scheduler.daily_collection()
    assert log == ["usage:scheduled", "audit:scheduled"]  # erro no módulo 1 não impede o módulo 2
    assert [o.status for o in outcomes] == ["error", "success"]
