"""Coletor do módulo 2 com o Graph simulado: janela, espera, permissão, filtro de site e duplicados."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.db import Database
from app.core.graph_client import AuditRecord, GraphError
from app.core.models import JobRun, Tenant
from app.modules.audit.collector import (
    AUDITED_OPERATIONS,
    JOB_AUDIT,
    MISSING_PERMISSION,
    AuditCollector,
)
from app.modules.audit.models import AuditQueryRun, FileEvent
from tests.conftest import TENANT_A, TENANT_B
from tests.fakes import ALL_ROLES, FakeFactory, FakeGateway

SITE = "https://barboza.sharepoint.com/sites/Central"
AUDIT_ROLES = ALL_ROLES | {"AuditLogsQuery-SharePoint.Read.All"}
NOW = datetime.now(UTC)


def record(rid: str, operation: str = "FileAccessed", path: str = "Fiscal/Empresas/ACME/2026/nf.pdf",
           user: str = "Ana@Barboza.com.br", site: str = SITE) -> AuditRecord:
    return AuditRecord(rid, NOW - timedelta(hours=1), operation, user, "200.1.2.3", f"{site}/{path}",
                       {"SiteUrl": site + "/"})


def add_tenant(db: Database, entra_id: str, sites: list[str] | None = None, active: bool = True) -> int:
    with db.session() as s:
        tenant = Tenant(name=entra_id[:4], entra_tenant_id=entra_id, monitored_sites=sites or [], is_active=active)
        s.add(tenant)
        s.commit()
        return tenant.id


async def _no_sleep(_s: float) -> None:
    return None


def collector(db: Database, gateways: dict[str, FakeGateway], **kwargs) -> AuditCollector:  # type: ignore[no-untyped-def]
    return AuditCollector(db, FakeFactory(gateways), sleep=kwargs.pop("sleep", _no_sleep), **kwargs)


def _events(db: Database, tenant_id: int) -> list[FileEvent]:
    with db.session() as s:
        return list(s.scalars(select(FileEvent).where(FileEvent.tenant_id == tenant_id).order_by(FileEvent.record_id)))


def _job(db: Database, job_run_id: int) -> JobRun:
    with db.session() as s:
        return s.get(JobRun, job_run_id)


async def test_collects_and_parses_events(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_records=[
        record("r1"), record("r2", "FileDownloaded"), record("r3", "FileModified", "DP/Folha/ponto.xlsx")])
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)

    assert outcome.status == "success"
    query = gateway.audit_queries[0]
    assert query["operations"] == list(AUDITED_OPERATIONS)
    assert query["end"] - query["start"] == timedelta(days=180)
    events = _events(database, tid)
    assert [e.operation for e in events] == ["FileAccessed", "FileDownloaded", "FileModified"]
    first = events[0]
    assert (first.library, first.company, first.year, first.file_name) == ("Fiscal", "ACME", "2026", "nf.pdf")
    assert first.user_upn == "ana@barboza.com.br"
    assert first.job_run_id == outcome.job_run_id
    job = _job(database, outcome.job_run_id)
    assert job.job == JOB_AUDIT and job.details["new_events"] == 3
    with database.session() as s:
        run = s.scalars(select(AuditQueryRun)).one()
        assert (run.status, run.records_received, run.records_stored) == ("succeeded", 3, 3)


async def test_waits_until_query_succeeds_with_growing_interval(database: Database) -> None:
    tid = add_tenant(database, TENANT_A)
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)

    gateway = FakeGateway(roles=AUDIT_ROLES, audit_statuses=["notStarted", "running", "running", "succeeded"],
                          audit_records=[record("r1")])
    outcome = await collector(database, {TENANT_A: gateway}, sleep=sleep, poll_start=10).collect_tenant(tid)
    assert outcome.status == "success"
    assert gateway.audit_polls == 3
    assert slept == [10, 15, 22.5]


async def test_failed_query_is_error_and_marks_run(database: Database) -> None:
    tid = add_tenant(database, TENANT_A)
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_statuses=["running", "failed"])
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert outcome.status == "error"
    assert "failed" in outcome.error
    with database.session() as s:
        assert s.scalars(select(AuditQueryRun.status)).one() == "failed"


async def test_timeout_marks_run_and_next_collection_repeats_window(database: Database) -> None:
    tid = add_tenant(database, TENANT_A)
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_statuses=["running"])
    slow = collector(database, {TENANT_A: gateway}, poll_start=60, timeout=timedelta(minutes=2))
    outcome = await slow.collect_tenant(tid)
    assert outcome.status == "error" and "AuditQueryTimeout" in outcome.error
    with database.session() as s:
        assert s.scalars(select(AuditQueryRun.status)).one() == "timeout"

    # Sem consulta concluída, a próxima volta a pedir 30 dias
    gateway.audit_statuses = ["succeeded"]
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert gateway.audit_queries[1]["end"] - gateway.audit_queries[1]["start"] == timedelta(days=180)


async def test_missing_permission_is_skipped_without_query(database: Database) -> None:
    tid = add_tenant(database, TENANT_A)
    gateway = FakeGateway()  # só as permissões do módulo 1
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert outcome.status == "skipped"
    assert outcome.error == MISSING_PERMISSION
    assert gateway.audit_queries == []
    assert _job(database, outcome.job_run_id).status == "skipped"


async def test_only_monitored_sites_are_stored(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    other = "https://barboza.sharepoint.com/sites/Pessoal"
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_records=[record("r1"), record("r2", site=other)])
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert [e.record_id for e in _events(database, tid)] == ["r1"]
    details = _job(database, outcome.job_run_id).details
    assert details["outside_monitored_sites"] == 1
    assert details["outside_sites"] == {other: 1}


def _set_sites(db: Database, tenant_id: int, sites: list[str]) -> None:
    with db.session() as s:
        s.get(Tenant, tenant_id).monitored_sites = sites
        s.commit()


async def test_changing_sites_refetches_period_without_duplicates(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_records=[record("r1")])
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert gateway.audit_queries[1]["end"] - gateway.audit_queries[1]["start"] < timedelta(days=2)

    _set_sites(database, tid, [SITE, "https://barboza.sharepoint.com/sites/Outro"])
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    third = gateway.audit_queries[2]
    assert third["end"] - third["start"] == timedelta(days=180)
    assert [e.record_id for e in _events(database, tid)] == ["r1"]  # sem duplicar


async def test_same_site_written_differently_keeps_window(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE + "/SitePages/Home.aspx"])
    gateway = FakeGateway(roles=AUDIT_ROLES)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    _set_sites(database, tid, [SITE.upper().replace("HTTPS", "https")])
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert gateway.audit_queries[1]["end"] - gateway.audit_queries[1]["start"] < timedelta(days=2)


async def test_sites_changed_during_collection_still_refetches(database: Database) -> None:
    """O caso real: Configurações salvas enquanto uma coleta estava em andamento."""
    tid = add_tenant(database, TENANT_A, [SITE + "/SitePages/Home.aspx/x"])
    sites_changed = False

    async def sleep(_s: float) -> None:
        nonlocal sites_changed
        if not sites_changed:
            _set_sites(database, tid, ["https://barboza.sharepoint.com/sites/Outro"])
            sites_changed = True

    gateway = FakeGateway(roles=AUDIT_ROLES, audit_statuses=["running", "succeeded"])
    await collector(database, {TENANT_A: gateway}, sleep=sleep).collect_tenant(tid)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    second = gateway.audit_queries[1]
    assert second["end"] - second["start"] == timedelta(days=180)


async def test_queries_without_scope_do_not_count(database: Database) -> None:
    """Consultas gravadas antes da migração 0003 (sem sites/ações) forçam a busca do período inicial."""
    tid = add_tenant(database, TENANT_A, [SITE])
    with database.session() as s:
        s.add(AuditQueryRun(tenant_id=tid, graph_query_id="old", window_start=NOW - timedelta(days=2),
                            window_end=NOW - timedelta(hours=1), status="succeeded"))
        s.commit()
    gateway = FakeGateway(roles=AUDIT_ROLES)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert gateway.audit_queries[0]["end"] - gateway.audit_queries[0]["start"] == timedelta(days=180)


async def test_pages_are_ignored_and_counted(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    page = AuditRecord("p1", NOW, "FileAccessed", "a@b.com", None,
                       f"{SITE}/Documentos Compartilhados/Forms/AllItems.aspx", {"SourceFileName": "AllItems.aspx"})
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_records=[page, record("r1"), record("u1", "FileUploaded")])
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert [e.record_id for e in _events(database, tid)] == ["r1", "u1"]
    details = _job(database, outcome.job_run_id).details
    assert details["ignored_pages"] == 1
    assert details["operations"] == {"FileAccessed": 2, "FileUploaded": 1}


async def test_client_ip_falls_back_to_audit_data(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    rec = AuditRecord("r1", NOW, "FileModified", "a@b.com", None, f"{SITE}/Fiscal/a.xlsx",
                      {"ClientIP": "191.253.21.65"})
    await collector(database, {TENANT_A: FakeGateway(roles=AUDIT_ROLES, audit_records=[rec])}).collect_tenant(tid)
    assert _events(database, tid)[0].client_ip == "191.253.21.65"


async def test_without_monitored_sites_everything_is_stored(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [])
    other = "https://barboza.sharepoint.com/sites/Pessoal"
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_records=[record("r1"), record("r2", site=other)])
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert len(_events(database, tid)) == 2


async def test_duplicates_and_other_operations_are_ignored(database: Database) -> None:
    tid = add_tenant(database, TENANT_A)
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_records=[
        record("r1"), record("r1"), record("r2", "FolderModified")])
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert [e.record_id for e in _events(database, tid)] == ["r1"]


async def test_next_window_starts_one_day_before_last_success(database: Database) -> None:
    tid = add_tenant(database, TENANT_A)
    gateway = FakeGateway(roles=AUDIT_ROLES)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    first, second = gateway.audit_queries
    assert abs((second["start"] - (first["end"] - timedelta(days=1))).total_seconds()) < 1


async def test_one_tenant_failing_does_not_stop_others(database: Database) -> None:
    a = add_tenant(database, TENANT_A)
    b = add_tenant(database, TENANT_B)
    gateways = {TENANT_A: FakeGateway(roles=AUDIT_ROLES, audit_error=GraphError("boom")),
                TENANT_B: FakeGateway(roles=AUDIT_ROLES, audit_records=[record("rb")])}
    outcomes = {o.tenant_id: o.status for o in await collector(database, gateways).collect_all()}
    assert outcomes == {a: "error", b: "success"}
    assert len(_events(database, b)) == 1 and _events(database, a) == []


async def test_events_are_stored_per_tenant(database: Database) -> None:
    """O mesmo id de registro em dois clientes não colide nem vaza."""
    a = add_tenant(database, TENANT_A)
    b = add_tenant(database, TENANT_B)
    gateways = {TENANT_A: FakeGateway(roles=AUDIT_ROLES, audit_records=[record("same", user="a@a.com")]),
                TENANT_B: FakeGateway(roles=AUDIT_ROLES, audit_records=[record("same", user="b@b.com")])}
    await collector(database, gateways).collect_all()
    assert [e.user_upn for e in _events(database, a)] == ["a@a.com"]
    assert [e.user_upn for e in _events(database, b)] == ["b@b.com"]


async def test_folder_events_and_site_icon(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    folder = AuditRecord("f1", NOW, "FolderCreated", "a@b.com", None, f"{SITE}/Fiscal/Empresas/ACME/2026",
                         {"SourceFileName": "2026", "ItemType": "Folder"})
    icon = AuditRecord("i1", NOW, "FileAccessed", "a@b.com", None, f"{SITE}/SiteAssets/__siteIcon__.png",
                       {"SourceFileName": "__siteIcon__.png"})
    deleted = record("d1", "FileRecycled", "Fiscal/Empresas/ACME/2026/velho.pdf")
    gateway = FakeGateway(roles=AUDIT_ROLES, audit_records=[folder, icon, deleted])
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    events = {e.record_id: e for e in _events(database, tid)}
    assert set(events) == {"f1", "d1"}
    f = events["f1"]
    assert (f.file_name, f.library, f.company, f.year, f.folder_path) == (
        "2026", "Fiscal", "ACME", "2026", "Fiscal/Empresas/ACME")
    assert _job(database, outcome.job_run_id).details["ignored_pages"] == 1


async def test_first_window_is_configurable_and_capped(database: Database) -> None:
    tid = add_tenant(database, TENANT_A)
    gateway = FakeGateway(roles=AUDIT_ROLES)
    await collector(database, {TENANT_A: gateway}, first_window=timedelta(days=30)).collect_tenant(tid)
    assert gateway.audit_queries[0]["end"] - gateway.audit_queries[0]["start"] == timedelta(days=30)
    tid2 = add_tenant(database, TENANT_B)
    gateway2 = FakeGateway(roles=AUDIT_ROLES)
    await collector(database, {TENANT_B: gateway2}, first_window=timedelta(days=400)).collect_tenant(tid2)
    assert gateway2.audit_queries[0]["end"] - gateway2.audit_queries[0]["start"] == timedelta(days=180)


def test_operations_catalog_is_consistent() -> None:
    from app.modules.audit.operations import ACTION_LABELS, ACTION_OF, ACTIONS, OPERATION_LABELS

    assert set(ACTIONS) == set(ACTION_LABELS)
    assert set(AUDITED_OPERATIONS) == set(OPERATION_LABELS) == set(ACTION_OF)
    assert "FolderModified" not in AUDITED_OPERATIONS
    assert {"FileUploaded", "FileDeleted", "FolderCreated", "FolderCopied", "FileMoved"} <= set(AUDITED_OPERATIONS)



def test_normalize_upn() -> None:
    from app.modules.audit.collector import normalize_upn

    assert normalize_upn("i:0#.f|membership|Admin@Barboza.onmicrosoft.com") == "admin@barboza.onmicrosoft.com"
    assert normalize_upn(" Ana@Barboza.com.br ") == "ana@barboza.com.br"
    assert normalize_upn("") is None and normalize_upn(None) is None


async def test_migration_upload_user_is_normalized(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    rec = record("m1", "FileUploaded", "Documentos Compartilhados/V L MACIEL/2024/nf.xml",
                 user="i:0#.f|membership|admin@barboza.onmicrosoft.com")
    await collector(database, {TENANT_A: FakeGateway(roles=AUDIT_ROLES, audit_records=[rec])}).collect_tenant(tid)
    event = _events(database, tid)[0]
    assert (event.user_upn, event.company, event.year) == ("admin@barboza.onmicrosoft.com", "V L MACIEL", "2024")


def test_reparse_updates_existing_events(database: Database) -> None:
    from app.modules.audit.reparse import reparse_events

    tid = add_tenant(database, TENANT_A, [SITE])
    with database.session() as s:
        s.add(FileEvent(tenant_id=tid, record_id="old", occurred_at=NOW, operation="FileUploaded",
                        user_upn="i:0#.f|membership|admin@barboza.onmicrosoft.com",
                        object_id=f"{SITE}/Documentos Compartilhados/V L MACIEL/2024/nf.xml", audit_data={}))
        s.add(FileEvent(tenant_id=tid, record_id="ok", occurred_at=NOW, operation="FileAccessed",
                        user_upn="ana@barboza.com.br", object_id=f"{SITE}/Fiscal/a.pdf", site_url=SITE,
                        library="Fiscal", folder_path="Fiscal", file_name="a.pdf", audit_data={}))
        s.commit()
        assert reparse_events(s, tid) == 1
        s.commit()
        assert reparse_events(s, tid) == 0  # idempotente
    old = next(e for e in _events(database, tid) if e.record_id == "old")
    assert (old.user_upn, old.library, old.company, old.year, old.file_name) == (
        "admin@barboza.onmicrosoft.com", "Documentos Compartilhados", "V L MACIEL", "2024", "nf.xml")
