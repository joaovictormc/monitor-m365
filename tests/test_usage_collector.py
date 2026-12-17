"""Parse dos relatórios e coletor do módulo 1 (Graph simulado)."""

from __future__ import annotations

from datetime import date

import pytest
from sqlalchemy import func, select

from app.core.db import Database
from app.core.graph_client import DirectoryUser, GraphAuthError, Report, SkuInfo, TenantGraphFactory
from app.core.models import JobRun, Tenant
from app.modules.usage.collector import JOB_USAGE, UsageCollector
from app.modules.usage.models import LicenseSnapshot, M365User, UsageSnapshot
from app.modules.usage.reports import ReportFormatError, combine_reports, is_concealed_upn
from tests.conftest import CLIENT_ID, TENANT_A, TENANT_B
from tests.fakes import FakeCredential, FakeFactory, FakeGateway, FakeGraphServer, add_report, json_response
from tests.report_fixtures import BARBOZA_USERS, OTHER_CLIENT_USERS, FakeUser, build_reports

SKUS = [SkuInfo("3b555118-da6a-4418-894f-7df1e2096870", "O365_BUSINESS_ESSENTIALS", 30, 28, 0, 0, "Enabled", "User")]


def add_tenant(db: Database, name: str, entra_id: str, active: bool = True) -> int:
    with db.session() as s:
        tenant = Tenant(name=name, entra_tenant_id=entra_id, monitored_sites=[], is_active=active)
        s.add(tenant)
        s.commit()
        return tenant.id


# ---------- parse ----------

def test_combine_reports_merges_services_by_upn() -> None:
    parsed = combine_reports(build_reports(BARBOZA_USERS))
    assert parsed.report_date == date(2026, 12, 12)
    assert parsed.names_concealed is False
    ana = parsed.users["ana@barboza.com.br"]
    assert ana.display_name == "Ana Souza"
    assert ana.entra_id == "0d9b3c1e-0000-4000-8000-000000000001"
    assert ana.services["teams"].last_activity_date == date(2026, 12, 9)
    assert ana.services["email"].metrics["Send Count"] == 5
    assert ana.services["sharepoint"].metrics["Visited Page Count"] == 9
    assert parsed.users["diego@barboza.com.br"].services["email"].last_activity_date is None


def test_missing_column_is_reported() -> None:
    reports = build_reports(BARBOZA_USERS)
    reports[Report.TEAMS_USER_ACTIVITY] = "Report Refresh Date,User Principal Name\n2026-12-12,a@b.com\n"
    with pytest.raises(ReportFormatError, match="Last Activity Date"):
        combine_reports(reports)


def test_concealed_names_detected() -> None:
    hashed = [FakeUser("A1B2C3D4E5F60718293A4B5C6D7E8F90", "", email="2026-12-11"),
              FakeUser("0FEDCBA9876543210FEDCBA987654321", "")]
    assert combine_reports(build_reports(hashed)).names_concealed is True
    assert is_concealed_upn("ana@barboza.com.br") is False


# ---------- coletor ----------

async def test_collect_tenant_persists_snapshots_and_job_run(database: Database) -> None:
    tenant_id = add_tenant(database, "Barboza", TENANT_A)
    collector = UsageCollector(database, FakeFactory({TENANT_A: FakeGateway(build_reports(BARBOZA_USERS), SKUS)}))

    outcome = await collector.collect_tenant(tenant_id, triggered_by="tecnico@lab.com.br")

    assert outcome.status == "success"
    with database.session() as s:
        assert s.scalar(select(func.count()).select_from(M365User)) == 4
        assert s.scalar(select(func.count()).select_from(UsageSnapshot)) == 16  # 4 usuários x 4 serviços
        lic = s.scalars(select(LicenseSnapshot)).one()
        assert (lic.purchased, lic.assigned) == (30, 28)
        run = s.get(JobRun, outcome.job_run_id)
        assert (run.job, run.status, run.trigger, run.triggered_by) == (JOB_USAGE, "success", "manual",
                                                                        "tecnico@lab.com.br")
        assert run.finished_at is not None and run.details["users"] == 4


async def test_recollecting_same_report_date_does_not_duplicate(database: Database) -> None:
    tenant_id = add_tenant(database, "Barboza", TENANT_A)
    collector = UsageCollector(database, FakeFactory({TENANT_A: FakeGateway(build_reports(BARBOZA_USERS), SKUS)}))
    await collector.collect_tenant(tenant_id)
    await collector.collect_tenant(tenant_id)
    newer = build_reports(BARBOZA_USERS, refresh_date="2026-12-13")
    collector._graph.gateways[TENANT_A] = FakeGateway(newer, SKUS)  # type: ignore[attr-defined]
    await collector.collect_tenant(tenant_id)
    with database.session() as s:
        dates = s.scalars(select(UsageSnapshot.report_date).distinct()).all()
        assert sorted(dates) == [date(2026, 12, 12), date(2026, 12, 13)]  # histórico preservado
        assert s.scalar(select(func.count()).select_from(UsageSnapshot)) == 32
        assert s.scalar(select(func.count()).select_from(M365User)) == 4


async def test_collect_all_isolates_errors_between_tenants(database: Database) -> None:
    a = add_tenant(database, "Barboza", TENANT_A)
    b = add_tenant(database, "Cliente B", TENANT_B)
    add_tenant(database, "Inativo", "cccccccc-cccc-cccc-cccc-cccccccccccc", active=False)
    factory = FakeFactory({
        TENANT_A: FakeGateway({}, [], error=GraphAuthError("Graph 401: consentimento ausente", 401)),
        TENANT_B: FakeGateway(build_reports(OTHER_CLIENT_USERS), SKUS),
    })
    outcomes = await UsageCollector(database, factory).collect_all()

    assert [(o.tenant_id, o.status) for o in outcomes] == [(a, "error"), (b, "success")]
    assert factory.opened == [TENANT_A, TENANT_B]  # inativo não é coletado
    with database.session() as s:
        runs = {r.tenant_id: r for r in s.scalars(select(JobRun))}
        assert runs[a].status == "error" and "consentimento" in runs[a].error
        assert runs[b].status == "success" and runs[b].trigger == "scheduled"
        assert {u.tenant_id for u in s.scalars(select(M365User))} == {b}


async def test_concealed_flag_saved_on_tenant(database: Database) -> None:
    tenant_id = add_tenant(database, "Barboza", TENANT_A)
    hashed = [FakeUser("A1B2C3D4E5F60718293A4B5C6D7E8F90", "", email="2026-12-11")]
    collector = UsageCollector(database, FakeFactory({TENANT_A: FakeGateway(build_reports(hashed), SKUS)}))
    await collector.collect_tenant(tenant_id)
    with database.session() as s:
        assert s.get(Tenant, tenant_id).reports_names_concealed is True


async def test_collect_end_to_end_through_sdk(database: Database) -> None:
    """Coletor + msgraph-sdk real + Graph simulado em nível HTTP (302 para CSV)."""
    tenant_id = add_tenant(database, "Barboza", TENANT_A)
    server = FakeGraphServer()
    for report, text in build_reports(BARBOZA_USERS).items():
        add_report(server, report.value, text)
    server.add("graph.microsoft.com/v1.0/subscribedSkus", json_response(200, {"value": [{
        "skuId": SKUS[0].sku_id, "skuPartNumber": "O365_BUSINESS_ESSENTIALS", "consumedUnits": 28,
        "capabilityStatus": "Enabled", "appliesTo": "User", "prepaidUnits": {"enabled": 30}}]}))
    credentials: dict[str, FakeCredential] = {}
    factory = TenantGraphFactory(CLIENT_ID, credential_factory=lambda tid: credentials.setdefault(
        tid, FakeCredential(tid)), transport=server.transport)

    outcome = await UsageCollector(database, factory).collect_tenant(tenant_id)

    assert outcome.status == "success", outcome.error
    assert list(credentials) == [TENANT_A]  # token pedido na autoridade do cliente
    with database.session() as s:
        assert s.scalar(select(func.count()).select_from(UsageSnapshot)) == 16


# ---------- setor (department, opcional) ----------

DIRECTORY = [
    DirectoryUser("0d9b3c1e-0000-4000-8000-000000000001", "Ana@Barboza.com.br", "Ana Souza", None, "Fiscal"),
    DirectoryUser("0d9b3c1e-0000-4000-8000-000000000002", "bruno@barboza.com.br", "Bruno Lima", None, "Pessoal"),
    DirectoryUser("0d9b3c1e-0000-4000-8000-000000000099", "fora@barboza.com.br", "Fora do relatório", None, "TI"),
]
WITH_USERS_ROLE = {"Reports.Read.All", "LicenseAssignment.Read.All", "User.Read.All"}


def _departments(db: Database) -> dict[str, str | None]:
    with db.session() as s:
        return {u.upn: u.department for u in s.scalars(select(M365User))}


async def _collect(db: Database, gateway: FakeGateway) -> JobRun:
    tenant_id = add_tenant(db, "Barboza", TENANT_A)
    outcome = await UsageCollector(db, FakeFactory({TENANT_A: gateway})).collect_tenant(tenant_id)
    assert outcome.status == "success"
    with db.session() as s:
        return s.get(JobRun, outcome.job_run_id)


async def test_department_filled_with_user_read_all(database: Database) -> None:
    gateway = FakeGateway(build_reports(BARBOZA_USERS), SKUS, roles=WITH_USERS_ROLE, directory=DIRECTORY)
    run = await _collect(database, gateway)
    departments = _departments(database)
    assert departments["ana@barboza.com.br"] == "Fiscal"  # casamento de UPN sem diferenciar maiúsculas
    assert departments["bruno@barboza.com.br"] == "Pessoal"
    assert departments["carla@barboza.com.br"] is None
    assert "fora@barboza.com.br" not in departments  # só usuários dos relatórios entram no painel
    assert run.details["departments"] == "ok" and run.details["users_with_department"] == 2


async def test_without_user_read_all_department_is_skipped(database: Database) -> None:
    gateway = FakeGateway(build_reports(BARBOZA_USERS), SKUS, directory=DIRECTORY)  # sem User.Read.All
    run = await _collect(database, gateway)
    assert gateway.users_listed == 0  # não chama /users sem a permissão
    assert set(_departments(database).values()) == {None}
    assert run.details["departments"] == "sem permissão User.Read.All"


async def test_directory_error_does_not_fail_collection(database: Database) -> None:
    gateway = FakeGateway(build_reports(BARBOZA_USERS), SKUS, roles=WITH_USERS_ROLE,
                          directory_error=GraphAuthError("Graph 403: Authorization_RequestDenied", 403))
    run = await _collect(database, gateway)
    assert run.status == "success" and run.details["departments"].startswith("erro: Graph 403")
    with database.session() as s:
        assert s.scalar(select(func.count()).select_from(UsageSnapshot)) == 16
