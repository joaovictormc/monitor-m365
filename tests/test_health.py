"""Saúde do ambiente: parse dos relatórios, regras de alerta, coletor e tela (Graph simulado)."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core.db import Database
from app.core.graph_client import DirectoryUser, Report
from app.core.models import JobRun, Tenant
from app.modules.health.collector import (
    ACCOUNTS_NO_PERMISSION,
    JOB_HEALTH,
    HealthCollector,
)
from app.modules.health.models import (
    DirectoryAccount,
    EmailAppUsage,
    HealthAlert,
    MailboxUsage,
    StorageUsage,
)
from app.modules.health.reports import parse_health
from app.modules.health.rules import CRITICAL, INFO, WARNING, sharepoint_quota
from app.modules.usage.collector import UsageCollector
from app.modules.usage.reports import ReportFormatError
from tests.conftest import GROUP_A, TENANT_A, TENANT_B, Web
from tests.fakes import FakeFactory, FakeGateway
from tests.report_fixtures import (
    BARBOZA_USERS,
    OTHER_CLIENT_USERS,
    FakeSite,
    FakeUser,
    build_health_reports,
    build_reports,
)

WITH_USERS = {"Reports.Read.All", "LicenseAssignment.Read.All", "User.Read.All"}
NOW = datetime(2026, 12, 16, 9, 0, tzinfo=UTC)


def add_tenant(db: Database, entra_id: str, *, active: bool = True) -> int:
    with db.session() as s:
        tenant = Tenant(name=entra_id[:4], entra_tenant_id=entra_id, monitored_sites=[], is_active=active)
        s.add(tenant)
        s.commit()
        return tenant.id


def account(entra_id: str, upn: str, **fields: object) -> DirectoryUser:
    return DirectoryUser(entra_id=entra_id, upn=upn, display_name=upn.split("@")[0].title(), mail=upn,
                         department=None, **fields)  # type: ignore[arg-type]


async def collect(database: Database, users: list[FakeUser], *, sites: list[FakeSite] | None = None,
                  directory: list[DirectoryUser] | None = None, roles: set[str] | None = None,
                  refresh_date: str = "2026-12-14") -> int:
    """Coleta uso (licenças e atividade) e depois a saúde, como na coleta diária."""
    tenant_id = add_tenant(database, TENANT_A)
    await collect_again(database, users, sites=sites, directory=directory, roles=roles, refresh_date=refresh_date)
    return tenant_id


async def collect_again(database: Database, users: list[FakeUser], *, sites: list[FakeSite] | None = None,
                        directory: list[DirectoryUser] | None = None, roles: set[str] | None = None,
                        refresh_date: str = "2026-12-14") -> None:
    reports = {**build_reports(users, refresh_date), **build_health_reports(users, refresh_date, sites)}
    factory = FakeFactory({TENANT_A: FakeGateway(reports, roles=roles, directory=directory)})
    await UsageCollector(database, factory).collect_all()
    await HealthCollector(database, factory).collect_all()


def alerts(database: Database, tenant_id: int, *, open_only: bool = True) -> dict[str, HealthAlert]:
    with database.session() as s:
        query = select(HealthAlert).where(HealthAlert.tenant_id == tenant_id)
        if open_only:
            query = query.where(HealthAlert.resolved_at.is_(None))
        return {a.key: a for a in s.scalars(query)}


# ---------- parse ----------

def test_parse_health_reads_documented_columns() -> None:
    users = [FakeUser("ana@barboza.com.br", "Ana", email="2026-12-11", mailbox_gb=10, onedrive_gb=2,
                      email_apps=("Outlook For Mobile", "IMAP4 App"))]
    parsed = parse_health(build_health_reports(users, "2026-12-14"))

    assert parsed.report_date.isoformat() == "2026-12-14"
    box = parsed.mailboxes[0]
    assert (box.upn, box.storage_used, box.send_quota) == ("ana@barboza.com.br", 10 * 1024 ** 3, int(49.5 * 1024 ** 3))
    assert box.has_archive is None  # coluna opcional ausente
    assert {s.kind for s in parsed.storage} == {"sharepoint", "onedrive"}
    assert parsed.email_apps[0].apps == ("Outlook For Mobile", "IMAP4 App")


def test_parse_health_rejects_missing_columns() -> None:
    reports = build_health_reports(BARBOZA_USERS)
    reports[Report.MAILBOX_USAGE] = "Report Refresh Date,User Principal Name\r\n2026-12-14,ana@x.com\r\n"
    with pytest.raises(ReportFormatError, match="Prohibit Send Quota"):
        parse_health(reports)


def test_parse_health_skips_deleted_email_app_rows_and_accepts_bom() -> None:
    reports = build_health_reports([FakeUser("ana@barboza.com.br", "Ana")])
    reports[Report.EMAIL_APP_USAGE] = "﻿" + reports[Report.EMAIL_APP_USAGE].replace(",False,", ",True,", 1)
    assert parse_health(reports).email_apps == []


def test_sharepoint_quota_is_one_tb_plus_ten_gb_per_license() -> None:
    assert sharepoint_quota(30) == 1024 ** 4 + 30 * 10 * 1024 ** 3


# ---------- coletor e regras ----------

async def test_collector_persists_reports_and_job(database: Database) -> None:
    tenant_id = await collect(database, BARBOZA_USERS)
    with database.session() as s:
        assert len(s.scalars(select(MailboxUsage).where(MailboxUsage.tenant_id == tenant_id)).all()) == 4
        kinds = sorted(r.kind for r in s.scalars(select(StorageUsage).where(StorageUsage.tenant_id == tenant_id)))
        assert kinds.count("sharepoint") == 2 and kinds.count("onedrive") == 4
        assert len(s.scalars(select(EmailAppUsage)).all()) == 4
        job = s.scalars(select(JobRun).where(JobRun.job == JOB_HEALTH)).one()
    assert job.status == "success"
    assert job.details["accounts"] == ACCOUNTS_NO_PERMISSION  # sem User.Read.All a parte de contas fica de fora
    assert job.details["report_date"] == "2026-12-14"


async def test_same_report_date_replaces_previous_snapshot(database: Database) -> None:
    tenant_id = await collect(database, BARBOZA_USERS)
    await collect_again(database, BARBOZA_USERS[:2])
    with database.session() as s:
        assert len(s.scalars(select(MailboxUsage).where(MailboxUsage.tenant_id == tenant_id)).all()) == 2


async def test_mailbox_near_limit_is_warning_and_full_is_critical(database: Database) -> None:
    users = [FakeUser("cheia@barboza.com.br", "Cheia", email="2026-12-14", mailbox_gb=49.6),
             FakeUser("perto@barboza.com.br", "Perto", email="2026-12-14", mailbox_gb=45),
             FakeUser("ok@barboza.com.br", "Ok", email="2026-12-14", mailbox_gb=10)]
    tenant_id = await collect(database, users)
    found = alerts(database, tenant_id)
    assert found["caixa:cheia@barboza.com.br"].severity == CRITICAL
    assert found["caixa:perto@barboza.com.br"].severity == WARNING
    assert "caixa:ok@barboza.com.br" not in found


async def test_sharepoint_and_onedrive_storage_alerts(database: Database) -> None:
    # 30 licenças: cota de 1 TB + 300 GB = 1324 GB. 1100 GB = 83% (atenção)
    users = [FakeUser("ana@barboza.com.br", "Ana", email="2026-12-14", onedrive_gb=950)]
    tenant_id = await collect(database, users, sites=[FakeSite("https://barboza.sharepoint.com/sites/a", 1100)])
    found = alerts(database, tenant_id)
    assert found["sharepoint"].severity == WARNING and "83%" in found["sharepoint"].detail
    assert found["onedrive:ana@barboza.com.br"].severity == WARNING

    await collect_again(database, users, sites=[FakeSite("https://barboza.sharepoint.com/sites/a", 1300)])
    assert alerts(database, tenant_id)["sharepoint"].severity == CRITICAL


async def test_deleted_sites_do_not_count_in_sharepoint_total(database: Database) -> None:
    sites = [FakeSite("https://barboza.sharepoint.com/sites/a", 100),
             FakeSite("https://barboza.sharepoint.com/sites/velho", 1300, deleted=True)]
    tenant_id = await collect(database, BARBOZA_USERS, sites=sites)
    assert "sharepoint" not in alerts(database, tenant_id)


async def test_license_alerts_free_inactive_and_blocked(database: Database) -> None:
    directory = [account("0d9b3c1e-0000-4000-8000-0000000000b1", "saiu@barboza.com.br", account_enabled=False,
                         license_count=1, user_type="Member"),
                 account("0d9b3c1e-0000-4000-8000-0000000000b2", "ana@barboza.com.br", account_enabled=True,
                         license_count=1, user_type="Member")]
    tenant_id = await collect(database, BARBOZA_USERS, directory=directory, roles=WITH_USERS)
    found = alerts(database, tenant_id)
    assert found["licencas:livres"].severity == INFO and "2 licenças compradas sem uso" in found["licencas:livres"].title
    # Diego e Carla: sem atividade e sem e-mails recebidos. Bruno recebe e-mails: não entra
    inactive = found["licencas:inativas"].detail
    assert "Diego Rocha" in inactive and "Carla Dias" in inactive and "Bruno" not in inactive
    blocked = found["licenca-bloqueada:0d9b3c1e-0000-4000-8000-0000000000b1"]
    assert blocked.severity == WARNING and "saiu@barboza.com.br" in blocked.detail
    assert "licenca-bloqueada:0d9b3c1e-0000-4000-8000-0000000000b2" not in found


async def test_new_guest_alert_only_for_recent_invites(database: Database) -> None:
    now = datetime.now(UTC)
    directory = [account("0d9b3c1e-0000-4000-8000-0000000000c1", "novo_ext#EXT#@barboza.onmicrosoft.com",
                         user_type="Guest", created_at=now - timedelta(days=2)),
                 account("0d9b3c1e-0000-4000-8000-0000000000c2", "antigo_ext#EXT#@barboza.onmicrosoft.com",
                         user_type="Guest", created_at=now - timedelta(days=40))]
    tenant_id = await collect(database, BARBOZA_USERS, directory=directory, roles=WITH_USERS)
    found = alerts(database, tenant_id)
    assert "convidado:0d9b3c1e-0000-4000-8000-0000000000c1" in found
    assert "convidado:0d9b3c1e-0000-4000-8000-0000000000c2" not in found
    with database.session() as s:
        assert len(s.scalars(select(DirectoryAccount).where(DirectoryAccount.tenant_id == tenant_id)).all()) == 2


async def test_accounts_removed_from_entra_are_deleted(database: Database) -> None:
    first = [account("0d9b3c1e-0000-4000-8000-0000000000d1", "a@barboza.com.br"),
             account("0d9b3c1e-0000-4000-8000-0000000000d2", "b@barboza.com.br")]
    tenant_id = await collect(database, BARBOZA_USERS, directory=first, roles=WITH_USERS)
    await collect_again(database, BARBOZA_USERS, directory=first[:1], roles=WITH_USERS)
    with database.session() as s:
        left = s.scalars(select(DirectoryAccount.upn).where(DirectoryAccount.tenant_id == tenant_id)).all()
    assert left == ["a@barboza.com.br"]


async def test_alert_resolves_reopens_and_escalation_resets_notification(database: Database) -> None:
    near = [FakeUser("ana@barboza.com.br", "Ana", email="2026-12-14", mailbox_gb=45)]
    tenant_id = await collect(database, near)
    key = "caixa:ana@barboza.com.br"
    with database.session() as s:
        alert = s.scalars(select(HealthAlert).where(HealthAlert.key == key)).one()
        alert.notified_at = NOW
        s.commit()

    # Piorou: de "perto do limite" para "cheia" -> volta a ser novo para o aviso imediato
    await collect_again(database, [FakeUser("ana@barboza.com.br", "Ana", email="2026-12-14", mailbox_gb=49.6)])
    current = alerts(database, tenant_id)[key]
    assert current.severity == CRITICAL and current.notified_at is None

    await collect_again(database, [FakeUser("ana@barboza.com.br", "Ana", email="2026-12-14", mailbox_gb=5)])
    assert key not in alerts(database, tenant_id)
    assert alerts(database, tenant_id, open_only=False)[key].resolved_at is not None

    await collect_again(database, near)
    reopened = alerts(database, tenant_id)[key]
    assert reopened.resolved_at is None and reopened.severity == WARNING
    with database.session() as s:
        assert len(s.scalars(select(HealthAlert).where(HealthAlert.key == key)).all()) == 1


async def test_error_in_one_tenant_does_not_stop_others(database: Database) -> None:
    tenant_a = add_tenant(database, TENANT_A)
    tenant_b = add_tenant(database, TENANT_B)
    reports_b = {**build_reports(OTHER_CLIENT_USERS), **build_health_reports(OTHER_CLIENT_USERS)}
    factory = FakeFactory({TENANT_A: FakeGateway(error=RuntimeError("falhou")), TENANT_B: FakeGateway(reports_b)})
    await HealthCollector(database, factory).collect_all()
    with database.session() as s:
        status = {j.tenant_id: j.status for j in s.scalars(select(JobRun).where(JobRun.job == JOB_HEALTH))}
    assert status == {tenant_a: "error", tenant_b: "success"}


# ---------- tela ----------

def test_health_page_for_manager_shows_own_data_only(web: Web) -> None:
    with web.database.session() as s:
        s.add(HealthAlert(tenant_id=web.tenant_b, key="caixa:zeca@outra.com.br", category="armazenamento",
                          severity=CRITICAL, title="Caixa de e-mail cheia: Zeca Segredo", detail="segredo B"))
        s.commit()
    web.login_manager_a()
    page = web.client.get("/health?tenant_id=2&tenant=" + TENANT_B)
    assert page.status_code == 200
    assert "Saúde" in page.text and "ana@barboza.com.br" in page.text
    assert "Zeca" not in page.text and "zeca@outra.com.br" not in page.text and "segredo B" not in page.text


def test_health_nav_visible_to_manager(web: Web) -> None:
    web.login_manager_a()
    assert 'href="/health"' in web.client.get("/usage").text


def test_health_requires_login(web: Web) -> None:
    web.client.cookies.clear()
    response = web.client.get("/health", follow_redirects=False)
    assert response.status_code in (303, 401)


def test_manual_health_collection_requires_csrf_and_has_cooldown_for_manager(web: Web) -> None:
    web.login_manager_a()
    assert web.client.post("/health/collect").status_code == 403
    token = web.csrf("/health")
    first = web.client.post("/health/collect", headers={"X-CSRF-Token": token})
    assert first.status_code == 200
    deadline = time.time() + 5
    while web.client.app.state.health_collector.is_running(web.tenant_a) and time.time() < deadline:
        time.sleep(0.05)
    second = web.client.post("/health/collect", headers={"X-CSRF-Token": token})
    assert "menos de 15 minutos" in second.text
    with web.database.session() as s:
        manual = s.scalars(select(JobRun).where(JobRun.job == JOB_HEALTH, JobRun.trigger == "manual")).all()
    assert len(manual) == 1 and manual[0].tenant_id == web.tenant_a


def test_manager_without_group_cannot_open_health(web: Web) -> None:
    web.login(TENANT_A, ["outro-grupo"], name="Sem")
    assert web.client.get("/health", follow_redirects=False).status_code in (303, 403)
    assert GROUP_A  # grupo certo existe; a conta só não está nele


# ---------- correções da revisão ----------

def _totals(*skus: tuple[str, int, int]):  # type: ignore[no-untyped-def]
    from app.modules.usage import service as usage
    from app.modules.usage.models import LicenseSnapshot

    rows = [LicenseSnapshot(sku_part_number=part, purchased=bought, assigned=used, applies_to="User",
                            capability_status="Enabled") for part, bought, used in skus]
    paid = usage.paid_skus(rows)
    return usage.LicenseTotals(sum(r.purchased for r in paid), sum(r.assigned for r in paid), None, rows)


def test_sharepoint_quota_counts_only_plans_with_sharepoint() -> None:
    from app.modules.health.rules import sharepoint_licenses

    assert sharepoint_licenses(_totals(("O365_BUSINESS_ESSENTIALS", 10, 10), ("POWER_BI_PRO", 10, 4))) == (10, False)
    # nenhum plano conhecido: usa todas as pagas e avisa que é estimativa
    assert sharepoint_licenses(_totals(("PLANO_NOVO_X", 7, 7))) == (7, True)


def test_alert_key_never_exceeds_column() -> None:
    from app.modules.health.rules import MAX_KEY_LENGTH, alert_key

    long_url = "https://barboza-my.sharepoint.com/personal/" + "x" * 1000
    key = alert_key("onedrive", long_url)
    assert len(key) <= MAX_KEY_LENGTH and key.startswith("onedrive:sha256:")
    assert key == alert_key("onedrive", long_url.upper())  # estável
    assert alert_key("caixa", "Ana@Barboza.com.br") == "caixa:ana@barboza.com.br"


# ---------- formato real: "Site URL" vazio ----------

async def test_storage_rows_with_blank_site_url_are_kept_and_url_comes_from_audit(database: Database) -> None:
    """No ambiente real a Microsoft devolve "Site URL" vazio: o site é identificado pelo Site Id."""
    from app.modules.audit.models import FileEvent

    site_id = "5ac1d520-ca23-4617-8485-ff8f8dd9606c"
    tenant_id = add_tenant(database, TENANT_A)
    with database.session() as s:
        s.add(FileEvent(tenant_id=tenant_id, record_id="r1", occurred_at=NOW, operation="FileAccessed",
                        object_id="https://barboza.sharepoint.com/sites/arquivo/Fiscal/a.pdf",
                        site_url="https://barboza.sharepoint.com/sites/arquivo",
                        audit_data={"Site": site_id.upper(), "SiteUrl": "https://barboza.sharepoint.com/sites/arquivo/"}))
        s.commit()
    sites = [FakeSite("x", 694, owner="Proprietários de Arquivo Digital", site_id=site_id),
             FakeSite("y", 14, owner="Proprietários de Projetos", site_id="7186aaaa-0000-4000-8000-000000000001")]
    reports = {**build_reports(BARBOZA_USERS, "2026-12-14"),
               **build_health_reports(BARBOZA_USERS, "2026-12-14", sites, blank_urls=True)}
    factory = FakeFactory({TENANT_A: FakeGateway(reports)})
    await UsageCollector(database, factory).collect_all()
    await HealthCollector(database, factory).collect_all()

    with database.session() as s:
        rows = {r.site_id: r for r in s.scalars(select(StorageUsage).where(StorageUsage.kind == "sharepoint"))}
        onedrives = s.scalars(select(StorageUsage).where(StorageUsage.kind == "onedrive")).all()
        job = s.scalars(select(JobRun).where(JobRun.job == JOB_HEALTH)).one()
    assert (job.details["sites"], job.details["onedrives"]) == (2, 4)
    assert len(onedrives) == 4 and all(o.site_url is None and o.site_id for o in onedrives)
    assert rows[site_id].site_url == "https://barboza.sharepoint.com/sites/arquivo"
    assert rows["7186aaaa-0000-4000-8000-000000000001"].site_url is None

    from app.modules.health import service
    with database.session() as s:
        page = service.page(s, tenant_id)
    assert [(u.label, u.detail) for u in page.sites] == [
        ("arquivo", "https://barboza.sharepoint.com/sites/arquivo"), ("Projetos", None)]
    assert page.sharepoint is not None and page.sharepoint.used == 708 * 1024 ** 3
