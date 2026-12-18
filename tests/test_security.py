"""Segurança: leitura dos eventos, coletor por partes, alertas e telas (Graph simulado)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.db import Database
from app.core.graph_client import AuditRecord, GraphAuthError, GraphError
from app.core.models import JobRun
from app.core.security_graph import (
    GLOBAL_ADMIN_TEMPLATE_ID,
    ControlProfile,
    InboxRule,
    RoleAssignment,
    SecureScorePoint,
    ServiceIssue,
    ServiceMessage,
    ServiceStatus,
)
from app.modules.health.models import HealthAlert, MailboxUsage
from app.modules.health.rules import CRITICAL, INFO, WARNING
from app.modules.security.collector import JOB_SECURITY, SecurityCollector
from app.modules.security.events import parse_exchange, parse_sign_in
from app.modules.security.models import ExchangeEvent, SecureScore, SecuritySnapshot, SignInEvent
from app.modules.usage.models import M365User
from tests.conftest import TENANT_A, TENANT_B, Web
from tests.fakes import ALL_ROLES, SECURITY_ROLES, FakeFactory, FakeGateway, FakeSecurityGraph
from tests.test_health import add_tenant

NOW = datetime.now(UTC).replace(microsecond=0)
GA = GLOBAL_ADMIN_TEMPLATE_ID
EXCHANGE_ADMIN = "29232cdf-9323-42fd-ade2-1d097af3e4de"


def record(rid: str, operation: str, user: str | None, data: dict, *, hours_ago: float = 1,
           ip: str | None = None, object_id: str | None = None) -> AuditRecord:
    return AuditRecord(rid, NOW - timedelta(hours=hours_ago), operation, user, ip, object_id, data)


def admin(pid: str, name: str, role_id: str = GA, role: str = "Global Administrator") -> RoleAssignment:
    return RoleAssignment(role_id, role, pid, name, f"{name.lower()}@barboza.com.br", "user")


def seed_mailboxes(db: Database, tenant_id: int, upns: list[str]) -> None:
    with db.session() as s:
        users = set(s.scalars(select(M365User.upn).where(M365User.tenant_id == tenant_id)))
        for i, upn in enumerate(upns):
            s.add(MailboxUsage(tenant_id=tenant_id, report_date=NOW.date() + timedelta(days=1), upn=upn,
                               display_name=upn))
            if upn not in users:
                s.add(M365User(tenant_id=tenant_id, entra_id=f"id-{i}", upn=upn, display_name=upn, email=upn))
        s.commit()


def full_security() -> FakeSecurityGraph:
    return FakeSecurityGraph(
        assignments=[admin("p1", "Ana"), admin("p1", "Ana", EXCHANGE_ADMIN, "Exchange Administrator"),
                     admin("p2", "Bia", EXCHANGE_ADMIN, "Exchange Administrator")],
        defaults_enabled=False,
        inbox_rules={"ana@barboza.com.br": [InboxRule("Para o gmail", True, ("fulano@gmail.com",)),
                                            InboxRule("Interna", True, ("bia@barboza.com.br",)),
                                            InboxRule("Só mover", True, ())],
                     "bia@barboza.com.br": None},
        health=[ServiceStatus("Exchange Online", "serviceDegradation"), ServiceStatus("Microsoft Teams",
                                                                                     "serviceOperational")],
        issues=[ServiceIssue("EX1", "Exchange Online", "Atraso na entrega", "incident", "serviceDegradation",
                             False, NOW - timedelta(hours=3), NOW - timedelta(hours=1), "E-mails atrasados"),
                ServiceIssue("OLD", "Teams", "Antigo", "advisory", "serviceRestored", True,
                             NOW - timedelta(days=90), NOW - timedelta(days=80), "")],
        messages=[ServiceMessage("MC1", "Mudança no Outlook", "planForChange", "high", ("Exchange Online",), True,
                                 NOW + timedelta(days=10), NOW - timedelta(days=2), NOW - timedelta(days=1))],
        scores=[SecureScorePoint(NOW - timedelta(days=1), 30, 100, 45.5, {"MFA": 0, "AdminMFA": 10}),
                SecureScorePoint(NOW - timedelta(days=2), 25, 100, None, {})],
        profiles=[ControlProfile("MFA", "Exigir MFA", 20, 1, "https://security.microsoft.com/x", "Moderate", "Low",
                                 "AzureAD", False),
                  ControlProfile("AdminMFA", "MFA para admins", 10, 2, "javascript:alert(1)", None, None, None,
                                 False),
                  ControlProfile("Old", "Obsoleta", 50, 3, None, None, None, None, True)])


EXCHANGE_RECORDS = [
    record("e1", "New-InboxRule", "Ana@Barboza.com.br",
           {"Parameters": [{"Name": "Name", "Value": "Para o gmail"},
                           {"Name": "ForwardTo", "Value": "fulano@gmail.com"}]}, ip="200.1.1.1"),
    record("e2", "Add-MailboxPermission", "bia@barboza.com.br",
           {"Parameters": [{"Name": "Identity", "Value": "financeiro"}, {"Name": "User", "Value": "ana"},
                           {"Name": "AccessRights", "Value": "FullAccess"}]}),
    record("e3", "HardDelete", "ana@barboza.com.br",
           {"AffectedItems": [{"Subject": "segredo"}] * 250, "Folder": {"Path": "\\Inbox"}}),
    record("e4", "MoveToDeletedItems", "ana@barboza.com.br", {}),
]
SIGN_IN_RECORDS = [
    *[record(f"f{i}", "UserLoginFailed", "bia@barboza.com.br", {"LogonError": "InvalidPassword"},
             hours_ago=2, ip="10.0.0.9") for i in range(12)],
    record("s1", "UserLoggedIn", "ana@barboza.com.br",
           {"ExtendedProperties": [{"Name": "UserAgent", "Value": "Mozilla"}]}, ip="200.1.1.1"),
]


async def run(db: Database, gateway: FakeGateway) -> JobRun:
    collector = SecurityCollector(db, FakeFactory({TENANT_A: gateway}), sleep=_no_sleep, poll_start=0)
    await collector.collect_all()
    with db.session() as s:
        return s.scalars(select(JobRun).where(JobRun.job == JOB_SECURITY).order_by(JobRun.id.desc())).first()


async def _no_sleep(_seconds: float) -> None:
    return None


# ---------- leitura dos registros ----------

def test_parse_exchange_rule_keeps_forwarding_and_ignores_other_operations() -> None:
    parsed = parse_exchange(EXCHANGE_RECORDS[0])
    assert parsed is not None and parsed.user_upn == "ana@barboza.com.br"
    assert parsed.target == "Para o gmail · ForwardTo: fulano@gmail.com" and parsed.client_ip == "200.1.1.1"
    assert parse_exchange(EXCHANGE_RECORDS[3]) is None


def test_parse_exchange_permission_and_delete_without_mail_content() -> None:
    grant = parse_exchange(EXCHANGE_RECORDS[1])
    assert grant is not None and grant.target == "financeiro → ana (FullAccess)"
    purge = parse_exchange(EXCHANGE_RECORDS[2])
    assert purge is not None and purge.item_count == 250 and purge.target == "\\Inbox"
    assert purge.audit_data is None  # assunto dos e-mails nunca é guardado


def test_parse_sign_in_uses_operation_for_result() -> None:
    failed = parse_sign_in(SIGN_IN_RECORDS[0])
    assert failed is not None and failed.success is False and failed.error_code == "InvalidPassword"
    ok = parse_sign_in(SIGN_IN_RECORDS[-1])
    assert ok is not None and ok.success and ok.user_agent == "Mozilla" and ok.client_ip == "200.1.1.1"
    assert parse_sign_in(record("x", "FileAccessed", "a@b", {})) is None


# ---------- coletor ----------

async def test_full_collection_stores_snapshot_events_scores_and_alerts(database: Database) -> None:
    tenant_id = add_tenant(database, TENANT_A)
    seed_mailboxes(database, tenant_id, ["ana@barboza.com.br", "bia@barboza.com.br", "1A2B3C4D"])
    security = full_security()
    gateway = FakeGateway(roles=ALL_ROLES | SECURITY_ROLES, security=security,
                          audit_records=EXCHANGE_RECORDS + SIGN_IN_RECORDS)
    job = await run(database, gateway)

    assert job.status == "success", job.error
    assert set(job.details["parts"].values()) == {"ok"}
    assert job.details["exchange_events"] == 3 and job.details["sign_ins"] == 13
    assert security.rules_asked == ["ana@barboza.com.br", "bia@barboza.com.br"]  # hash do relatório fica de fora
    queries = {tuple(q["record_types"]) for q in gateway.audit_queries}
    assert queries == {("ExchangeAdmin", "ExchangeItem", "ExchangeItemGroup"), ("AzureActiveDirectoryStsLogon",)}

    with database.session() as s:
        snap = s.scalars(select(SecuritySnapshot)).one()
        alerts = {a.key.split(":")[0] if ":" in a.key else a.title: a for a in s.scalars(select(HealthAlert))}
        titles = {a.title: a.severity for a in s.scalars(select(HealthAlert))}
        scores = s.scalars(select(SecureScore).order_by(SecureScore.score_date)).all()
        assert s.scalar(select(ExchangeEvent).where(ExchangeEvent.operation == "HardDelete")).audit_data is None
    assert snap.security_defaults is False
    assert [f["rule"] for f in snap.forwarding] == ["Para o gmail", "Interna"]
    assert snap.forwarding[0]["external"] == ["fulano@gmail.com"] and snap.forwarding[1]["external"] == []
    assert [i["issue_id"] for i in snap.service_issues] == ["EX1"]  # resolvido há 80 dias sai
    assert [a["title"] for a in snap.score_actions] == ["Exigir MFA"]  # já concluída e obsoleta saem
    assert snap.score_actions[0]["action_url"] == "https://security.microsoft.com/x"
    assert [(x.current, x.average_all) for x in scores] == [(25, None), (30, 45.5)]
    assert alerts  # há alertas
    assert titles["Proteção extra de login está desligada"] == CRITICAL
    assert titles["E-mails de ana@barboza.com.br estão sendo copiados para fora da empresa"] == CRITICAL
    assert titles["1 pessoa com controle total do Microsoft 365"] == WARNING
    assert titles["A Microsoft está com um problema em: E-mail (Exchange Online)"] == INFO
    assert titles[f"A Microsoft pede uma providência até {(NOW + timedelta(days=10)):%d/%m/%Y}"] == INFO
    assert titles["Alguém ganhou acesso à caixa de e-mail de outra pessoa (feito por bia@barboza.com.br)"] == WARNING
    assert titles["Muitos e-mails apagados de uma vez: ana@barboza.com.br"] == WARNING
    assert titles["Muitas tentativas erradas de entrar na conta: bia@barboza.com.br"] == WARNING
    assert all(a.category == "seguranca" for a in alerts.values())


async def test_second_collection_does_not_duplicate_events(database: Database) -> None:
    tenant_id = add_tenant(database, TENANT_A)
    seed_mailboxes(database, tenant_id, ["ana@barboza.com.br"])
    gateway = FakeGateway(roles=ALL_ROLES | SECURITY_ROLES, security=full_security(),
                          audit_records=EXCHANGE_RECORDS + SIGN_IN_RECORDS)
    await run(database, gateway)
    job = await run(database, gateway)
    assert (job.details["exchange_events"], job.details["sign_ins"]) == (0, 0)
    with database.session() as s:
        assert len(s.scalars(select(SignInEvent)).all()) == 13
        assert len(s.scalars(select(SecuritySnapshot)).all()) == 2


async def test_without_permissions_parts_are_marked_and_nothing_is_called(database: Database) -> None:
    add_tenant(database, TENANT_A)
    security = full_security()
    gateway = FakeGateway(roles=ALL_ROLES, security=security)
    job = await run(database, gateway)
    assert job.status == "success"
    assert all(v.startswith("sem permissão") for v in job.details["parts"].values())
    assert gateway.audit_queries == [] and security.rules_asked == []
    with database.session() as s:
        assert s.scalars(select(HealthAlert)).all() == []


async def test_failed_part_does_not_stop_the_others(database: Database) -> None:
    add_tenant(database, TENANT_A)
    security = full_security()
    security.errors["admins"] = GraphError("Graph 500: falhou", 500)
    job = await run(database, FakeGateway(roles=ALL_ROLES | SECURITY_ROLES, security=security))
    assert job.status == "success"
    assert job.details["parts"]["admins"].startswith("erro: Graph 500")
    assert job.details["parts"]["defaults"] == "ok"
    with database.session() as s:
        assert s.scalars(select(SecuritySnapshot)).one().admins is None


async def test_403_with_role_in_token_explains_propagation_delay(database: Database) -> None:
    add_tenant(database, TENANT_A)
    security = full_security()
    security.errors["defaults"] = GraphAuthError("Graph 403: AccessDenied", 403)
    job = await run(database, FakeGateway(roles=ALL_ROLES | SECURITY_ROLES, security=security))
    note = job.details["parts"]["defaults"]
    assert note.startswith("erro: Graph 403") and "até 1 hora" in note
    assert job.details["parts"]["admins"] == "ok"


async def test_all_attempted_parts_failing_marks_the_job_as_error(database: Database) -> None:
    add_tenant(database, TENANT_A)
    security = FakeSecurityGraph(errors={"defaults": GraphError("Graph 503", 503)})
    job = await run(database, FakeGateway(roles=ALL_ROLES | {"Policy.Read.All"}, security=security))
    assert job.status == "error" and "Todas as partes" in (job.error or "")


async def test_security_sync_keeps_health_alerts_and_vice_versa(database: Database) -> None:
    tenant_id = add_tenant(database, TENANT_A)
    with database.session() as s:
        s.add(HealthAlert(tenant_id=tenant_id, key="caixa:x", category="armazenamento", severity=WARNING,
                          title="Caixa x", first_seen_at=NOW, last_seen_at=NOW))
        s.commit()
    await run(database, FakeGateway(roles=ALL_ROLES | {"Policy.Read.All"},
                                    security=FakeSecurityGraph(defaults_enabled=False)))
    with database.session() as s:
        open_titles = {a.title for a in s.scalars(select(HealthAlert).where(HealthAlert.resolved_at.is_(None)))}
    assert open_titles == {"Caixa x", "Proteção extra de login está desligada"}

    from app.modules.health.rules import sync_alerts
    with database.session() as s:
        sync_alerts(s, tenant_id, [], NOW)  # coleta de saúde sem alertas de saúde
        s.commit()
        open_titles = {a.title for a in s.scalars(select(HealthAlert).where(HealthAlert.resolved_at.is_(None)))}
    assert open_titles == {"Proteção extra de login está desligada"}


async def test_admin_count_within_recommended_has_no_alert(database: Database) -> None:
    add_tenant(database, TENANT_A)
    security = FakeSecurityGraph(assignments=[admin("p1", "Ana"), admin("p2", "Bia"), admin("p3", "Caio")])
    await run(database, FakeGateway(roles=ALL_ROLES | {"RoleManagement.Read.Directory"}, security=security))
    with database.session() as s:
        assert s.scalars(select(HealthAlert)).all() == []


# ---------- telas ----------

def _collect_web(web: Web, security: FakeSecurityGraph, records: list[AuditRecord] | None = None) -> None:
    web.factory.gateways[TENANT_A] = FakeGateway(roles=ALL_ROLES | SECURITY_ROLES, security=security,
                                                 audit_records=records or [])
    asyncio.run(SecurityCollector(web.database, web.factory, sleep=_no_sleep, poll_start=0)
                .collect_tenant(web.tenant_a, trigger="manual"))


def test_security_page_shows_collected_data(web: Web) -> None:
    seed_mailboxes(web.database, web.tenant_a, ["ana@barboza.com.br"])
    _collect_web(web, full_security(), EXCHANGE_RECORDS + SIGN_IN_RECORDS)
    web.login_manager_a()
    page = web.client.get("/security").text
    for text in ("Desligados", "Para o gmail", "fulano@gmail.com", "Atraso na entrega", "Exigir MFA",
                 "Excluiu definitivamente", "bia@barboza.com.br", "Mudança no Outlook"):
        assert text in page, text
    assert "segredo" not in page and "javascript:" not in page
    assert "Permissões desta tela" not in page  # só técnico vê
    web.login_lab()
    assert "Permissões desta tela" in web.client.get("/security").text


def test_security_page_without_collection_explains_missing_data(web: Web) -> None:
    web.login_lab()
    page = web.client.get("/security").text
    assert "Sem coleta" in page and "RoleManagement.Read.Directory" in page


def test_security_data_of_other_tenant_never_shows(web: Web) -> None:
    with web.database.session() as s:
        s.add(SecuritySnapshot(tenant_id=web.tenant_b, collected_at=NOW, parts={"defaults": "ok"},
                               security_defaults=False, forwarding=[{"user": "x@outro.com", "rule": "Vaza",
                                                                     "enabled": True, "targets": ["a@b.com"],
                                                                     "external": ["a@b.com"]}]))
        s.add(SignInEvent(tenant_id=web.tenant_b, record_id="b1", occurred_at=NOW, user_upn="x@outro.com",
                          success=False))
        s.commit()
    web.login_manager_a()
    for path in ("/security", f"/security?tenant_id={web.tenant_b}", "/usage"):
        page = web.client.get(path).text
        assert "Vaza" not in page and "x@outro.com" not in page


def test_manual_security_collection_requires_csrf(web: Web) -> None:
    web.login_lab()
    assert web.client.post("/security/collect").status_code == 403
    token = web.csrf("/security")
    response = web.client.post("/security/collect", headers={"X-CSRF-Token": token})
    assert response.status_code == 200


def test_overview_shows_environment_summary_with_links(web: Web) -> None:
    _collect_web(web, full_security(), SIGN_IN_RECORDS)
    web.login_manager_a()
    page = web.client.get("/usage").text
    assert "Situação do ambiente" in page and 'href="/security"' in page and 'href="/health"' in page
    assert "Desligados" in page and "kpi-bad" in page
    nav = web.client.get("/health").text
    assert 'href="/security"' in nav


def test_tenant_b_gateway_is_never_opened_by_security_collection(web: Web) -> None:
    _collect_web(web, full_security())
    assert TENANT_B not in web.factory.opened[-1:]


def test_microsoft_notices_are_plain_portuguese_with_original_english_labeled():
    from app.core.plain import friendly_service, original_text
    assert friendly_service("Exchange Online") == "E-mail (Exchange Online)"
    assert friendly_service("Serviço Novo") == "Serviço Novo"
    assert friendly_service(None) == "serviço da Microsoft"
    assert original_text("Delay").startswith("Texto original da Microsoft (em inglês)")
    assert original_text("") == ""
