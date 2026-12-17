"""Alertas por e-mail: composição, envio (SMTP simulado), Configurações, agendamento e .env."""

from __future__ import annotations

import smtplib
from datetime import UTC, datetime

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import select

from app.core.config import Settings
from app.core.db import Database
from app.core.mailer import MailError, OutgoingMail, SmtpMailer, build_message
from app.core.models import AuditLog, JobRun, Tenant
from app.core.scheduler import DIGEST_JOB_ID, JobScheduler
from app.modules.health.collector import HealthCollector
from app.modules.health.models import HealthAlert
from app.modules.health.notify import (
    JOB_ALERTS_EMAIL,
    KIND_CRITICAL,
    AlertNotifier,
    _AlertView,
    compose,
)
from app.modules.health.rules import CRITICAL, INFO, WARNING
from tests.conftest import TENANT_A, Web
from tests.fakes import FakeFactory, FakeGateway, FakeMailer
from tests.report_fixtures import FakeUser, build_health_reports, build_reports

NOW = datetime(2026, 12, 16, 9, 0, tzinfo=UTC)


def add_tenant(db: Database, *, lab: list[str] | None = None, client: list[str] | None = None,
               enabled: bool = True) -> int:
    with db.session() as s:
        tenant = Tenant(name="Barboza Contabilidade", entra_tenant_id=TENANT_A, monitored_sites=[],
                        alerts_enabled=enabled, alert_emails_lab=lab if lab is not None else ["suporte@lab.com.br"],
                        alert_emails_client=client or [])
        s.add(tenant)
        s.commit()
        return tenant.id


def add_alert(db: Database, tenant_id: int, key: str, severity: str, title: str = "Alerta",
              detail: str = "detalhe") -> None:
    with db.session() as s:
        s.add(HealthAlert(tenant_id=tenant_id, key=key, category="armazenamento", severity=severity, title=title,
                          detail=detail, first_seen_at=NOW, last_seen_at=NOW))
        s.commit()


def email_runs(db: Database) -> list[JobRun]:
    with db.session() as s:
        return list(s.scalars(select(JobRun).where(JobRun.job == JOB_ALERTS_EMAIL).order_by(JobRun.id)))


# ---------- composição ----------

def test_compose_escapes_html_and_keeps_subject_on_one_line() -> None:
    alert = _AlertView(CRITICAL, "Caixa cheia: <script>alert(1)</script>", "Usa 50 GB & mais", NOW)
    mail = compose("Barboza\r\nBcc: x@y.com", [alert], KIND_CRITICAL, ("a@b.com",), "https://painel.lab/", "UTC")
    assert "\n" not in mail.subject and "\r" not in mail.subject
    assert mail.subject.startswith("[Crítico] Barboza Bcc: x@y.com: Caixa cheia")
    assert "<script>" not in mail.html and "&lt;script&gt;" in mail.html and "&amp; mais" in mail.html
    assert "https://painel.lab/health" in mail.html and "https://painel.lab/health" in mail.text


def test_compose_digest_without_alerts_says_environment_is_fine() -> None:
    mail = compose("Barboza", [], "resumo", ("a@b.com",), "https://painel.lab", "America/Sao_Paulo")
    assert mail.subject == "Resumo semanal do Microsoft 365: Barboza"
    assert "Nenhum alerta aberto" in mail.text and "Nenhum alerta aberto" in mail.html


def test_build_message_has_both_parts_and_sender_name() -> None:
    message = build_message(OutgoingMail(("a@b.com", "c@d.com"), "Assunto", "texto", "<p>html</p>"),
                            "alertas@lab.com.br")
    assert message["To"] == "a@b.com, c@d.com" and "alertas@lab.com.br" in message["From"]
    assert [p.get_content_type() for p in message.iter_parts()] == ["text/plain", "text/html"]


# ---------- envio ----------

async def test_new_critical_is_sent_once_and_marked(settings: Settings, database: Database) -> None:
    tenant_id = add_tenant(database, client=["gestor@barboza.com.br", "SUPORTE@lab.com.br"])
    add_alert(database, tenant_id, "caixa:a", CRITICAL, "Caixa de e-mail cheia: Ana")
    add_alert(database, tenant_id, "licencas:livres", INFO)
    mailer = FakeMailer()
    notifier = AlertNotifier(settings, database, mailer)

    first = await notifier.send_new_critical(tenant_id)
    assert first.status == "success" and first.alerts == 1
    assert mailer.sent[0].to == ("suporte@lab.com.br", "gestor@barboza.com.br")  # sem repetir, minúsculas
    assert "Caixa de e-mail cheia: Ana" in mailer.sent[0].subject

    second = await notifier.send_new_critical(tenant_id)
    assert second.status == "nothing" and len(mailer.sent) == 1
    assert [r.status for r in email_runs(database)] == ["success"]  # "nada novo" não vira registro


async def test_digest_includes_all_open_alerts(settings: Settings, database: Database) -> None:
    tenant_id = add_tenant(database)
    add_alert(database, tenant_id, "a", INFO, "Informativo X")
    add_alert(database, tenant_id, "b", WARNING, "Atenção Y")
    mailer = FakeMailer()
    outcome = await AlertNotifier(settings, database, mailer).send_digest(tenant_id, trigger="manual",
                                                                           triggered_by="tec@lab")
    assert outcome.status == "success" and outcome.alerts == 2
    text = mailer.sent[0].text
    assert text.index("Atenção Y") < text.index("Informativo X")  # mais grave primeiro
    run = email_runs(database)[0]
    assert (run.trigger, run.triggered_by, run.details["tipo"]) == ("manual", "tec@lab", "resumo")


@pytest.mark.parametrize(("tenant_kwargs", "mailer", "message"), [
    ({"enabled": False}, FakeMailer(), "desligados"),
    ({"lab": []}, FakeMailer(), "Nenhum destinatário"),
    ({}, FakeMailer(configured=False), "SMTP não configurado"),
])
async def test_send_is_skipped_and_recorded(settings: Settings, database: Database, tenant_kwargs: dict,
                                            mailer: FakeMailer, message: str) -> None:
    tenant_id = add_tenant(database, **tenant_kwargs)
    add_alert(database, tenant_id, "caixa:a", CRITICAL)
    outcome = await AlertNotifier(settings, database, mailer).send_new_critical(tenant_id)
    assert outcome.status == "skipped" and message in outcome.message and mailer.sent == []
    assert email_runs(database)[0].status == "skipped"
    with database.session() as s:
        assert s.scalars(select(HealthAlert)).one().notified_at is None  # continua pendente para o próximo envio


async def test_smtp_failure_is_recorded_and_alert_stays_pending(settings: Settings, database: Database) -> None:
    tenant_id = add_tenant(database)
    add_alert(database, tenant_id, "caixa:a", CRITICAL)
    mailer = FakeMailer(error=MailError("Falha no envio pelo SMTP mail.lab: SMTPAuthenticationError"))
    outcome = await AlertNotifier(settings, database, mailer).send_new_critical(tenant_id)
    assert outcome.status == "error"
    run = email_runs(database)[0]
    assert run.status == "error" and "SMTPAuthenticationError" in run.error
    with database.session() as s:
        assert s.scalars(select(HealthAlert)).one().notified_at is None


async def test_digest_all_covers_only_active_tenants(settings: Settings, database: Database) -> None:
    active = add_tenant(database)
    with database.session() as s:
        s.add(Tenant(name="Inativo", entra_tenant_id="99999999-9999-4999-8999-999999999999", monitored_sites=[],
                     is_active=False, alert_emails_lab=["x@lab.com.br"]))
        s.commit()
    mailer = FakeMailer()
    outcomes = await AlertNotifier(settings, database, mailer).digest_all()
    assert [o.status for o in outcomes] == ["success"]
    assert [r.tenant_id for r in email_runs(database)] == [active]


async def test_collection_sends_critical_alert_the_same_day(settings: Settings, database: Database) -> None:
    tenant_id = add_tenant(database)
    users = [FakeUser("ana@barboza.com.br", "Ana", email="2026-12-14", mailbox_gb=49.8)]
    reports = {**build_reports(users, "2026-12-14"), **build_health_reports(users, "2026-12-14")}
    mailer = FakeMailer()
    collector = HealthCollector(database, FakeFactory({TENANT_A: FakeGateway(reports)}),
                                AlertNotifier(settings, database, mailer))
    await collector.collect_all()
    assert len(mailer.sent) == 1 and "Caixa de e-mail cheia" in mailer.sent[0].subject
    await collector.collect_all()  # mesmo alerta na coleta seguinte: não repete o e-mail
    assert len(mailer.sent) == 1
    with database.session() as s:
        job = s.scalars(select(JobRun).where(JobRun.job == "health_collection", JobRun.tenant_id == tenant_id)
                        .order_by(JobRun.id)).first()
    assert job.details["aviso_critico"] == "Enviado"


# ---------- SMTP ----------

class FakeSmtp:
    instances: list[FakeSmtp] = []

    def __init__(self, host: str, port: int, timeout: int) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.calls: list[str] = []
        self.closed = False
        FakeSmtp.instances.append(self)

    def starttls(self, context: object) -> None:
        self.calls.append("starttls")
        if self.host == "tls-quebrado":
            raise smtplib.SMTPNotSupportedError("STARTTLS extension not supported by server.")

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login:{user}:{password}")

    def send_message(self, message: object) -> None:
        self.calls.append("send")

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> FakeSmtp:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@pytest.fixture
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> type[FakeSmtp]:
    FakeSmtp.instances = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    return FakeSmtp


def _smtp_settings(settings: Settings, **overrides: object) -> Settings:
    base = {"smtp_host": "mail.lab.com.br", "smtp_from": "alertas@lab.com.br", "smtp_username": "alertas@lab.com.br"}
    return settings.model_copy(update={**base, **overrides})


def test_smtp_mailer_uses_starttls_and_password_file(settings: Settings, fake_smtp: type[FakeSmtp],
                                                     tmp_path) -> None:  # type: ignore[no-untyped-def]
    secret = tmp_path / "smtp_password"
    secret.write_text("s3nh@\n", encoding="utf-8")
    mailer = SmtpMailer(_smtp_settings(settings, smtp_password_file=str(secret)))
    mailer.send(OutgoingMail(("a@b.com",), "Assunto", "texto", "<p>x</p>"))
    smtp = fake_smtp.instances[0]
    assert (smtp.host, smtp.port) == ("mail.lab.com.br", 587)
    assert smtp.calls == ["starttls", "login:alertas@lab.com.br:s3nh@", "send"] and smtp.closed


def test_smtp_tls_failure_closes_connection_and_raises_mail_error(settings: Settings,
                                                                  fake_smtp: type[FakeSmtp]) -> None:
    mailer = SmtpMailer(_smtp_settings(settings, smtp_host="tls-quebrado"))
    with pytest.raises(MailError, match="SMTPNotSupportedError"):
        mailer.send(OutgoingMail(("a@b.com",), "Assunto", "texto", "<p>x</p>"))
    assert fake_smtp.instances[0].closed


def test_smtp_mailer_refuses_when_not_configured(settings: Settings) -> None:
    mailer = SmtpMailer(settings)
    assert mailer.configured is False
    with pytest.raises(MailError, match="não configurado"):
        mailer.send(OutgoingMail(("a@b.com",), "Assunto", "texto", "<p>x</p>"))


# ---------- .env ----------

def test_smtp_host_requires_sender() -> None:
    with pytest.raises(ValidationError, match="SMTP_FROM"):
        Settings(SMTP_HOST="mail.lab.com.br")  # type: ignore[call-arg]


def test_smtp_password_and_file_are_exclusive() -> None:
    with pytest.raises(ValidationError, match="SMTP_PASSWORD_FILE"):
        Settings(SMTP_HOST="mail.lab.com.br", SMTP_FROM="a@lab.com.br", SMTP_PASSWORD="x",  # type: ignore[call-arg]
                 SMTP_PASSWORD_FILE="/run/secrets/smtp")


def test_blank_smtp_lines_in_env_count_as_unset() -> None:
    s = Settings(SMTP_HOST="", SMTP_FROM="", SMTP_PASSWORD="", SMTP_PASSWORD_FILE="  ")  # type: ignore[call-arg]
    assert s.smtp_configured is False and s.smtp_password is None and s.smtp_password_file is None
    ok = Settings(SMTP_HOST="mail.lab.com.br", SMTP_FROM="a@lab.com.br", SMTP_PASSWORD="",  # type: ignore[call-arg]
                  SMTP_PASSWORD_FILE="/run/secrets/smtp")
    assert ok.smtp_configured and ok.smtp_password is None


def test_digest_weekday_is_validated() -> None:
    with pytest.raises(ValidationError):
        Settings(ALERTS_DIGEST_WEEKDAY="segunda")  # type: ignore[call-arg]


# ---------- agendamento ----------

class _NoCollector:
    async def collect_all(self, trigger: str = "scheduled") -> list:
        return []


class _Digest:
    async def digest_all(self) -> list:
        return []


async def test_weekly_digest_job_uses_configured_day_and_hour(settings: Settings) -> None:
    digest = _Digest()
    scheduler = JobScheduler(settings.model_copy(update={"alerts_digest_weekday": "fri", "alerts_digest_hour": 7}),
                             _NoCollector(), digest_sender=digest)  # type: ignore[arg-type]
    scheduler.start()
    try:
        job = scheduler._scheduler.get_job(DIGEST_JOB_ID)
        fields = {f.name: str(f) for f in job.trigger.fields}
        assert (fields["day_of_week"], fields["hour"]) == ("fri", "7")
        assert job.func == digest.digest_all
    finally:
        scheduler.shutdown()


# ---------- Configurações ----------

def test_staff_saves_alert_recipients_with_audit(web: Web) -> None:
    web.login_lab()
    response = web.client.post("/admin/alerts", data={
        "csrf_token": web.csrf("/admin"), "alerts_enabled": "on",
        "alert_emails_lab": "Suporte@LAB.com.br\nsuporte@lab.com.br", "alert_emails_client": "gestor@barboza.com.br; dono@barboza.com.br",
    }, follow_redirects=False)
    assert response.status_code == 303
    with web.database.session() as s:
        tenant = s.get(Tenant, web.tenant_a)
        assert tenant.alert_emails_lab == ["suporte@lab.com.br"]
        assert tenant.alert_emails_client == ["gestor@barboza.com.br", "dono@barboza.com.br"]
        assert tenant.alerts_enabled is True
        assert s.scalars(select(AuditLog).where(AuditLog.action == "tenant.alerts_update")).one()
    assert "gestor@barboza.com.br" in web.client.get("/admin").text


def test_invalid_alert_email_is_rejected(web: Web) -> None:
    web.login_lab()
    response = web.client.post("/admin/alerts", data={
        "csrf_token": web.csrf("/admin"), "alert_emails_lab": "nao-e-email\nok@lab.com.br",
    })
    assert response.status_code == 422 and "e-mail inválido: nao-e-email" in response.text
    with web.database.session() as s:
        assert s.get(Tenant, web.tenant_a).alert_emails_lab == []


def test_too_many_alert_emails_is_rejected(web: Web) -> None:
    web.login_lab()
    many = "\n".join(f"p{i}@lab.com.br" for i in range(21))
    response = web.client.post("/admin/alerts", data={"csrf_token": web.csrf("/admin"), "alert_emails_lab": many})
    assert response.status_code == 422 and "no máximo 20" in response.text


def test_unchecked_box_disables_alerts(web: Web) -> None:
    web.login_lab()
    web.client.post("/admin/alerts", data={"csrf_token": web.csrf("/admin"), "alert_emails_lab": "a@lab.com.br"})
    with web.database.session() as s:
        assert s.get(Tenant, web.tenant_a).alerts_enabled is False


def test_manager_cannot_change_alerts_or_send(web: Web) -> None:
    web.login_manager_a()
    token = web.csrf("/usage")
    assert web.client.post("/admin/alerts", data={"csrf_token": token, "alert_emails_lab": "x@x.com"}).status_code == 403
    assert web.client.post("/admin/alerts/send", headers={"X-CSRF-Token": token}).status_code == 403
    assert web.mailer.sent == []


def test_alert_settings_require_csrf(web: Web) -> None:
    web.login_lab()
    assert web.client.post("/admin/alerts", data={"alert_emails_lab": "x@lab.com.br"}).status_code == 403
    assert web.client.post("/admin/alerts/send").status_code == 403


def test_send_digest_now_sends_and_has_cooldown(web: Web) -> None:
    with web.database.session() as s:
        s.get(Tenant, web.tenant_a).alert_emails_lab = ["suporte@lab.com.br"]
        s.commit()
    web.login_lab()
    token = web.csrf("/admin")
    first = web.client.post("/admin/alerts/send", headers={"X-CSRF-Token": token})
    assert first.status_code == 200 and "Resumo enviado para 1 destinatário" in first.text
    assert web.mailer.sent[0].to == ("suporte@lab.com.br",)
    assert "Barboza" in web.mailer.sent[0].subject and "Cliente B" not in web.mailer.sent[0].text
    second = web.client.post("/admin/alerts/send", headers={"X-CSRF-Token": token})
    assert "menos de 5 minutos" in second.text and len(web.mailer.sent) == 1
    with web.database.session() as s:
        assert s.scalars(select(AuditLog).where(AuditLog.action == "health.digest_manual")).one()


def test_send_digest_now_without_recipients_explains(web: Web) -> None:
    web.login_lab()
    response = web.client.post("/admin/alerts/send", headers={"X-CSRF-Token": web.csrf("/admin")})
    assert "Nenhum destinatário" in response.text and web.mailer.sent == []


def test_settings_page_warns_when_smtp_missing(web: Web) -> None:
    web.login_lab()
    page = web.client.get("/admin").text
    assert "Alertas por e-mail" in page and "SMTP não configurado no servidor" in page


# ---------- correções da revisão ----------

def test_alert_title_with_line_break_stays_on_one_subject_line() -> None:
    alert = _AlertView(CRITICAL, "Caixa de e-mail cheia: Ana\nBcc: x@y.com", "d", NOW)
    mail = compose("Barboza", [alert], KIND_CRITICAL, ("a@b.com",), "https://painel.lab", "UTC")
    assert "\n" not in mail.subject and mail.subject.endswith("Ana Bcc: x@y.com")
    build_message(mail, "alertas@lab.com.br")  # não levanta


def test_invalid_password_encoding_becomes_mail_error(settings: Settings, fake_smtp: type[FakeSmtp],
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    def bad_login(self: FakeSmtp, user: str, password: str) -> None:
        raise UnicodeEncodeError("ascii", password, 0, 1, "ordinal not in range(128)")

    monkeypatch.setattr(FakeSmtp, "login", bad_login)
    mailer = SmtpMailer(_smtp_settings(settings, smtp_password=SecretStr("sénha")))
    with pytest.raises(MailError, match="UnicodeEncodeError"):
        mailer.send(OutgoingMail(("a@b.com",), "Assunto", "texto", "<p>x</p>"))


async def test_digest_all_continues_after_unexpected_error(settings: Settings, database: Database,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    first = add_tenant(database)
    with database.session() as s:
        second = Tenant(name="Outro", entra_tenant_id="99999999-9999-4999-8999-999999999999", monitored_sites=[],
                        alert_emails_lab=["x@lab.com.br"])
        s.add(second)
        s.commit()
        second_id = second.id
    notifier = AlertNotifier(settings, database, FakeMailer())
    original = notifier.send_digest

    async def flaky(tenant_id: int, **kwargs: object):  # type: ignore[no-untyped-def]
        if tenant_id == first:
            raise RuntimeError("quebrou")
        return await original(tenant_id, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(notifier, "send_digest", flaky)
    outcomes = await notifier.digest_all()
    assert [o.status for o in outcomes] == ["error", "success"]
    assert [r.tenant_id for r in email_runs(database)] == [second_id]


async def test_repeated_automatic_skip_is_recorded_once(settings: Settings, database: Database) -> None:
    tenant_id = add_tenant(database, lab=[])
    add_alert(database, tenant_id, "caixa:a", CRITICAL)
    notifier = AlertNotifier(settings, database, FakeMailer())
    for _ in range(3):
        await notifier.send_new_critical(tenant_id)
    assert [r.status for r in email_runs(database)] == ["skipped"]


def test_unencrypted_smtp_with_password_is_rejected_except_local() -> None:
    with pytest.raises(ValidationError, match="sem criptografia"):
        Settings(SMTP_HOST="mail.lab.com.br", SMTP_FROM="a@lab.com.br", SMTP_SECURITY="none",  # type: ignore[call-arg]
                 SMTP_USERNAME="a@lab.com.br")
    local = Settings(SMTP_HOST="localhost", SMTP_FROM="a@lab.com.br", SMTP_SECURITY="none",  # type: ignore[call-arg]
                     SMTP_USERNAME="a@lab.com.br")
    assert local.smtp_configured


def test_failed_manual_send_does_not_block_retry(web: Web) -> None:
    web.login_lab()
    token = web.csrf("/admin")
    skipped = web.client.post("/admin/alerts/send", headers={"X-CSRF-Token": token})
    assert "Nenhum destinatário" in skipped.text
    with web.database.session() as s:
        s.get(Tenant, web.tenant_a).alert_emails_lab = ["suporte@lab.com.br"]
        s.commit()
    retry = web.client.post("/admin/alerts/send", headers={"X-CSRF-Token": token})
    assert "Resumo enviado" in retry.text and len(web.mailer.sent) == 1


# ---------- planilha de usuários no resumo ----------

async def test_digest_attaches_users_spreadsheet(settings: Settings, database: Database) -> None:
    import io

    from openpyxl import load_workbook

    from app.modules.usage.collector import UsageCollector

    tenant_id = add_tenant(database)
    users = [FakeUser("ana@barboza.com.br", "Ana Souza", email="2026-12-14"),
             FakeUser("bia@barboza.com.br", "Bia Lima", received=0)]
    reports = {**build_reports(users, "2026-12-14"), **build_health_reports(users, "2026-12-14")}
    await UsageCollector(database, FakeFactory({TENANT_A: FakeGateway(reports)})).collect_all()
    mailer = FakeMailer()
    notifier = AlertNotifier(settings, database, mailer)

    assert (await notifier.send_digest(tenant_id)).status == "success"
    (attachment,) = mailer.sent[0].attachments
    assert attachment.filename.startswith("usuarios-") and attachment.filename.endswith(".xlsx")
    sheet_text = "\n".join(" ".join(str(c) for c in row if c is not None)
                           for row in load_workbook(io.BytesIO(attachment.content)).active.iter_rows(values_only=True))
    assert "Ana Souza" in sheet_text and "Bia Lima" in sheet_text and "Barboza" in sheet_text
    assert "Em anexo" in mailer.sent[0].text and "Em anexo" in mailer.sent[0].html
    message = build_message(mailer.sent[0], "alertas@lab.com.br")
    parts = [p.get_filename() for p in message.iter_attachments()]
    assert parts == [attachment.filename]

    # aviso de crítico não leva planilha
    add_alert(database, tenant_id, "caixa:a", CRITICAL)
    await notifier.send_new_critical(tenant_id)
    assert mailer.sent[-1].attachments == ()


async def test_digest_without_usage_data_has_no_attachment(settings: Settings, database: Database) -> None:
    tenant_id = add_tenant(database)
    mailer = FakeMailer()
    await AlertNotifier(settings, database, mailer).send_digest(tenant_id)
    assert mailer.sent[0].attachments == () and "Em anexo" not in mailer.sent[0].text
