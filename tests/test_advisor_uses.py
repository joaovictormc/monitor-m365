"""IA nas exceções de permissão e nas licenças/contas sem atividade: dados enviados, cache, limite e isolamento."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core import ai_advisor
from app.core.ai_advisor import AiAdvisor, AiError, LicenseInput, LicenseReview, PersonLine
from app.core.models import AuditLog
from app.core.pseudonym import Pseudonymizer
from app.modules.advisor.models import KIND_EXCEPTION, KIND_LICENSES, AiAnalysis
from tests.conftest import Web
from tests.fakes import FakeAiBackend
from tests.test_permissions_routes import _event, _seed


def _post(web: Web, path: str, page: str, *, force: bool = False, csrf: str | None = None):  # type: ignore[no-untyped-def]
    token = csrf if csrf is not None else web.csrf(page)
    return web.client.post(path, headers={"X-CSRF-Token": token}, data={"force": "1"} if force else {})


def _rows(web: Web, kind: str) -> list[AiAnalysis]:
    with web.database.session() as s:
        return list(s.scalars(select(AiAnalysis).where(AiAnalysis.kind == kind)))


def _disable_ai(web: Web):  # type: ignore[no-untyped-def]
    advisor = web.client.app.state.advisor
    configured = advisor._settings
    advisor._settings = configured.model_copy(update={"anthropic_api_key": None})
    return advisor, configured


# ---------- exceções de permissão ----------

def test_exception_button_only_on_active_exceptions_and_when_configured(web: Web) -> None:
    ids = _seed(web)
    web.login_manager_a()
    page = web.client.get("/permissions").text
    assert f'hx-post="/ai/exceptions/{ids["file"]}"' in page and "Analisar com IA" in page
    assert f'/ai/exceptions/{ids["link"]}"' not in page  # link apagado: não é exceção ativa
    assert f"/ai/exceptions/{ids['b1']}" not in page
    advisor, configured = _disable_ai(web)
    try:
        assert "Analisar com IA" not in web.client.get("/permissions").text
        assert _post(web, f"/ai/exceptions/{ids['file']}", "/permissions").status_code == 404
    finally:
        advisor._settings = configured


def test_exception_analysis_sends_no_names_or_paths_and_audits(web: Web) -> None:
    ids = _seed(web)
    web.login_manager_a()
    response = _post(web, f"/ai/exceptions/{ids['file']}", "/permissions")
    assert response.status_code == 200 and "Análise da IA" in response.text
    assert "alertas@barboza.com.br" in response.text  # restaurado na tela
    sent = web.ai.calls[0]["user"]
    for secret in ("alertas@barboza.com.br", "treinamento", "admin@barboza", "barboza", "Barboza"):
        assert secret not in sent
    assert "[conta-1]" in sent and 'biblioteca "Fiscal"' in sent and "Colaboração" in sent
    with web.database.session() as s:
        row = s.scalars(select(AiAnalysis).where(AiAnalysis.kind == KIND_EXCEPTION)).one()
        assert row.tenant_id == web.tenant_a and row.alert_id is None and row.fingerprint
        entry = s.scalars(select(AuditLog).where(AuditLog.action == "ai.analyze_exception")).one()
        assert entry.target == f"permission_event:{ids['file']}" and entry.tenant_id == web.tenant_a
        assert "Risco" not in json.dumps(entry.details) and "alertas" not in json.dumps(entry.details)


def test_exception_analysis_is_cached_and_force_asks_again(web: Web) -> None:
    ids = _seed(web)
    web.login_manager_a()
    path = f"/ai/exceptions/{ids['file']}"
    assert _post(web, path, "/permissions").status_code == 200
    again = _post(web, path, "/permissions")
    assert len(web.ai.calls) == 1 and "Análise da IA" in again.text and f'hx-post="{path}"' in again.text
    assert 'hx-target="#aix-' in again.text
    _post(web, path, "/permissions", force=True)
    assert len(web.ai.calls) == 2 and len(_rows(web, KIND_EXCEPTION)) == 2


def test_exception_for_sector_group_is_flagged(web: Web) -> None:
    _seed(web)
    with web.database.session() as s:
        event = _event(web.tenant_a, "g1", "SharingSet", item_type="Folder", path="Fiscal/Cliente X/2026",
                       target="Membros de Projetos", permission="Editar", hours=5)
        s.add(event)
        s.commit()
        event_id = event.id
    web.login_manager_a()
    assert _post(web, f"/ai/exceptions/{event_id}", "/permissions").status_code == 200
    sent = web.ai.calls[0]["user"]
    assert "Membros de Projetos (grupo de setor)" in sent and "2 nível(is)" in sent
    assert "Cliente X" not in sent  # nome da pasta não vai


def test_exception_of_other_client_or_unknown_is_404(web: Web) -> None:
    ids = _seed(web)
    web.login_manager_a()
    for event_id in (ids["b1"], ids["b_lib"], 999_999):
        assert _post(web, f"/ai/exceptions/{event_id}", "/permissions").status_code == 404
    assert _post(web, f"/ai/exceptions/{ids['link_gone']}", "/permissions").status_code == 404  # fim de link: sem item aberto
    assert not web.ai.calls


def test_exception_requires_csrf_and_login(web: Web) -> None:
    ids = _seed(web)
    path = f"/ai/exceptions/{ids['file']}"
    assert web.client.post(path, follow_redirects=False).status_code in (303, 401, 403)
    web.login_manager_a()
    assert web.client.post(path).status_code == 403
    assert not web.ai.calls


def test_exception_ai_failure_stores_nothing_and_limit_applies(web: Web) -> None:
    ids = _seed(web)
    web.ai.error = AiError("A IA recusou analisar este conteúdo.")
    web.login_manager_a()
    path = f"/ai/exceptions/{ids['file']}"
    assert "A IA recusou" in _post(web, path, "/permissions").text
    assert not _rows(web, KIND_EXCEPTION)
    web.ai.error = None
    now = datetime.now(UTC)
    with web.database.session() as s:
        s.add_all(AiAnalysis(tenant_id=web.tenant_a, kind="alert", content={}, model="m", requested_by="x",
                             created_at=now - timedelta(hours=1)) for _ in range(30))
        s.commit()
    assert "Limite de 30 análises por dia" in _post(web, path, "/permissions").text
    assert len(web.ai.calls) == 1  # só a primeira tentativa, que falhou; a segunda nem chegou à IA


# ---------- licenças e contas sem atividade ----------

def test_license_button_shows_when_there_are_idle_accounts(web: Web) -> None:
    web.login_manager_a()
    page = web.client.get("/usage").text
    assert 'hx-post="/ai/licenses"' in page and "Analisar licenças e contas sem atividade" in page
    advisor, configured = _disable_ai(web)
    try:
        assert "Analisar licenças" not in web.client.get("/usage").text
        assert _post(web, "/ai/licenses", "/usage").status_code == 404
    finally:
        advisor._settings = configured


def test_license_review_sends_masked_idle_accounts_only(web: Web) -> None:
    web.login_manager_a()
    response = _post(web, "/ai/licenses", "/usage")
    assert response.status_code == 200 and "Verificar" in response.text and "Análise da IA" in response.text
    sent = web.ai.calls[0]["user"]
    assert "Ana Souza" not in sent and "ana@" not in sent  # ativa: nem entra
    for leak in ("carla", "diego", "bruno", "barboza", "zeca", "Segredo", "outra.com.br"):
        assert leak not in sent
    assert "Inativo" in sent and "Só recebe" in sent and "sem nenhuma atividade no período" in sent
    assert "carla@barboza.com.br" in response.text and "diego@barboza.com.br" in response.text  # restaurado
    with web.database.session() as s:
        row = s.scalars(select(AiAnalysis).where(AiAnalysis.kind == KIND_LICENSES)).one()
        assert row.tenant_id == web.tenant_a
        entry = s.scalars(select(AuditLog).where(AuditLog.action == "ai.review_licenses")).one()
        assert entry.target == "licenses" and "carla" not in json.dumps(entry.details)


def test_license_review_cached_until_data_changes(web: Web) -> None:
    web.login_manager_a()
    _post(web, "/ai/licenses", "/usage")
    _post(web, "/ai/licenses", "/usage")
    assert len(web.ai.calls) == 1
    _post(web, "/ai/licenses", "/usage", force=True)
    assert len(web.ai.calls) == 2
    with web.database.session() as s:
        from app.core.models import Tenant

        s.get(Tenant, web.tenant_a).inactive_days = 10  # muda quem aparece como sem atividade
        s.commit()
    web.login_manager_a()
    _post(web, "/ai/licenses", "/usage")
    assert len(web.ai.calls) == 3


def test_license_review_with_no_idle_accounts_or_no_collection(web: Web) -> None:
    from app.core.models import Tenant
    from app.modules.advisor import service
    from app.modules.usage.models import M365User

    with web.database.session() as s:
        other = Tenant(name="Sem coleta", entra_tenant_id="cccccccc-0000-0000-0000-00000000000c",
                       manager_group_id="g-c", monitored_sites=[], inactive_days=30)
        s.add(other)
        s.commit()
        assert service.license_input(s, other.id, 30) is None  # sem coleta de uso
        for user in s.scalars(select(M365User).where(M365User.tenant_id == web.tenant_a,
                                                      M365User.upn != "ana@barboza.com.br")):
            user.is_deleted = True  # só a Ana (ativa) sobra
        s.commit()
    web.login_manager_a()
    assert "Nenhuma conta sem atividade" in _post(web, "/ai/licenses", "/usage").text
    assert not web.ai.calls


def test_license_review_failure_and_requires_csrf(web: Web) -> None:
    web.login_manager_a()
    assert web.client.post("/ai/licenses").status_code == 403
    web.ai.error = AiError("Sem conexão com a IA. Tente de novo.")
    assert "Sem conexão com a IA" in _post(web, "/ai/licenses", "/usage").text
    assert not _rows(web, KIND_LICENSES)


async def test_review_licenses_core_masks_clips_and_normalizes_actions() -> None:
    people = tuple(PersonLine(f"u{i}@x.com", "Fiscal", "Inativo", 40 + i, 0) for i in range(3))
    data = LicenseInput("12/12/2026", 10, 7, 30, (("O365_BUSINESS_ESSENTIALS", 10, 9),), people, omitted=2)
    fake = FakeAiBackend(data={"overview": "Revise [conta-1].", "savings": "Até 3.", "items": [
        {"account": "[conta-1]", "action": "liberar_licenca", "reason": "Parada."},
        {"account": "[conta-2]", "action": "apagar_tudo", "reason": "?"}, "lixo"]})
    review, _ = await AiAdvisor(_settings(), fake).review_licenses(data, Pseudonymizer())
    assert review.overview == "Revise u0@x.com." and review.items[0].account == "u0@x.com"
    assert review.items[1].action == "verificar" and len(review.items) == 2  # ação inválida vira "verificar"
    sent = fake.calls[0]["user"]
    assert "u0@x.com" not in sent and "[conta-3]" in sent and "Mais 2 contas" in sent
    assert fake.calls[0]["schema"] is ai_advisor.LICENSE_SCHEMA
    assert LicenseReview.from_dict(review.to_dict()) == review


async def test_review_licenses_rejects_incomplete_answer() -> None:
    data = LicenseInput("12/12/2026", 1, 0, 30, (), (PersonLine("a@x.com", "", "Inativo", None, 0),))
    bad = FakeAiBackend(data={"overview": "ok"})
    try:
        await AiAdvisor(_settings(), bad).review_licenses(data, Pseudonymizer())
    except AiError as exc:
        assert "incompleta" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("esperava AiError")


def _settings():  # type: ignore[no-untyped-def]
    from app.core.config import Settings

    return Settings(_env_file=None, anthropic_api_key="sk-ant-test-not-real")  # type: ignore[call-arg]
