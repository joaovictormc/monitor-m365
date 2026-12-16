"""Isolamento: a instalação só mostra o cliente do .env.

O banco de teste guarda também dados de outro ambiente (cliente B, desativado na subida), como
ficaria se o TENANT_ID fosse trocado. Nenhuma tela, parâmetro ou cookie alterado expõe esses dados.
"""

from __future__ import annotations

from sqlalchemy import select

from app.core.models import AuditLog, JobRun, Tenant
from app.core.tenancy import ensure_tenant
from app.modules.usage.models import M365User
from tests.conftest import TENANT_A, TENANT_B, Web

B_MARKERS = ("Cliente B Segredo", "zeca@outra.com.br", "Zeca Segredo")


def _assert_no_b(text: str) -> None:
    for marker in B_MARKERS:
        assert marker not in text, marker


def _user_id(web: Web, upn: str) -> int:
    with web.database.session() as s:
        return s.scalar(select(M365User.id).where(M365User.upn == upn))


def test_other_environment_is_deactivated_on_startup(web: Web) -> None:
    with web.database.session() as s:
        assert s.get(Tenant, web.tenant_a).is_active is True
        assert s.get(Tenant, web.tenant_b).is_active is False
        assert s.scalars(select(AuditLog).where(AuditLog.action == "tenant.deactivate")).one().actor == "sistema"


def test_screens_show_only_installation_tenant(web: Web) -> None:
    for login in (web.login_manager_a, web.login_lab):
        login()
        for path in ("/usage", "/usage/users", "/usage/users.xlsx", "/usage/collect/status"):
            response = web.client.get(path)
            assert response.status_code == 200, path
            _assert_no_b(response.text)
        assert "ana@barboza.com.br" in web.client.get("/usage/users").text


def test_query_parameters_cannot_switch_tenant(web: Web) -> None:
    web.login_lab()
    for qs in (f"tenant_id={web.tenant_b}", f"tenant={TENANT_B}", f"tid={TENANT_B}",
               f"selected_tenant_id={web.tenant_b}"):
        for path in ("/usage", "/usage/users", "/usage/users.xlsx"):
            response = web.client.get(f"{path}?{qs}")
            assert response.status_code == 200
            _assert_no_b(response.text)


def test_user_of_other_tenant_returns_404(web: Web) -> None:
    web.login_lab()
    response = web.client.get(f"/usage/users/{_user_id(web, 'zeca@outra.com.br')}")
    assert response.status_code == 404
    _assert_no_b(response.text)
    assert web.client.get(f"/usage/users/{_user_id(web, 'ana@barboza.com.br')}").status_code == 200


def test_collection_only_targets_installation_tenant(web: Web) -> None:
    web.login_lab()
    token = web.csrf()
    web.client.post(f"/usage/collect?tenant_id={web.tenant_b}", data={"tenant_id": web.tenant_b},
                    headers={"X-CSRF-Token": token})
    with web.database.session() as s:
        manual = s.scalars(select(JobRun).where(JobRun.trigger == "manual")).all()
    assert {r.tenant_id for r in manual} <= {web.tenant_a}


def test_tampered_session_cookie_is_rejected(web: Web) -> None:
    web.login_manager_a()
    cookie = web.client.cookies.get("m365_session")
    assert cookie
    payload, _, signature = cookie.partition(".")
    # Só o cookie adulterado vai ao servidor: com os dois no jar, qual vale depende da ordem de envio
    web.client.cookies.clear()
    web.client.cookies.set("m365_session", payload[:-2] + "AA." + signature)
    response = web.client.get("/usage", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/auth/login"


def test_ensure_tenant_is_idempotent_and_syncs_env(web: Web) -> None:
    settings = web.client.app.state.settings
    renamed = settings.model_copy(update={"tenant_name": "Barboza Contabilidade Ltda"})
    assert ensure_tenant(web.database, renamed) == web.tenant_a
    assert ensure_tenant(web.database, renamed) == web.tenant_a
    with web.database.session() as s:
        assert s.scalars(select(Tenant).where(Tenant.entra_tenant_id == TENANT_A)).one().name.endswith("Ltda")
        updates = s.scalars(select(AuditLog).where(AuditLog.action == "tenant.update")).all()
        assert len(updates) == 1 and updates[0].details["name"]["para"] == "Barboza Contabilidade Ltda"
