"""Login e regra de acesso: técnico da LAB e gestor, ambos no ambiente do cliente; recusas."""

from __future__ import annotations

from sqlalchemy import select

from app.core.models import AuditLog
from tests.conftest import GROUP_A, GROUP_B, LAB_STAFF_GROUP, OTHER_TENANT, TENANT_A, TENANT_B, Web


def test_unauthenticated_is_redirected_to_login(web: Web) -> None:
    for path in ("/", "/usage", "/usage/users", "/admin"):
        response = web.client.get(path, follow_redirects=False)
        assert response.status_code == 303 and response.headers["location"] == "/login", path


def test_htmx_unauthenticated_gets_hx_redirect(web: Web) -> None:
    response = web.client.get("/usage/users", headers={"HX-Request": "true"}, follow_redirects=False)
    assert response.status_code == 401 and response.headers["HX-Redirect"] == "/login"


def test_login_redirects_to_client_tenant(web: Web) -> None:
    response = web.client.get("/auth/login", follow_redirects=False)
    assert response.headers["location"].startswith(f"https://login.microsoftonline.com/{TENANT_A}/")


def test_lab_staff_is_accepted(web: Web) -> None:
    response = web.login_lab()
    assert response.status_code == 303 and response.headers["location"] == "/usage"
    page = web.client.get("/usage")
    assert page.status_code == 200 and "Barboza Contabilidade" in page.text
    assert 'href="/admin"' in page.text
    with web.database.session() as s:
        entry = s.scalars(select(AuditLog).where(AuditLog.action == "auth.login")).one()
        assert entry.actor_tenant_id == TENANT_A and entry.details["role"] == "lab_staff"


def test_client_manager_is_accepted(web: Web) -> None:
    response = web.login_manager_a()
    assert response.headers["location"] == "/usage"
    page = web.client.get("/usage")
    assert page.status_code == 200 and "Barboza Contabilidade" in page.text
    assert 'href="/admin"' not in page.text  # gestor não vê configurações


def test_member_of_both_groups_enters_as_staff(web: Web) -> None:
    web.login(TENANT_A, [GROUP_A, LAB_STAFF_GROUP])
    assert web.client.get("/admin").status_code == 200


def test_other_organization_is_refused_even_with_matching_group_ids(web: Web) -> None:
    for tid in (OTHER_TENANT, TENANT_B):
        response = web.login(tid, [GROUP_A, LAB_STAFF_GROUP])
        assert response.status_code == 403, tid
        assert web.client.get("/usage", follow_redirects=False).status_code == 303  # sem sessão


def test_user_outside_groups_is_refused(web: Web, caplog) -> None:  # type: ignore[no-untyped-def]
    response = web.login(TENANT_A, ["grupo-qualquer"])
    assert response.status_code == 403 and "fora dos grupos" in response.text
    assert "grupo-qualquer" in caplog.text and GROUP_A in caplog.text  # diagnóstico no log do servidor
    assert web.login(TENANT_A, [GROUP_B]).status_code == 403  # grupo do ambiente antigo não vale


def test_token_without_groups_claim_explains_cause(web: Web) -> None:
    response = web.login(TENANT_A, [])
    assert response.status_code == 403 and "não trouxe nenhum grupo" in response.text


def test_group_overage_is_refused_with_guidance(web: Web) -> None:
    response = web.login(TENANT_A, [], _claim_names={"groups": "src1"})
    assert response.status_code == 403 and "grupos" in response.text


def test_bad_state_is_refused(web: Web) -> None:
    web.oidc.claims_by_code["x"] = {"tid": TENANT_A, "oid": "o", "groups": [LAB_STAFF_GROUP]}
    web.client.get("/auth/login", follow_redirects=False)
    assert web.client.get("/auth/callback?code=x&state=forjado", follow_redirects=False).status_code == 403


def test_callback_without_flow_restarts_login(web: Web) -> None:
    web.client.cookies.clear()
    response = web.client.get("/auth/callback?code=x&state=fixed-state", follow_redirects=False)
    assert response.headers["location"] == "/auth/login"


def test_manager_cannot_open_admin(web: Web) -> None:
    web.login_manager_a()
    assert web.client.get("/admin", follow_redirects=False).status_code == 403
    token = web.csrf()
    assert web.client.post("/admin", data={"inactive_days": "5", "csrf_token": token}).status_code == 403
    assert web.client.post("/admin/test", headers={"X-CSRF-Token": token}).status_code == 403


def test_removed_multitenant_routes_do_not_exist(web: Web) -> None:
    web.login_lab()
    token = web.csrf()
    for path in ("/lab", "/admin/tenants", "/admin/consent-callback"):
        assert web.client.get(path).status_code == 404, path
    assert web.client.post("/select-tenant", data={"tenant_id": "1", "csrf_token": token}).status_code == 404


def test_logout_clears_session(web: Web) -> None:
    web.login_manager_a()
    assert web.client.get("/auth/logout").status_code == 405  # logout só por POST com CSRF
    response = web.client.post("/auth/logout", data={"csrf_token": web.csrf()}, follow_redirects=False)
    # Padrão: volta direto para a tela de entrada, sem passar pela página de saída da Microsoft
    assert response.status_code == 303 and response.headers["location"] == "/login?motivo=saiu"
    assert web.client.get("/usage", follow_redirects=False).status_code == 303
    assert "Você saiu do painel" in web.client.get("/login?motivo=saiu").text


def test_logout_can_also_sign_out_of_microsoft(web: Web, settings) -> None:  # type: ignore[no-untyped-def]
    web.client.app.state.settings = settings.model_copy(update={"microsoft_signout": True})
    web.login_manager_a()
    response = web.client.post("/auth/logout", data={"csrf_token": web.csrf()}, follow_redirects=False)
    assert response.headers["location"].startswith("https://login.microsoftonline.com/")
    assert "logout" in response.headers["location"]
    assert web.client.get("/usage", follow_redirects=False).status_code == 303


def test_security_headers_present(web: Web) -> None:
    response = web.client.get("/healthz")
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    # POSTs de logout e autorização redirecionam para o login da Microsoft (form-action vale para o redirecionamento)
    assert "form-action 'self' https://login.microsoftonline.com;" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    # Os testes rodam com COOKIE_SECURE=false (http): sem HSTS
    assert "Strict-Transport-Security" not in response.headers


def test_hsts_is_sent_only_when_cookie_secure(web: Web, settings, database) -> None:  # type: ignore[no-untyped-def]
    from fastapi.testclient import TestClient

    from app.main import create_app

    secure = settings.model_copy(update={"cookie_secure": True})
    client = TestClient(create_app(secure, database=database, graph_factory=web.factory, oidc=web.oidc))
    assert client.get("/healthz").headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"


def test_session_has_absolute_lifetime(web: Web, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import app.core.tenancy as tenancy

    web.login_manager_a()
    assert web.client.get("/usage").status_code == 200
    real_time = tenancy.time.time
    monkeypatch.setattr(tenancy.time, "time", lambda: real_time() + 8 * 3600 + 1)
    assert web.client.get("/usage", follow_redirects=False).headers["location"] == "/login"


def _reconfigure(web: Web, **update: str) -> None:
    web.client.app.state.settings = web.client.app.state.settings.model_copy(update=update)


def test_changing_manager_group_ends_session(web: Web) -> None:
    web.login_manager_a()
    _reconfigure(web, manager_group_id="f0f0f0f0-0000-0000-0000-00000000000f")
    assert web.client.get("/usage", follow_redirects=False).status_code == 403
    assert web.client.get("/usage", follow_redirects=False).status_code == 303  # sessão encerrada


def test_changing_staff_group_ends_staff_access(web: Web) -> None:
    web.login_lab()
    _reconfigure(web, lab_staff_group_id="99999999-9999-9999-9999-999999999999")
    assert web.client.get("/admin", follow_redirects=False).status_code == 403


def test_changing_tenant_ends_session(web: Web) -> None:
    web.login_manager_a()
    _reconfigure(web, tenant_id=OTHER_TENANT)
    assert web.client.get("/usage", follow_redirects=False).status_code == 403
