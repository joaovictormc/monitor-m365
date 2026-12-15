"""Configurações do cliente da instalação: ajustes, teste de conexão, validação e auditoria."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.core.graph_client import GraphAuthError
from app.core.models import AuditLog, Tenant
from app.modules.admin.service import TenantFormError, parse_form
from tests.conftest import CLIENT_ID, TENANT_A, Web
from tests.fakes import FakeGateway


def _save(web: Web, **data: str):  # type: ignore[no-untyped-def]
    return web.client.post("/admin", data={"csrf_token": web.csrf("/admin"), **data}, follow_redirects=False)


def test_settings_page_shows_env_configuration(web: Web) -> None:
    web.login_lab()
    page = web.client.get("/admin").text
    assert TENANT_A in page and CLIENT_ID in page and "http://testserver/auth/callback" in page
    assert "https://barboza.sharepoint.com/sites/Central" in page


def test_update_settings_records_changes(web: Web) -> None:
    web.login_lab()
    response = _save(web, inactive_days="45", monitored_sites="https://barboza.sharepoint.com/sites/Fiscal")
    assert response.status_code == 303
    with web.database.session() as s:
        tenant = s.get(Tenant, web.tenant_a)
        assert tenant.inactive_days == 45
        assert tenant.monitored_sites == ["https://barboza.sharepoint.com/sites/Fiscal"]
        entry = s.scalars(select(AuditLog).where(AuditLog.action == "tenant.update",
                                                 AuditLog.actor.like("tecnico@%"))).one()
        assert entry.details["inactive_days"] == {"de": 30, "para": 45}
    assert "inativo = sem atividade há mais de 45 dias" in web.client.get("/usage").text


def test_invalid_settings_are_rejected(web: Web) -> None:
    web.login_lab()
    response = _save(web, inactive_days="0", monitored_sites="http://exemplo.com")
    assert response.status_code == 422
    assert "inactive_days" in response.text and "Site inválido" in response.text
    with web.database.session() as s:
        assert s.get(Tenant, web.tenant_a).inactive_days == 30


def test_post_without_csrf_is_refused(web: Web) -> None:
    web.login_lab()
    assert web.client.post("/admin", data={"inactive_days": "5"}).status_code == 403
    with web.database.session() as s:
        assert s.get(Tenant, web.tenant_a).inactive_days == 30


def test_connection_test_success_marks_consent(web: Web) -> None:
    web.login_lab()
    response = web.client.post("/admin/test", headers={"X-CSRF-Token": web.csrf("/admin")})
    assert response.status_code == 200 and "Conexão OK" in response.text
    assert "Setor dos usuários: indisponível" in response.text and "User.Read.All" in response.text
    assert "Auditoria de arquivos: indisponível" in response.text
    assert TENANT_A in web.factory.forgotten  # token renovado antes do teste
    with web.database.session() as s:
        tenant = s.get(Tenant, web.tenant_a)
        assert tenant.consent_granted_at is not None and tenant.last_connection_test_ok is True


def test_connection_test_reports_department_active(web: Web) -> None:
    web.login_lab()
    web.factory.gateways[TENANT_A] = FakeGateway(
        roles={"Reports.Read.All", "LicenseAssignment.Read.All", "User.Read.All",
               "AuditLogsQuery-SharePoint.Read.All"})
    response = web.client.post("/admin/test", headers={"X-CSRF-Token": web.csrf("/admin")})
    assert "Setor dos usuários: ativo" in response.text
    assert "Auditoria de arquivos: ativa (AuditLogsQuery-SharePoint.Read.All)" in response.text


def test_connection_test_reports_missing_permission(web: Web) -> None:
    web.login_lab()
    web.factory.gateways[TENANT_A] = FakeGateway(roles={"Reports.Read.All"})
    response = web.client.post("/admin/test", headers={"X-CSRF-Token": web.csrf("/admin")})
    assert "Falha na conexão" in response.text and "LicenseAssignment.Read.All" in response.text
    with web.database.session() as s:
        assert s.get(Tenant, web.tenant_a).consent_granted_at is None


def test_connection_test_handles_graph_error(web: Web) -> None:
    web.login_lab()
    web.factory.gateways[TENANT_A] = FakeGateway(error=GraphAuthError("Graph 401: consentimento ausente", 401))
    response = web.client.post("/admin/test", headers={"X-CSRF-Token": web.csrf("/admin")})
    assert response.status_code == 200 and "consentimento ausente" in response.text


def test_site_validation_uses_hostname() -> None:
    assert parse_form({"monitored_sites": "https://x.sharepoint.com/sites/A"}).monitored_sites
    for bad in ("https://evil.com/?.sharepoint.com", "https://user:pw@x.sharepoint.com/", "http://x.sharepoint.com",
                "https://x.sharepoint.com:8443/", "https://x.sharepoint.com.evil.com/"):
        with pytest.raises(TenantFormError):
            parse_form({"monitored_sites": bad})


def test_site_is_saved_as_root(web: Web) -> None:
    web.login_lab()
    home = "https://barboza.sharepoint.com/sites/Arquivo-Digital/SitePages/Home.aspx"
    _save(web, inactive_days="30",
          monitored_sites=f"{home}\nhttps://barboza.sharepoint.com/sites/Arquivo-Digital/Shared%20Documents")
    with web.database.session() as s:
        assert s.get(Tenant, web.tenant_a).monitored_sites == ["https://barboza.sharepoint.com/sites/Arquivo-Digital"]
