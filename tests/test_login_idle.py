"""Tela de entrada, inatividade da sessão e título das páginas."""

from __future__ import annotations

import re

import pytest

import app.core.tenancy as tenancy
from app.core.config import Settings
from tests.conftest import Web


def _advance(monkeypatch: pytest.MonkeyPatch, seconds: float) -> None:
    real_time = tenancy.time.time
    monkeypatch.setattr(tenancy.time, "time", lambda: real_time() + seconds)


# ---------- tela de entrada ----------

def test_login_page_is_shown_and_does_not_open_microsoft(web: Web) -> None:
    response = web.client.get("/login", follow_redirects=False)
    assert response.status_code == 200
    assert 'href="/auth/login"' in response.text and "Entrar com Microsoft" in response.text
    assert "login.microsoftonline.com" not in response.text
    assert "Barboza Contabilidade" in response.text


def test_unauthenticated_visit_lands_on_login_page_not_microsoft(web: Web) -> None:
    response = web.client.get("/", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/login"


def test_login_page_notices_use_only_known_reasons(web: Web) -> None:
    assert "30 minutos sem uso" in web.client.get("/login?motivo=inatividade").text
    assert "sessão expirou" in web.client.get("/login?motivo=expirada").text
    assert "Você saiu" in web.client.get("/login?motivo=saiu").text
    injected = web.client.get("/login?motivo=<script>alert(1)</script>").text
    assert "<script>alert" not in injected and "login-notice" not in injected


def test_login_page_redirects_when_already_signed_in(web: Web) -> None:
    web.login_manager_a()
    response = web.client.get("/login", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/usage"


# ---------- inatividade ----------

def test_session_ends_after_idle_time(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    web.login_manager_a()
    assert web.client.get("/usage").status_code == 200
    _advance(monkeypatch, 30 * 60 + 61)
    response = web.client.get("/usage", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/login?motivo=inatividade"
    # a sessão foi descartada: nem voltando no tempo ela volta
    monkeypatch.undo()
    assert web.client.get("/usage", follow_redirects=False).headers["location"] == "/login"


def test_use_renews_the_idle_deadline(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    web.login_manager_a()
    real_time = tenancy.time.time
    for minutes in (20, 40, 60, 80):   # cada uso vem antes dos 30 minutos do anterior
        monkeypatch.setattr(tenancy.time, "time", lambda m=minutes: real_time() + m * 60)
        assert web.client.get("/usage", follow_redirects=False).status_code == 200, minutes


def test_background_polling_does_not_renew_the_session(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    web.login_manager_a()   # o login já conta como uso
    real_time = tenancy.time.time
    monkeypatch.setattr(tenancy.time, "time", lambda: real_time() + 20 * 60)
    assert web.client.get("/usage", headers={"X-Background": "1"}).status_code == 200
    monkeypatch.setattr(tenancy.time, "time", lambda: real_time() + 40 * 60)   # 40 min desde o último uso real
    response = web.client.get("/usage", follow_redirects=False)
    assert response.headers["location"] == "/login?motivo=inatividade"


def test_idle_expiry_in_htmx_request_redirects_with_reason(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    web.login_manager_a()
    _advance(monkeypatch, 31 * 60 + 5)
    response = web.client.get("/usage", headers={"HX-Request": "true"}, follow_redirects=False)
    assert response.status_code == 401 and response.headers["HX-Redirect"] == "/login?motivo=inatividade"


def test_idle_timeout_can_be_disabled(web: Web, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    web.client.app.state.settings = settings.model_copy(update={"session_idle_minutes": 0})
    web.login_manager_a()
    _advance(monkeypatch, 4 * 3600)
    assert web.client.get("/usage", follow_redirects=False).status_code == 200


def test_session_without_last_seen_is_not_dropped(web: Web) -> None:
    """Sessão criada antes desta função: conta o prazo a partir do primeiro uso, sem derrubar quem já estava logado."""
    web.login_manager_a()
    assert web.client.get("/usage").status_code == 200


# ---------- keepalive e expire (usados pelo navegador) ----------

def test_keepalive_requires_csrf_and_session(web: Web) -> None:
    anonymous = web.client.post("/auth/keepalive", headers={"X-Requested-With": "fetch"})
    assert anonymous.status_code in (401, 403)
    web.login_manager_a()
    assert web.client.post("/auth/keepalive").status_code == 403
    token = web.csrf()
    assert web.client.post("/auth/keepalive", headers={"X-CSRF-Token": token}).status_code == 204


def test_keepalive_renews_the_deadline(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    web.login_manager_a()
    token = web.csrf()
    real_time = tenancy.time.time
    monkeypatch.setattr(tenancy.time, "time", lambda: real_time() + 25 * 60)
    assert web.client.post("/auth/keepalive", headers={"X-CSRF-Token": token}).status_code == 204
    monkeypatch.setattr(tenancy.time, "time", lambda: real_time() + 50 * 60)   # 25 min depois do aviso
    assert web.client.get("/usage", follow_redirects=False).status_code == 200


def test_keepalive_after_expiry_tells_the_browser_to_leave(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    web.login_manager_a()
    token = web.csrf()
    _advance(monkeypatch, 40 * 60)
    response = web.client.post("/auth/keepalive", headers={"X-CSRF-Token": token, "X-Requested-With": "fetch"})
    assert response.status_code == 401 and response.headers["HX-Redirect"] == "/login?motivo=inatividade"


def test_expire_ends_the_session(web: Web) -> None:
    web.login_manager_a()
    token = web.csrf()
    assert web.client.post("/auth/expire", headers={"X-CSRF-Token": token}).status_code == 204
    assert web.client.get("/usage", follow_redirects=False).headers["location"] == "/login"


def test_pages_load_the_idle_script_only_when_signed_in(web: Web) -> None:
    assert "idle.js" not in web.client.get("/login").text
    web.login_manager_a()
    html = web.client.get("/usage").text
    assert '<script src="/static/idle.js" defer></script>' in html and 'data-idle-seconds="1800"' in html
    assert web.client.get("/static/idle.js").status_code == 200


# ---------- título da página ----------

def _title(html: str) -> str:
    match = re.search(r"<title>(.*?)</title>", html, re.S)
    assert match
    return match.group(1)


@pytest.mark.parametrize("path, expected", [
    ("/usage", "Monitor M365 - Barboza Contabilidade"),
    ("/usage/users", "Usuários · Monitor M365 - Barboza Contabilidade"),
    ("/audit", "Arquivos · Monitor M365 - Barboza Contabilidade"),
    ("/health", "Saúde do ambiente · Monitor M365 - Barboza Contabilidade"),
])
def test_page_title_names_service_and_client_once(web: Web, path: str, expected: str) -> None:
    web.login_manager_a()
    title = _title(web.client.get(path).text)
    assert title == expected
    assert title.count("Barboza Contabilidade") == 1


def test_login_title(web: Web) -> None:
    assert _title(web.client.get("/login").text) == "Entrar · Monitor M365 - Barboza Contabilidade"
