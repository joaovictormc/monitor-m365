"""Envoltório do msal: parâmetros do fluxo, credencial por certificado e erros do Entra."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.core.auth import AccessDenied, OidcClient
from app.core.certificates import parse_certificate
from app.core.config import Settings
from tests.fakes import make_self_signed_pem


class FakeMsalApp:
    def __init__(self, result: dict) -> None:
        self.result = result
        self.started_with: dict = {}

    def initiate_auth_code_flow(self, **kwargs: object) -> dict:
        self.started_with = kwargs
        return {"auth_uri": "https://login/x", "state": "s"}

    def acquire_token_by_auth_code_flow(self, flow: dict, params: dict) -> dict:
        return self.result


def test_start_uses_redirect_uri_and_no_graph_scopes(settings: Settings) -> None:
    app = FakeMsalApp({})
    OidcClient(settings, None, app=app).start()  # type: ignore[arg-type]
    assert app.started_with["redirect_uri"] == "http://testserver/auth/callback"
    assert app.started_with["scopes"] == []


def _claims(settings: Settings, **overrides: str) -> dict:
    tid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    return {"tid": tid, "iss": f"https://login.microsoftonline.com/{tid}/v2.0", "aud": settings.client_id,
            **overrides}


def test_finish_returns_claims_or_raises(settings: Settings) -> None:
    claims = _claims(settings)
    ok = OidcClient(settings, None, app=FakeMsalApp({"id_token_claims": claims}))  # type: ignore[arg-type]
    assert ok.finish({}, {}) == claims
    denied = OidcClient(settings, None, app=FakeMsalApp(  # type: ignore[arg-type]
        {"error": "invalid_grant", "error_description": "<b>texto forjado</b>"}))
    with pytest.raises(AccessDenied) as info:
        denied.finish({}, {})
    assert "forjado" not in info.value.reason  # descrição vinda da URL não é exibida
    with pytest.raises(AccessDenied):
        OidcClient(settings, None, app=FakeMsalApp({})).finish({}, {})  # type: ignore[arg-type]


class FakeDiscoveryHttp:
    """Responde a descoberta OIDC do msal sem rede (nenhum teste chama a Microsoft)."""

    def __init__(self, tenant_id: str) -> None:
        self.tenant_id = tenant_id
        self.urls: list[str] = []

    def get(self, url: str, **_kwargs: object) -> SimpleNamespace:
        self.urls.append(url)
        base = f"https://login.microsoftonline.com/{self.tenant_id}"
        doc = {"authorization_endpoint": f"{base}/oauth2/v2.0/authorize", "token_endpoint": f"{base}/oauth2/v2.0/token",
               "issuer": f"{base}/v2.0", "end_session_endpoint": f"{base}/oauth2/v2.0/logout"}
        return SimpleNamespace(status_code=200, text=json.dumps(doc), headers={})

    def post(self, *_args: object, **_kwargs: object) -> SimpleNamespace:
        raise AssertionError("o teste não deveria trocar tokens")


def test_real_msal_app_accepts_certificate(settings: Settings) -> None:
    pem, _ = make_self_signed_pem()
    http = FakeDiscoveryHttp(settings.tenant_id)
    client = OidcClient(settings, parse_certificate(pem), http_client=http)
    assert http.urls == []  # nada de rede na criação: o msal só nasce no primeiro login
    flow = client.start()
    assert any(settings.tenant_id in url for url in http.urls)
    assert flow["auth_uri"].startswith(f"https://login.microsoftonline.com/{settings.tenant_id}/")
    assert "code_challenge" in flow["auth_uri"]  # PKCE
    assert client.logout_url().startswith(f"https://login.microsoftonline.com/{settings.tenant_id}/oauth2/v2.0/logout")
    assert client.logout_url().endswith("post_logout_redirect_uri=http%3A%2F%2Ftestserver%2Flogin%3Fmotivo%3Dsaiu")
    with pytest.raises(ValueError):
        OidcClient(settings, None)


@pytest.mark.parametrize("override", [
    {"iss": "https://login.microsoftonline.com/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/v2.0"},
    {"iss": "https://sts.windows.net/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/"},
    {"aud": "outro-app"},
])
def test_finish_rejects_wrong_issuer_or_audience(settings: Settings, override: dict) -> None:
    client = OidcClient(settings, None, app=FakeMsalApp({"id_token_claims": _claims(settings, **override)}))  # type: ignore[arg-type]
    with pytest.raises(AccessDenied):
        client.finish({}, {})
