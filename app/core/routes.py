"""Rotas de autenticação e página inicial."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Form, Query, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import AccessDenied, OidcClient, Principal, resolve_principal
from app.core.delegated import DelegatedTokenStore
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import (
    REASON_EXPIRED,
    REASON_IDLE,
    SESSION_DELEGATED,
    SESSION_LAST_SEEN,
    SESSION_PRINCIPAL,
    clear_session,
    get_db,
    get_principal,
    require_lab_staff,
)

router = APIRouter()

SESSION_AUTH_FLOW = "auth_flow"
# Autorização extra do técnico (token delegado): fluxo e destino depois do retorno
SESSION_DELEGATED_FLOW = "delegated_flow"
SESSION_DELEGATED_NEXT = "delegated_next"
DEFAULT_DELEGATED_NEXT = "/permissions"


def safe_next(value: str | None) -> str:
    """Só caminhos relativos deste site (evita redirecionamento aberto)."""
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return DEFAULT_DELEGATED_NEXT
    return value


@router.get("/", include_in_schema=False)
def home(_principal: Principal = Depends(get_principal)) -> RedirectResponse:
    return RedirectResponse("/usage", status_code=303)


def _login_notice(reason: str | None, idle_minutes: int) -> tuple[str, str] | None:
    """Aviso da tela de entrada. Só aceita motivos conhecidos: o texto nunca vem do endereço."""
    if reason == REASON_IDLE:
        return ("info", f"Sua sessão foi encerrada após {idle_minutes} minutos sem uso. Entre novamente para continuar.")
    if reason == REASON_EXPIRED:
        return ("info", "Sua sessão expirou. Entre novamente para continuar.")
    if reason == "saiu":
        return ("ok", "Você saiu do painel.")
    return None


@router.get("/login", include_in_schema=False)
def login_page(request: Request, motivo: str | None = Query(None)) -> Response:
    """Tela de entrada: o login da Microsoft só abre quando a pessoa clica em Entrar. Motivo desconhecido é ignorado."""
    if request.session.get(SESSION_PRINCIPAL):
        return RedirectResponse("/usage", status_code=303)
    settings = request.app.state.settings
    notice = _login_notice(motivo, settings.session_idle_minutes)
    return render(request, "login.html", {"notice": notice})


@router.post("/auth/keepalive", dependencies=[Depends(verify_csrf)], include_in_schema=False)
def keepalive(_principal: Principal = Depends(get_principal)) -> Response:
    """O navegador avisa que a pessoa continua usando o painel (get_principal renova o prazo de inatividade)."""
    return Response(status_code=204)


@router.post("/auth/expire", dependencies=[Depends(verify_csrf)], include_in_schema=False)
def expire(request: Request) -> Response:
    """Encerra a sessão quando o navegador detecta a inatividade."""
    clear_session(request)
    return Response(status_code=204)


@router.get("/auth/login")
def login(request: Request) -> RedirectResponse:
    oidc: OidcClient = request.app.state.oidc
    flow = oidc.start()
    auth_uri = flow["auth_uri"]
    # Guarda só o necessário para validar o retorno (state, nonce, PKCE)
    request.session[SESSION_AUTH_FLOW] = {k: v for k, v in flow.items() if k != "auth_uri"}
    return RedirectResponse(auth_uri, status_code=303)


@router.post("/auth/delegated", dependencies=[Depends(verify_csrf)])
def delegated_start(request: Request, next: str = Form(DEFAULT_DELEGATED_NEXT, max_length=500),
                    principal: Principal = Depends(require_lab_staff)) -> RedirectResponse:
    """Login extra com a conta do técnico, pedindo as permissões delegadas das alterações."""
    oidc: OidcClient = request.app.state.oidc
    flow = oidc.start_delegated(principal.username)
    request.session[SESSION_DELEGATED_FLOW] = {k: v for k, v in flow.items() if k != "auth_uri"}
    request.session[SESSION_DELEGATED_NEXT] = safe_next(next)
    return RedirectResponse(flow["auth_uri"], status_code=303)


def _delegated_callback(request: Request, db: Session, flow: dict) -> RedirectResponse:
    principal = get_principal(request)
    if not principal.is_lab_staff:
        raise AccessDenied("Área restrita aos técnicos da LAB")
    next_url = safe_next(request.session.pop(SESSION_DELEGATED_NEXT, None))
    oidc: OidcClient = request.app.state.oidc
    token = oidc.finish_delegated(flow, dict(request.query_params))
    if token.oid != principal.oid or token.tid != principal.entra_tenant_id:
        raise AccessDenied("A conta usada na autorização é diferente da conta que entrou no painel. "
                           "Autorize com a mesma conta.")
    store: DelegatedTokenStore = request.app.state.delegated_tokens
    store.discard(request.session.get(SESSION_DELEGATED))
    request.session[SESSION_DELEGATED] = store.put(token)
    audit.record(db, principal, "auth.delegated", tenant_id=principal.tenant_id, target=principal.username)
    db.commit()
    return RedirectResponse(next_url, status_code=303)


@router.get("/auth/callback")
def callback(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    delegated_flow = request.session.get(SESSION_DELEGATED_FLOW)
    if delegated_flow and request.query_params.get("state") == delegated_flow.get("state"):
        request.session.pop(SESSION_DELEGATED_FLOW, None)
        return _delegated_callback(request, db, delegated_flow)
    flow = request.session.pop(SESSION_AUTH_FLOW, None)
    if not flow:
        return RedirectResponse("/auth/login", status_code=303)
    oidc: OidcClient = request.app.state.oidc
    try:
        claims = oidc.finish(flow, dict(request.query_params))
        principal = resolve_principal(claims, request.app.state.settings, db)
    except AccessDenied:
        clear_session(request)
        raise
    # Nova sessão a cada login (evita fixação de sessão); o token delegado anterior é descartado
    clear_session(request)
    request.session[SESSION_PRINCIPAL] = principal.to_session()
    request.session[SESSION_LAST_SEEN] = int(time.time())
    audit.record(db, principal, "auth.login", tenant_id=principal.tenant_id, target=principal.username,
                 details={"role": principal.role.value})
    db.commit()
    return RedirectResponse("/usage", status_code=303)


@router.post("/auth/logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request) -> RedirectResponse:
    clear_session(request)
    if request.app.state.settings.microsoft_signout:
        oidc: OidcClient = request.app.state.oidc
        return RedirectResponse(oidc.logout_url(), status_code=303)
    return RedirectResponse("/login?motivo=saiu", status_code=303)


@router.get("/healthz", include_in_schema=False)
def healthz() -> dict[str, str]:
    return {"status": "ok"}
