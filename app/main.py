"""Criação da aplicação FastAPI (create_app) com dependências injetáveis para testes."""

from __future__ import annotations

import logging
import mimetypes
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import Response

from app.core.auth import AccessDenied, OidcClient
from app.core.certificates import load_certificate
from app.core.config import Settings, get_settings
from app.core.db import Database
from app.core.delegated import DelegatedTokenStore
from app.core.delegated_graph import DelegatedGraphFactory
from app.core.graph_client import TenantGraphFactory
from app.core.mailer import Mailer, SmtpMailer
from app.core.routes import router as core_router
from app.core.scheduler import JobScheduler
from app.core.templating import APP_DIR, build_templates, render
from app.core.tenancy import NotAuthenticated, ensure_tenant
from app.modules.admin.routes import router as admin_router
from app.modules.audit.collector import AuditCollector
from app.modules.audit.routes import router as audit_router
from app.modules.health.collector import HealthCollector
from app.core.ai_advisor import AiAdvisor, AiBackend
from app.modules.advisor.routes import router as advisor_router
from app.modules.health.notify import AlertNotifier
from app.modules.health.routes import router as health_router
from app.modules.security.collector import SecurityCollector
from app.modules.security.routes import router as security_router
from app.modules.permissions.actions import router as permissions_actions_router
from app.modules.permissions.collector import PermissionsCollector
from app.modules.permissions.folders import router as permissions_folders_router
from app.modules.permissions.routes import router as permissions_router
from app.modules.usage.collector import GraphFactory, UsageCollector
from app.modules.usage.routes import router as usage_router

# A fonte da identidade visual é .woff2; nem todo sistema registra esse tipo (o Windows não registra)
mimetypes.add_type("font/woff2", ".woff2")

logger = logging.getLogger(__name__)

# form-action também vale para o redirecionamento depois do envio do formulário: "Sair" e "Autorizar com minha
# conta" são POSTs que redirecionam para o login da Microsoft, que por isso precisa estar liberado.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://login.microsoftonline.com; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
# Só vale em HTTPS (COOKIE_SECURE=true, o padrão de produção); em desenvolvimento por http não é enviado.
HSTS_HEADER = ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")


def create_app(
    settings: Settings | None = None,
    *,
    database: Database | None = None,
    graph_factory: GraphFactory | None = None,
    oidc: OidcClient | None = None,
    delegated_graph: DelegatedGraphFactory | None = None,
    mailer: Mailer | None = None,
    ai_backend: AiBackend | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    database = database or Database(settings.database_url)

    if graph_factory is None or oidc is None:
        certificate = load_certificate(settings)
        graph_factory = graph_factory or TenantGraphFactory(settings.client_id, certificate)
        oidc = oidc or OidcClient(settings, certificate)

    collector = UsageCollector(database, graph_factory)
    audit_collector = AuditCollector(database, graph_factory,
                                     first_window=timedelta(days=settings.audit_first_window_days))
    permissions_collector = PermissionsCollector(database, graph_factory,
                                                 first_window=timedelta(days=settings.audit_first_window_days))
    advisor = AiAdvisor(settings, ai_backend)
    notifier = AlertNotifier(settings, database, mailer or SmtpMailer(settings), advisor)
    health_collector = HealthCollector(database, graph_factory, notifier)
    security_collector = SecurityCollector(database, graph_factory)
    scheduler = JobScheduler(settings, collector, audit_collector, permissions_collector, health_collector,
                             digest_sender=notifier, security_collector=security_collector)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # Sincroniza o cliente desta instalação com o .env (as migrações já rodaram no entrypoint)
        ensure_tenant(database, settings)
        if settings.scheduler_enabled:
            scheduler.start()
        yield
        scheduler.shutdown()
        database.engine.dispose()

    app = FastAPI(title=f"Monitor M365 - {settings.tenant_name}", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.database = database
    app.state.graph_factory = graph_factory
    app.state.oidc = oidc
    # Alterações do módulo 3: token delegado do técnico (só em memória) e Graph em nome dele
    app.state.delegated_tokens = DelegatedTokenStore()
    app.state.delegated_graph = delegated_graph or DelegatedGraphFactory()
    app.state.collector = collector
    app.state.audit_collector = audit_collector
    app.state.permissions_collector = permissions_collector
    app.state.health_collector = health_collector
    app.state.security_collector = security_collector
    app.state.notifier = notifier
    app.state.advisor = advisor
    app.state.scheduler = scheduler
    app.state.templates = build_templates(settings.timezone)

    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.session_secret,
        session_cookie="m365_session",
        max_age=settings.session_max_age_seconds,
        same_site="lax",
        https_only=settings.cookie_secure,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response: Response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if settings.cookie_secure:
            response.headers.setdefault(*HSTS_HEADER)
        return response

    _register_error_handlers(app)
    app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
    app.include_router(core_router)
    app.include_router(usage_router)
    app.include_router(admin_router)
    app.include_router(audit_router)
    app.include_router(permissions_router)
    app.include_router(permissions_actions_router)
    app.include_router(permissions_folders_router)
    app.include_router(health_router)
    app.include_router(advisor_router)
    app.include_router(security_router)
    return app


def _register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(NotAuthenticated)
    async def _not_authenticated(request: Request, exc: NotAuthenticated) -> Response:
        target = f"/login?motivo={exc.reason}" if exc.reason else "/login"
        if request.headers.get("HX-Request") or request.headers.get("X-Requested-With") == "fetch":
            return Response(status_code=401, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)

    @app.exception_handler(AccessDenied)
    async def _denied(request: Request, exc: AccessDenied) -> Response:
        logger.info("Acesso negado em %s: %s", request.url.path, exc.reason)
        return render(request, "error.html", {"title": "Acesso negado", "message": exc.reason}, status_code=403)

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException) -> Response:
        return render(request, "error.html", {"title": f"Erro {exc.status_code}", "message": exc.detail},
                      status_code=exc.status_code)


def app_factory() -> FastAPI:
    """Ponto de entrada do uvicorn: `uvicorn app.main:app_factory --factory`."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return create_app()
