"""Configurações do cliente da instalação: somente técnicos da LAB."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core import audit, jobs
from app.core.auth import AccessDenied, Principal
from app.core.config import Settings
from app.core.db import Database
from app.core.models import AuditLog, JobRun, Tenant
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import get_db, require_lab_staff
from app.modules.admin import service
from app.modules.health.notify import JOB_ALERTS_EMAIL
from app.modules.permissions import sector_groups
from app.modules.permissions.models import SectorGroup
from app.modules.permissions.operations import GROUP_KIND_LABELS

router = APIRouter(prefix="/admin")

AUDIT_ROWS = 20
MAX_GROUP_IDS = 200  # o formulário só lista grupos do Entra; acima disso é requisição forjada
MAX_GROUP_ID_LENGTH = 64
DIGEST_COOLDOWN = timedelta(minutes=5)  # evita disparos repetidos do "Enviar resumo agora"
_digest_lock = asyncio.Lock()  # um envio manual por vez (instalação de um cliente só)


def _current_tenant(db: Session, settings: Settings) -> Tenant:
    tenant = db.scalar(select(Tenant).where(Tenant.entra_tenant_id == settings.tenant_id))
    if tenant is None:
        raise AccessDenied("Cliente não configurado nesta instalação")
    return tenant


def _page(request: Request, db: Session, tenant: Tenant, form: dict[str, object],
          errors: list[str], status_code: int = 200, alert_errors: list[str] | None = None) -> Response:
    settings: Settings = request.app.state.settings
    history = db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant.id)
                         .order_by(AuditLog.id.desc()).limit(AUDIT_ROWS))
    groups = db.scalars(select(SectorGroup).where(SectorGroup.tenant_id == tenant.id).order_by(SectorGroup.display_name))
    return render(request, "admin/settings.html", {
        "tenant": tenant, "form": form, "errors": errors, "history": list(history), "sector_groups": list(groups),
        "group_kinds": GROUP_KIND_LABELS, "alert_errors": alert_errors or [],
        "smtp_configured": settings.smtp_configured,
        "digest_schedule": _digest_schedule(settings),
        "last_email": jobs.latest_job(db, tenant.id, JOB_ALERTS_EMAIL),
        "config": {"tenant_id": settings.tenant_id, "client_id": settings.client_id,
                   "manager_group_id": settings.manager_group_id, "lab_staff_group_id": settings.lab_staff_group_id,
                   "redirect_uri": settings.redirect_uri},
    }, status_code=status_code)


WEEKDAYS = {"mon": "segunda-feira", "tue": "terça-feira", "wed": "quarta-feira", "thu": "quinta-feira",
            "fri": "sexta-feira", "sat": "sábado", "sun": "domingo"}


def _digest_schedule(settings: Settings) -> str:
    day = WEEKDAYS.get(settings.alerts_digest_weekday, settings.alerts_digest_weekday)
    return f"toda {day}, às {settings.alerts_digest_hour:02d}:00"


def _form(tenant: Tenant) -> dict[str, object]:
    return {"monitored_sites": "\n".join(tenant.monitored_sites or []), "inactive_days": tenant.inactive_days,
            "alerts_enabled": tenant.alerts_enabled,
            "alert_emails_lab": "\n".join(tenant.alert_emails_lab or []),
            "alert_emails_client": "\n".join(tenant.alert_emails_client or [])}


@router.get("")
def settings_page(request: Request, _p: Principal = Depends(require_lab_staff),
                  db: Session = Depends(get_db)) -> Response:
    tenant = _current_tenant(db, request.app.state.settings)
    return _page(request, db, tenant, _form(tenant), [])


@router.post("", dependencies=[Depends(verify_csrf)])
def save_settings(
    request: Request,
    monitored_sites: str = Form(""),
    inactive_days: str = Form("30"),
    principal: Principal = Depends(require_lab_staff),
    db: Session = Depends(get_db),
) -> Response:
    tenant = _current_tenant(db, request.app.state.settings)
    data = {"monitored_sites": monitored_sites, "inactive_days": inactive_days}
    try:
        service.update_settings(db, principal, tenant, service.parse_form(data))
    except service.TenantFormError as exc:
        db.rollback()
        return _page(request, db, tenant, {**_form(tenant), **data}, exc.errors, status_code=422)
    return RedirectResponse("/admin", status_code=303)


@router.post("/alerts", dependencies=[Depends(verify_csrf)])
def save_alerts(
    request: Request,
    alerts_enabled: str = Form(""),
    alert_emails_lab: str = Form("", max_length=10_000),
    alert_emails_client: str = Form("", max_length=10_000),
    principal: Principal = Depends(require_lab_staff),
    db: Session = Depends(get_db),
) -> Response:
    tenant = _current_tenant(db, request.app.state.settings)
    data = {"alerts_enabled": alerts_enabled, "alert_emails_lab": alert_emails_lab,
            "alert_emails_client": alert_emails_client}
    try:
        service.update_alert_settings(db, principal, tenant, service.parse_alert_form(data))
    except service.TenantFormError as exc:
        db.rollback()
        form = {**_form(tenant), **data, "alerts_enabled": alerts_enabled == "on"}
        return _page(request, db, tenant, form, [], status_code=422, alert_errors=exc.errors)
    return RedirectResponse("/admin", status_code=303)


@router.post("/alerts/send", dependencies=[Depends(verify_csrf)])
async def send_digest_now(request: Request, principal: Principal = Depends(require_lab_staff)) -> Response:
    settings: Settings = request.app.state.settings
    database: Database = request.app.state.database
    if _digest_lock.locked():
        return render(request, "admin/_alerts_result.html",
                      {"ok": False, "message": "Já há um envio em andamento. Aguarde."})
    async with _digest_lock:
        tenant_id, cooling = await run_in_threadpool(_digest_guard, database, settings)
        if cooling:
            return render(request, "admin/_alerts_result.html", {
                "ok": False, "message": "Um resumo foi enviado há menos de 5 minutos. Aguarde e tente de novo."})
        outcome = await request.app.state.notifier.send_digest(tenant_id, trigger="manual",
                                                               triggered_by=principal.username)
    await run_in_threadpool(_audit_send, database, principal, tenant_id, outcome.status, outcome.message)
    messages = {"success": f"Resumo enviado para {outcome.recipients} destinatário(s), com {outcome.alerts} alerta(s).",
                "skipped": f"Não enviado: {outcome.message}.", "error": f"Falha no envio: {outcome.message}"}
    return render(request, "admin/_alerts_result.html",
                  {"ok": outcome.status == "success", "message": messages.get(outcome.status, outcome.message)})


def _digest_guard(database: Database, settings: Settings) -> tuple[int, bool]:
    with database.session() as db:
        tenant = _current_tenant(db, settings)
        last = db.scalars(select(JobRun).where(
            JobRun.tenant_id == tenant.id, JobRun.job == JOB_ALERTS_EMAIL, JobRun.trigger == "manual",
            JobRun.status == "success").order_by(JobRun.id.desc()).limit(1)).first()
        if last is None:
            return tenant.id, False
        started = last.started_at if last.started_at.tzinfo else last.started_at.replace(tzinfo=UTC)
        return tenant.id, datetime.now(UTC) - started < DIGEST_COOLDOWN


def _audit_send(database: Database, principal: Principal, tenant_id: int, status: str, message: str) -> None:
    with database.session() as db:
        audit.record(db, principal, "health.digest_manual", tenant_id=tenant_id, target="resumo de alertas",
                     details={"status": status, "mensagem": message})
        db.commit()


@router.post("/test", dependencies=[Depends(verify_csrf)])
async def test_connection(request: Request, principal: Principal = Depends(require_lab_staff)) -> Response:
    settings: Settings = request.app.state.settings
    factory = request.app.state.graph_factory
    factory.forget(settings.tenant_id)  # força token novo (permissões recém-consentidas)
    result = await service.run_connection_test(factory, settings.tenant_id)
    tenant = await run_in_threadpool(_save_test, request.app.state.database, settings, principal, result)
    return render(request, "admin/_connection_result.html", {"tenant": tenant, "result": result})


def _save_test(database: Database, settings: Settings, principal: Principal,
               result: service.ConnectionTestResult) -> Tenant:
    with database.session() as db:
        tenant = _current_tenant(db, settings)
        service.save_connection_test(db, principal, tenant, result)
        return tenant


@router.get("/groups")
async def sector_groups_form(request: Request, _p: Principal = Depends(require_lab_staff)) -> Response:
    """Lista viva dos grupos do Entra, com os grupos de setor já marcados."""
    settings: Settings = request.app.state.settings
    try:
        live = await sector_groups.fetch_groups(request.app.state.graph_factory, settings.tenant_id)
    except sector_groups.SectorGroupsUnavailable as exc:
        return render(request, "admin/_sector_groups.html", {"error": str(exc)})
    chosen = await run_in_threadpool(_chosen, request.app.state.database, settings)
    return render(request, "admin/_sector_groups.html",
                  {"groups": live, "chosen": chosen, "group_kinds": GROUP_KIND_LABELS,
                   "max_groups": sector_groups.MAX_SECTOR_GROUPS})


@router.post("/groups", dependencies=[Depends(verify_csrf)])
async def save_sector_groups(request: Request, group_ids: Annotated[list[str], Form()] = [],  # noqa: B006
                             principal: Principal = Depends(require_lab_staff)) -> Response:
    settings: Settings = request.app.state.settings
    try:
        live = await sector_groups.fetch_groups(request.app.state.graph_factory, settings.tenant_id)
    except sector_groups.SectorGroupsUnavailable as exc:
        return render(request, "admin/_sector_groups.html", {"error": str(exc)}, status_code=503)
    if len(group_ids) > MAX_GROUP_IDS or any(len(gid) > MAX_GROUP_ID_LENGTH for gid in group_ids):
        return render(request, "admin/_sector_groups.html", {"error": "Seleção inválida."}, status_code=422)
    try:
        await run_in_threadpool(_save_groups, request.app.state.database, settings, principal, group_ids, live)
    except sector_groups.SectorGroupsError as exc:
        return render(request, "admin/_sector_groups.html", {"error": str(exc)}, status_code=422)
    response = Response(status_code=204)
    response.headers["HX-Redirect"] = "/admin"
    return response


def _chosen(database: Database, settings: Settings) -> set[str]:
    with database.session() as db:
        return sector_groups.selected_ids(db, _current_tenant(db, settings).id)


def _save_groups(database: Database, settings: Settings, principal: Principal, group_ids: list[str],
                 live: list) -> None:  # type: ignore[type-arg]
    with database.session() as db:
        tenant = _current_tenant(db, settings)
        sector_groups.save_sector_groups(db, principal, tenant.id, group_ids, live)
        db.commit()
