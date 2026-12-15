"""Configurações do cliente da instalação: somente técnicos da LAB."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core.auth import AccessDenied, Principal
from app.core.config import Settings
from app.core.db import Database
from app.core.models import AuditLog, Tenant
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import get_db, require_lab_staff
from app.modules.admin import service
from app.modules.permissions import sector_groups
from app.modules.permissions.models import SectorGroup
from app.modules.permissions.operations import GROUP_KIND_LABELS

router = APIRouter(prefix="/admin")

AUDIT_ROWS = 20
MAX_GROUP_IDS = 200  # o formulário só lista grupos do Entra; acima disso é requisição forjada
MAX_GROUP_ID_LENGTH = 64


def _current_tenant(db: Session, settings: Settings) -> Tenant:
    tenant = db.scalar(select(Tenant).where(Tenant.entra_tenant_id == settings.tenant_id))
    if tenant is None:
        raise AccessDenied("Cliente não configurado nesta instalação")
    return tenant


def _page(request: Request, db: Session, tenant: Tenant, form: dict[str, object],
          errors: list[str], status_code: int = 200) -> Response:
    settings: Settings = request.app.state.settings
    history = db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant.id)
                         .order_by(AuditLog.id.desc()).limit(AUDIT_ROWS))
    groups = db.scalars(select(SectorGroup).where(SectorGroup.tenant_id == tenant.id).order_by(SectorGroup.display_name))
    return render(request, "admin/settings.html", {
        "tenant": tenant, "form": form, "errors": errors, "history": list(history), "sector_groups": list(groups),
        "group_kinds": GROUP_KIND_LABELS,
        "config": {"tenant_id": settings.tenant_id, "client_id": settings.client_id,
                   "manager_group_id": settings.manager_group_id, "lab_staff_group_id": settings.lab_staff_group_id,
                   "redirect_uri": settings.redirect_uri},
    }, status_code=status_code)


@router.get("")
def settings_page(request: Request, _p: Principal = Depends(require_lab_staff),
                  db: Session = Depends(get_db)) -> Response:
    tenant = _current_tenant(db, request.app.state.settings)
    form = {"monitored_sites": "\n".join(tenant.monitored_sites or []), "inactive_days": tenant.inactive_days}
    return _page(request, db, tenant, form, [])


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
        return _page(request, db, tenant, data, exc.errors, status_code=422)
    return RedirectResponse("/admin", status_code=303)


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
