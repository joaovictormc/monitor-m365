"""Telas do módulo 1 (uso do plano).

O cliente de cada consulta vem de get_tenant_context (cliente da instalação + sessão autenticada).
Nenhuma rota aceita tenant_id do navegador.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.modules.health import summary as environment
from app.core import audit
from app.core.auth import Principal
from app.core.db import Database
from app.core.exports import XLSX_MEDIA_TYPE, Report, xlsx_filename
from app.core.scheduler import JobScheduler
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import TenantContext, get_db, get_tenant_context
from app.modules.usage import service
from app.modules.usage.reports import SERVICES

router = APIRouter()

SERVICE_LABELS = {"email": "E-mail", "onedrive": "OneDrive", "sharepoint": "SharePoint", "teams": "Teams"}
CONCEALED_WARNING = ("Nomes ocultos nos relatórios. Desmarque a opção em Admin Center > Configurações > "
                     "Configurações da organização > Serviços > Relatórios")
StatusFilter = Literal["", "Ativo", "Só recebe", "Inativo"]
# Gestores: intervalo mínimo entre coletas manuais (evita throttling no ambiente do cliente)
MANUAL_COLLECTION_COOLDOWN = timedelta(minutes=15)


# ---------- Telas do cliente ----------

@router.get("/usage")
def overview(request: Request, ctx: TenantContext = Depends(get_tenant_context),
             db: Session = Depends(get_db)) -> Response:
    data = service.overview(db, ctx.tenant_id, ctx.inactive_days)
    env = environment.summary(db, ctx.tenant_id)
    return render(request, "usage/overview.html", _base(ctx) | {
        "data": data, "env": env, "ai_enabled": request.app.state.advisor.configured})


@router.post("/usage/collect", dependencies=[Depends(verify_csrf)])
async def collect_now(request: Request, ctx: TenantContext = Depends(get_tenant_context)) -> Response:
    scheduler: JobScheduler = request.app.state.scheduler
    database: Database = request.app.state.database
    if not ctx.principal.is_lab_staff and await run_in_threadpool(_in_cooldown, database, ctx.tenant_id):
        job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
        return render(request, "usage/_collect_status.html",
                      {"job": job, "running": False, "started": False, "cooldown": True})
    started = scheduler.collect_now(ctx.tenant_id, ctx.principal.username)
    if started:
        await run_in_threadpool(_audit, database, ctx.principal, "usage.collect_manual", ctx.tenant_id, {})
    job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
    return render(request, "usage/_collect_status.html", {"job": job, "running": True, "started": started})


@router.get("/usage/collect/status")
def collect_status(request: Request, ctx: TenantContext = Depends(get_tenant_context),
                   db: Session = Depends(get_db)) -> Response:
    running = request.app.state.collector.is_running(ctx.tenant_id)
    return render(request, "usage/_collect_status.html",
                  {"job": service.latest_job(db, ctx.tenant_id), "running": running, "started": False})


@router.get("/usage/users")
def users(
    request: Request,
    department: str = Query("", max_length=200),
    status: StatusFilter = Query(""),
    sort: str = Query("name", max_length=30),
    order: Literal["asc", "desc"] = Query("asc"),
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> Response:
    rows, report_date = service.user_rows(db, ctx.tenant_id, ctx.inactive_days)
    shown = service.filter_and_sort(rows, department=department or None, status=status or None,
                                    sort=sort, descending=order == "desc")
    context = _base(ctx) | {
        "rows": shown, "total": len(rows), "report_date": report_date, "departments": service.departments(rows),
        "filters": {"department": department, "status": status, "sort": sort, "order": order},
    }
    template = "usage/_users_table.html" if request.headers.get("HX-Request") else "usage/users.html"
    return render(request, template, context)


@router.get("/usage/users.xlsx")
def users_xlsx(
    department: str = Query("", max_length=200),
    status: StatusFilter = Query(""),
    sort: str = Query("name", max_length=30),
    order: Literal["asc", "desc"] = Query("asc"),
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> Response:
    rows, _ = service.user_rows(db, ctx.tenant_id, ctx.inactive_days)
    shown = service.filter_and_sort(rows, department=department or None, status=status or None,
                                    sort=sort, descending=order == "desc")
    report = Report("Usuários", ctx.name, [("Setor", department), ("Situação", status)], ctx.principal.name)
    filename = xlsx_filename("usuarios", f"{datetime.now():%Y%m%d}")
    return Response(service.export_xlsx(shown, report), media_type=XLSX_MEDIA_TYPE,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/usage/users/{user_id}")
def user_detail(request: Request, user_id: int, ctx: TenantContext = Depends(get_tenant_context),
                db: Session = Depends(get_db)) -> Response:
    found = service.user_history(db, ctx.tenant_id, user_id)
    if found is None:
        # Mesmo 404 para "não existe" e "é de outro cliente": não revela dados alheios
        raise HTTPException(status_code=404, detail="Usuário não encontrado")
    user, history = found
    return render(request, "usage/user_detail.html", _base(ctx) | {"user": user, "history": history})


# ---------- auxiliares ----------

def _base(ctx: TenantContext) -> dict[str, object]:
    return {"ctx": ctx, "services": SERVICES, "service_labels": SERVICE_LABELS,
            "concealed_warning": CONCEALED_WARNING if ctx.names_concealed else None}


def _latest_job(database: Database, tenant_id: int):  # type: ignore[no-untyped-def]
    with database.session() as db:
        return service.latest_job(db, tenant_id)


def _in_cooldown(database: Database, tenant_id: int) -> bool:
    with database.session() as db:
        job = service.latest_manual_job(db, tenant_id)
    if job is None:
        return False
    started = job.started_at if job.started_at.tzinfo else job.started_at.replace(tzinfo=UTC)
    return datetime.now(UTC) - started < MANUAL_COLLECTION_COOLDOWN


def _audit(database: Database, principal: Principal, action: str, tenant_id: int | None, details: dict) -> None:
    with database.session() as db:
        audit.record(db, principal, action, tenant_id=tenant_id, details=details)
        db.commit()
