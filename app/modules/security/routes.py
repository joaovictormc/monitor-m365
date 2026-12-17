"""Tela Segurança. O cliente vem de get_tenant_context; nenhuma rota aceita tenant_id do navegador."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core import audit, jobs
from app.core.db import Database
from app.core.scheduler import JobScheduler
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import TenantContext, get_db, get_tenant_context
from app.modules.security import service
from app.modules.security.collector import JOB_SECURITY
from app.modules.security.events import OPERATION_LABELS

router = APIRouter(prefix="/security")

STATUS_URL = "/security/collect/status"
TOP_ROWS = 10  # linhas de logins antes de "ver os outros"
# Gestores: intervalo mínimo entre coletas manuais (evita throttling no ambiente do cliente)
MANUAL_COLLECTION_COOLDOWN = timedelta(minutes=15)


@router.get("")
def security_page(request: Request, ctx: TenantContext = Depends(get_tenant_context),
                  db: Session = Depends(get_db)) -> Response:
    return render(request, "security/overview.html", {
        "ctx": ctx, "data": service.page(db, ctx.tenant_id), "status_url": STATUS_URL,
        "operation_labels": OPERATION_LABELS, "min_admins": service.MIN_GLOBAL_ADMINS,
        "max_admins": service.MAX_GLOBAL_ADMINS, "status_labels": service.SERVICE_STATUS_LABELS,
        "impact_labels": service.IMPACT_LABELS, "top_rows": TOP_ROWS,
    })


@router.post("/collect", dependencies=[Depends(verify_csrf)])
async def collect_now(request: Request, ctx: TenantContext = Depends(get_tenant_context)) -> Response:
    scheduler: JobScheduler = request.app.state.scheduler
    database: Database = request.app.state.database
    if not ctx.principal.is_lab_staff and await run_in_threadpool(_in_cooldown, database, ctx.tenant_id):
        job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
        return render(request, "usage/_collect_status.html", {"job": job, "running": False, "started": False,
                                                              "cooldown": True, "status_url": STATUS_URL})
    started = scheduler.collect_now(ctx.tenant_id, ctx.principal.username, kind="security")
    if started:
        await run_in_threadpool(_audit, database, ctx, "security.collect_manual")
    job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
    return render(request, "usage/_collect_status.html",
                  {"job": job, "running": True, "started": started, "status_url": STATUS_URL})


@router.get("/collect/status")
def collect_status(request: Request, ctx: TenantContext = Depends(get_tenant_context),
                   db: Session = Depends(get_db)) -> Response:
    running = request.app.state.security_collector.is_running(ctx.tenant_id)
    return render(request, "usage/_collect_status.html", {"job": service.latest_job(db, ctx.tenant_id),
                                                          "running": running, "started": False,
                                                          "status_url": STATUS_URL})


def _latest_job(database: Database, tenant_id: int):  # type: ignore[no-untyped-def]
    with database.session() as db:
        return service.latest_job(db, tenant_id)


def _in_cooldown(database: Database, tenant_id: int) -> bool:
    with database.session() as db:
        return jobs.in_manual_cooldown(db, tenant_id, JOB_SECURITY, MANUAL_COLLECTION_COOLDOWN)


def _audit(database: Database, ctx: TenantContext, action: str) -> None:
    with database.session() as db:
        audit.record(db, ctx.principal, action, tenant_id=ctx.tenant_id, details={})
        db.commit()
