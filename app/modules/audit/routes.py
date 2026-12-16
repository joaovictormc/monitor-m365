"""Telas do módulo 2 (auditoria de arquivos).

O cliente de cada consulta vem de get_tenant_context; nenhuma rota aceita tenant_id do navegador.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import date, datetime
from typing import Literal
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core import audit as audit_trail
from app.core import jobs
from app.core.config import Settings
from app.core.db import Database
from app.core.exports import XLSX_MEDIA_TYPE, Report, xlsx_filename
from app.core.scheduler import JobScheduler
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import TenantContext, get_db, get_tenant_context
from app.modules.audit import service
from app.modules.audit.collector import JOB_AUDIT, MISSING_PERMISSION
from app.modules.usage.routes import MANUAL_COLLECTION_COOLDOWN

MIN_DATE = date(2000, 1, 1)
MAX_DATE = date(2100, 12, 31)  # evita estouro ao somar 1 dia ao fim do período

router = APIRouter(prefix="/audit")

ActionFilter = Literal["", "abriu", "baixou", "editou", "enviou", "excluiu", "moveu", "copiou", "criou"]
STATUS_URL = "/audit/collect/status"


class EventQuery:
    """Filtros da tela (validados) convertidos em service.EventFilters."""

    def __init__(
        self,
        request: Request,
        start: date | None = Query(None, ge=MIN_DATE, le=MAX_DATE),
        end: date | None = Query(None, ge=MIN_DATE, le=MAX_DATE),
        user: str = Query("", max_length=320),
        action: ActionFilter = Query(""),
        library: str = Query("", max_length=300),
        company: str = Query("", max_length=300),
        year: str = Query("", max_length=4),
        q: str = Query("", max_length=200),
        page: int = Query(1, ge=1, le=10_000),
    ) -> None:
        settings: Settings = request.app.state.settings
        default_start, default_end = service.default_period(datetime.now(ZoneInfo(settings.timezone)).date())
        start, end = start or default_start, end or default_end
        if start > end:
            start, end = end, start
        self.filters = service.EventFilters(start, end, user.strip(), action, library, company, year, q.strip())
        self.page = page
        self.tz = settings.timezone

    def query_string(self, **overrides: object) -> str:
        values = {k: (v.isoformat() if isinstance(v, date) else v) for k, v in asdict(self.filters).items()}
        values.update(overrides)
        return urlencode({k: v for k, v in values.items() if v not in ("", None)})


@router.get("")
def events(request: Request, eq: EventQuery = Depends(), ctx: TenantContext = Depends(get_tenant_context),
           db: Session = Depends(get_db)) -> Response:
    rows, total = service.query_events(db, ctx.tenant_id, eq.filters, eq.tz, eq.page)
    pages = max((total + service.PAGE_SIZE - 1) // service.PAGE_SIZE, 1)
    context = {
        "ctx": ctx, "rows": rows, "total": total, "page": eq.page, "pages": pages, "filters": eq.filters,
        "qs": eq.query_string(), "prev_qs": eq.query_string(page=eq.page - 1), "next_qs": eq.query_string(page=eq.page + 1),
        "labels": service.OPERATION_LABELS, "action_of": service.ACTION_OF, "action_labels": service.ACTION_LABELS,
        "destination": service.destination, "counts": service.action_counts(db, ctx.tenant_id, eq.filters, eq.tz),
        "options": service.filter_options(db, ctx.tenant_id), "covered_until": service.covered_until(db, ctx.tenant_id),
        "last_job": service.latest_job(db, ctx.tenant_id), "missing_permission": MISSING_PERMISSION,
        "library_titles": service.library_titles(db, ctx.tenant_id),
    }
    template = "audit/_events_table.html" if request.headers.get("HX-Request") else "audit/events.html"
    return render(request, template, context)


@router.get(".xlsx")
def events_xlsx(eq: EventQuery = Depends(), ctx: TenantContext = Depends(get_tenant_context),
                db: Session = Depends(get_db)) -> Response:
    f = eq.filters
    titles = service.library_titles(db, ctx.tenant_id)
    report = Report("Movimentação de arquivos", ctx.name, [
        ("Período", f"{f.start:%d/%m/%Y} a {f.end:%d/%m/%Y}"), ("Ação", service.ACTION_LABELS.get(f.action, f.action)),
        ("Usuário", f.user), ("Biblioteca", titles.get(f.library, f.library)), ("Empresa", f.company),
        ("Ano", f.year), ("Nome", f.q)], ctx.principal.name)
    filename = xlsx_filename("auditoria-arquivos", f"{f.start:%Y%m%d}", f"{f.end:%Y%m%d}")
    return Response(service.export_xlsx(db, ctx.tenant_id, f, eq.tz, report), media_type=XLSX_MEDIA_TYPE,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/events/{event_id}")
def file_history(request: Request, event_id: int, ctx: TenantContext = Depends(get_tenant_context),
                 db: Session = Depends(get_db)) -> Response:
    found = service.file_history(db, ctx.tenant_id, event_id)
    if found is None:
        # Mesmo 404 para "não existe" e "é de outro cliente"
        raise HTTPException(status_code=404, detail="Evento não encontrado")
    event, history = found
    return render(request, "audit/file_history.html",
                  {"ctx": ctx, "event": event, "history": history, "labels": service.OPERATION_LABELS,
                   "library_titles": service.library_titles(db, ctx.tenant_id),
                   "action_of": service.ACTION_OF, "destination": service.destination})


@router.post("/collect", dependencies=[Depends(verify_csrf)])
async def collect_now(request: Request, ctx: TenantContext = Depends(get_tenant_context)) -> Response:
    scheduler: JobScheduler = request.app.state.scheduler
    database: Database = request.app.state.database
    if not ctx.principal.is_lab_staff and await run_in_threadpool(_in_cooldown, database, ctx.tenant_id):
        job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
        return render(request, "usage/_collect_status.html",
                      {"job": job, "running": False, "started": False, "cooldown": True, "status_url": STATUS_URL})
    started = scheduler.collect_now(ctx.tenant_id, ctx.principal.username, kind="audit")
    if started:
        await run_in_threadpool(_record, database, ctx)
    job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
    return render(request, "usage/_collect_status.html",
                  {"job": job, "running": True, "started": started, "status_url": STATUS_URL})


@router.get("/collect/status")
def collect_status(request: Request, ctx: TenantContext = Depends(get_tenant_context),
                   db: Session = Depends(get_db)) -> Response:
    running = request.app.state.audit_collector.is_running(ctx.tenant_id)
    return render(request, "usage/_collect_status.html", {
        "job": service.latest_job(db, ctx.tenant_id), "running": running, "started": False,
        "status_url": STATUS_URL})


def _in_cooldown(database: Database, tenant_id: int) -> bool:
    with database.session() as db:
        return jobs.in_manual_cooldown(db, tenant_id, JOB_AUDIT, MANUAL_COLLECTION_COOLDOWN)


def _latest_job(database: Database, tenant_id: int):  # type: ignore[no-untyped-def]
    with database.session() as db:
        return service.latest_job(db, tenant_id)


def _record(database: Database, ctx: TenantContext) -> None:
    with database.session() as db:
        audit_trail.record(db, ctx.principal, "audit.collect_manual", tenant_id=ctx.tenant_id)
        db.commit()
