"""Telas de consulta do módulo 3 (permissões). As alterações e a tela do grupo ficam em actions.py.

O cliente de cada consulta vem de get_tenant_context; nenhuma rota aceita tenant_id do navegador.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import date, datetime, timedelta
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
from app.modules.permissions import service
from app.modules.permissions.collector import JOB_PERMISSIONS, MISSING_PERMISSIONS
from app.modules.usage.routes import MANUAL_COLLECTION_COOLDOWN

MIN_DATE = date(2000, 1, 1)
MAX_DATE = date(2100, 12, 31)  # evita estouro ao somar 1 dia ao fim do período

router = APIRouter(prefix="/permissions")

STATUS_URL = "/permissions/collect/status"
DEFAULT_HISTORY_DAYS = 90
CategoryFilter = Literal["", "acesso", "link", "convite", "heranca", "grupo_sp", "site"]
LABELS = {"labels": service.OPERATION_LABELS, "category_of": service.CATEGORY_OF,
          "category_labels": service.CATEGORY_LABELS, "item_types": service.ITEM_TYPE_LABELS,
          "target_types": service.TARGET_TYPE_LABELS, "group_kinds": service.GROUP_KIND_LABELS,
          "member_types": service.MEMBER_TYPE_LABELS, "renamed": service.renamed, "target_label": service.target_label}


def _common(db: Session, ctx: TenantContext) -> dict[str, object]:
    return {"ctx": ctx, "last_job": service.latest_job(db, ctx.tenant_id),
            "covered_until": service.covered_until(db, ctx.tenant_id),
            "oldest_event": service.oldest_event(db, ctx.tenant_id), "missing_permission": MISSING_PERMISSIONS,
            **LABELS}


@router.get("")
def overview(request: Request, status: Literal["ativas", "todas"] = Query("ativas"),
             library: str = Query("", max_length=300), ctx: TenantContext = Depends(get_tenant_context),
             db: Session = Depends(get_db)) -> Response:
    libraries = service.libraries(db, ctx.tenant_id)
    found = service.exceptions(db, ctx.tenant_id, only_active=status == "ativas", library=library)
    context = {**_common(db, ctx), "libraries": libraries, "exceptions": found, "status": status,
               "library": library, "groups": service.sector_groups(db, ctx.tenant_id),
               "ai_enabled": request.app.state.advisor.configured,
               "library_names": sorted({lib.library for lib in libraries} | {x.library for x in found if x.library})}
    template = "permissions/_exceptions.html" if request.headers.get("HX-Request") else "permissions/overview.html"
    return render(request, template, context)


class HistoryQuery:
    def __init__(self, request: Request, start: date | None = Query(None, ge=MIN_DATE, le=MAX_DATE),
                 end: date | None = Query(None, ge=MIN_DATE, le=MAX_DATE),
                 category: CategoryFilter = Query(""), q: str = Query("", max_length=200),
                 page: int = Query(1, ge=1, le=10_000)) -> None:
        settings: Settings = request.app.state.settings
        today = datetime.now(ZoneInfo(settings.timezone)).date()
        start, end = start or today - timedelta(days=DEFAULT_HISTORY_DAYS - 1), end or today
        if start > end:
            start, end = end, start
        self.filters = service.HistoryFilters(start, end, category, q.strip())
        self.page = page
        self.tz = settings.timezone

    def query_string(self, **overrides: object) -> str:
        values = {k: (v.isoformat() if isinstance(v, date) else v) for k, v in asdict(self.filters).items()}
        values.update(overrides)
        return urlencode({k: v for k, v in values.items() if v not in ("", None)})


@router.get("/history")
def history(request: Request, hq: HistoryQuery = Depends(), ctx: TenantContext = Depends(get_tenant_context),
            db: Session = Depends(get_db)) -> Response:
    rows, total = service.history(db, ctx.tenant_id, hq.filters, hq.tz, hq.page)
    pages = max((total + service.PAGE_SIZE - 1) // service.PAGE_SIZE, 1)
    context = {**_common(db, ctx), "rows": rows, "total": total, "page": hq.page, "pages": pages,
               "filters": hq.filters, "qs": hq.query_string(), "prev_qs": hq.query_string(page=hq.page - 1),
               "next_qs": hq.query_string(page=hq.page + 1)}
    template = "permissions/_history_table.html" if request.headers.get("HX-Request") else "permissions/history.html"
    return render(request, template, context)


@router.get("/history.xlsx")
def history_xlsx(hq: HistoryQuery = Depends(), ctx: TenantContext = Depends(get_tenant_context),
                 db: Session = Depends(get_db)) -> Response:
    f = hq.filters
    report = Report("Histórico de permissões", ctx.name, [
        ("Período", f"{f.start:%d/%m/%Y} a {f.end:%d/%m/%Y}"),
        ("Categoria", service.CATEGORY_LABELS.get(f.category, f.category)), ("Busca", f.q)], ctx.principal.name)
    filename = xlsx_filename("permissoes", f"{f.start:%Y%m%d}", f"{f.end:%Y%m%d}")
    return Response(service.export_xlsx(db, ctx.tenant_id, f, hq.tz, report), media_type=XLSX_MEDIA_TYPE,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/events/{event_id}")
def item(request: Request, event_id: int, ctx: TenantContext = Depends(get_tenant_context),
         db: Session = Depends(get_db)) -> Response:
    found = service.item_history(db, ctx.tenant_id, event_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Evento não encontrado")
    event, rows = found
    return render(request, "permissions/item.html", {**_common(db, ctx), "event": event, "rows": rows})


@router.post("/collect", dependencies=[Depends(verify_csrf)])
async def collect_now(request: Request, ctx: TenantContext = Depends(get_tenant_context)) -> Response:
    scheduler: JobScheduler = request.app.state.scheduler
    database: Database = request.app.state.database
    if not ctx.principal.is_lab_staff and await run_in_threadpool(_in_cooldown, database, ctx.tenant_id):
        job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
        return render(request, "usage/_collect_status.html",
                      {"job": job, "running": False, "started": False, "cooldown": True, "status_url": STATUS_URL})
    started = scheduler.collect_now(ctx.tenant_id, ctx.principal.username, kind="permissions")
    if started:
        await run_in_threadpool(_record, database, ctx)
    job = await run_in_threadpool(_latest_job, database, ctx.tenant_id)
    return render(request, "usage/_collect_status.html",
                  {"job": job, "running": True, "started": started, "status_url": STATUS_URL})


@router.get("/collect/status")
def collect_status(request: Request, ctx: TenantContext = Depends(get_tenant_context),
                   db: Session = Depends(get_db)) -> Response:
    running = request.app.state.permissions_collector.is_running(ctx.tenant_id)
    return render(request, "usage/_collect_status.html", {
        "job": service.latest_job(db, ctx.tenant_id), "running": running, "started": False,
        "status_url": STATUS_URL})


def _in_cooldown(database: Database, tenant_id: int) -> bool:
    with database.session() as db:
        return jobs.in_manual_cooldown(db, tenant_id, JOB_PERMISSIONS, MANUAL_COLLECTION_COOLDOWN)


def _latest_job(database: Database, tenant_id: int):  # type: ignore[no-untyped-def]
    with database.session() as db:
        return service.latest_job(db, tenant_id)


def _record(database: Database, ctx: TenantContext) -> None:
    with database.session() as db:
        audit_trail.record(db, ctx.principal, "permissions.collect_manual", tenant_id=ctx.tenant_id)
        db.commit()
