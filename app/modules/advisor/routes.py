"""Botão "Analisar com IA" nos alertas. O cliente vem do login (get_tenant_context); o alerta é buscado
pelo id e pelo cliente da sessão, então um id de outro cliente dá 404."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core.ai_advisor import Advice, AiAdvisor, AiError
from app.core.db import Database
from app.core.models import Tenant
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import TenantContext, get_tenant_context
from app.modules.advisor import service

router = APIRouter(prefix="/ai")


def _partial(request: Request, alert_id: int, *, advice: dict | None = None, error: str | None = None,
             model: str | None = None, created_at=None, cached: bool = False) -> Response:  # type: ignore[no-untyped-def]
    return render(request, "advisor/_advice.html", {
        "alert_id": alert_id, "advice": Advice.from_dict(advice) if advice else None, "error": error,
        "model": model, "created_at": created_at, "cached": cached,
    })


@router.post("/alerts/{alert_id}", dependencies=[Depends(verify_csrf)])
async def analyze_alert(alert_id: int, request: Request, ctx: TenantContext = Depends(get_tenant_context)) -> Response:
    advisor: AiAdvisor = request.app.state.advisor
    database: Database = request.app.state.database
    settings = request.app.state.settings
    if not advisor.configured:
        raise HTTPException(status_code=404)
    form = await request.form()
    force = form.get("force") == "1"

    prepared = await run_in_threadpool(_prepare, database, ctx, alert_id, force, settings.ai_daily_limit)
    if prepared is None:
        raise HTTPException(status_code=404)
    if isinstance(prepared, str):
        return _partial(request, alert_id, error=prepared)
    if not isinstance(prepared, tuple):  # análise guardada e ainda válida
        return _partial(request, alert_id, advice=prepared.content, model=prepared.model,
                        created_at=prepared.created_at, cached=True)
    alert_in, mask = prepared
    try:
        advice, result = await advisor.explain_alert(alert_in, mask)
    except AiError as exc:
        return _partial(request, alert_id, error=str(exc))
    row = await run_in_threadpool(_save, database, ctx, alert_id, advice.to_dict(), result)
    return _partial(request, alert_id, advice=advice.to_dict(), model=row.model, created_at=row.created_at)


def _prepare(database: Database, ctx: TenantContext, alert_id: int, force: bool, daily_limit: int):  # type: ignore[no-untyped-def]
    with database.session() as db:
        alert = service.open_alert(db, ctx.tenant_id, alert_id)
        if alert is None:
            return None
        if not force:
            cached = service.cached_analysis(db, ctx.tenant_id, alert)
            if cached is not None:
                return cached
        if service.used_in_last_day(db, ctx.tenant_id) >= daily_limit:
            return f"Limite de {daily_limit} análises por dia atingido. Tente amanhã ou peça à LAB para aumentar."
        tenant = db.get(Tenant, ctx.tenant_id)
        return service.alert_input(alert), service.pseudonymizer(db, tenant)  # type: ignore[arg-type]


def _save(database: Database, ctx: TenantContext, alert_id: int, content: dict, result):  # type: ignore[no-untyped-def]
    with database.session() as db:
        alert = service.open_alert(db, ctx.tenant_id, alert_id)
        if alert is None:  # o alerta foi resolvido enquanto a IA respondia
            return service.record(db, ctx.tenant_id, service.KIND_ALERT, content, result, ctx.principal.username)
        return service.record_with_audit(db, ctx.principal, ctx.tenant_id, alert, content, result)
