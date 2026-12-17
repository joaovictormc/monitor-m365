"""Botão "Analisar com IA" nos alertas. O cliente vem do login (get_tenant_context); o alerta é buscado
pelo id e pelo cliente da sessão, então um id de outro cliente dá 404."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core.ai_advisor import Advice, AiAdvisor, AiError, LicenseReview
from app.core.db import Database
from app.core.models import Tenant
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import TenantContext, get_tenant_context
from app.modules.advisor import service
from app.modules.advisor.models import KIND_EXCEPTION, KIND_LICENSES

router = APIRouter(prefix="/ai")


def _partial(request: Request, alert_id: int, *, advice: dict | None = None, error: str | None = None,
             model: str | None = None, created_at=None, cached: bool = False,  # type: ignore[no-untyped-def]
             prefix: str = "ai", url: str | None = None) -> Response:
    return render(request, "advisor/_advice.html", {
        "alert_id": alert_id, "advice": Advice.from_dict(advice) if advice else None, "error": error,
        "model": model, "created_at": created_at, "cached": cached,
        "action_url": url or f"/ai/alerts/{alert_id}", "slot_id": f"{prefix}-{alert_id}",
    })


def _limit_message(daily_limit: int) -> str:
    return f"Limite de {daily_limit} análises por dia atingido. Tente amanhã ou peça à LAB para aumentar."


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
            return _limit_message(daily_limit)
        tenant = db.get(Tenant, ctx.tenant_id)
        return service.alert_input(alert), service.pseudonymizer(db, tenant)  # type: ignore[arg-type]


def _save(database: Database, ctx: TenantContext, alert_id: int, content: dict, result):  # type: ignore[no-untyped-def]
    with database.session() as db:
        alert = service.open_alert(db, ctx.tenant_id, alert_id)
        if alert is None:  # o alerta foi resolvido enquanto a IA respondia
            return service.record(db, ctx.tenant_id, service.KIND_ALERT, content, result, ctx.principal.username)
        return service.record_with_audit(db, ctx.principal, ctx.tenant_id, alert, content, result)


# ---------- exceções de permissão ----------

@router.post("/exceptions/{event_id}", dependencies=[Depends(verify_csrf)])
async def analyze_exception(event_id: int, request: Request,
                            ctx: TenantContext = Depends(get_tenant_context)) -> Response:
    advisor: AiAdvisor = request.app.state.advisor
    database: Database = request.app.state.database
    if not advisor.configured:
        raise HTTPException(status_code=404)
    force = (await request.form()).get("force") == "1"
    kw = {"prefix": "aix", "url": f"/ai/exceptions/{event_id}"}
    prepared = await run_in_threadpool(_prepare_exception, database, ctx, event_id, force,
                                       request.app.state.settings.ai_daily_limit)
    if prepared is None:
        raise HTTPException(status_code=404)
    if isinstance(prepared, str):
        return _partial(request, event_id, error=prepared, **kw)
    if not isinstance(prepared, tuple):
        return _partial(request, event_id, advice=prepared.content, model=prepared.model,
                        created_at=prepared.created_at, cached=True, **kw)
    item, fp, mask = prepared
    try:
        advice, result = await advisor.explain_exception(item, mask)
    except AiError as exc:
        return _partial(request, event_id, error=str(exc), **kw)
    row = await run_in_threadpool(_save_audited, database, ctx, KIND_EXCEPTION, fp, advice.to_dict(), result,
                                  "ai.analyze_exception", f"permission_event:{event_id}")
    return _partial(request, event_id, advice=advice.to_dict(), model=row.model, created_at=row.created_at, **kw)


def _prepare_exception(database: Database, ctx: TenantContext, event_id: int, force: bool, daily_limit: int):  # type: ignore[no-untyped-def]
    with database.session() as db:
        found = service.find_exception(db, ctx.tenant_id, event_id)
        if found is None:
            return None
        item = service.exception_input(db, ctx.tenant_id, found)
        fp = service.exception_fingerprint(item)
        if not force:
            cached = service.cached_by_fingerprint(db, ctx.tenant_id, KIND_EXCEPTION, fp)
            if cached is not None:
                return cached
        if service.used_in_last_day(db, ctx.tenant_id) >= daily_limit:
            return _limit_message(daily_limit)
        return item, fp, service.pseudonymizer(db, db.get(Tenant, ctx.tenant_id))  # type: ignore[arg-type]


def _save_audited(database: Database, ctx: TenantContext, kind: str, fp: str, content: dict, result,  # type: ignore[no-untyped-def]
          action: str, target: str):
    with database.session() as db:
        return service.record_audited(db, ctx.principal, ctx.tenant_id, kind, fp, content, result, action, target)


# ---------- licenças e contas sem atividade ----------

def _licenses_partial(request: Request, *, review: dict | None = None, error: str | None = None,
                      model: str | None = None, created_at=None) -> Response:  # type: ignore[no-untyped-def]
    return render(request, "advisor/_licenses.html", {
        "review": LicenseReview.from_dict(review) if review else None, "error": error, "model": model,
        "created_at": created_at})


@router.post("/licenses", dependencies=[Depends(verify_csrf)])
async def analyze_licenses(request: Request, ctx: TenantContext = Depends(get_tenant_context)) -> Response:
    advisor: AiAdvisor = request.app.state.advisor
    database: Database = request.app.state.database
    if not advisor.configured:
        raise HTTPException(status_code=404)
    force = (await request.form()).get("force") == "1"
    prepared = await run_in_threadpool(_prepare_licenses, database, ctx, force,
                                       request.app.state.settings.ai_daily_limit)
    if isinstance(prepared, str):
        return _licenses_partial(request, error=prepared)
    if not isinstance(prepared, tuple):
        return _licenses_partial(request, review=prepared.content, model=prepared.model,
                                 created_at=prepared.created_at)
    data, fp, mask = prepared
    try:
        review, result = await advisor.review_licenses(data, mask)
    except AiError as exc:
        return _licenses_partial(request, error=str(exc))
    row = await run_in_threadpool(_save_audited, database, ctx, KIND_LICENSES, fp, review.to_dict(), result,
                                  "ai.review_licenses", "licenses")
    return _licenses_partial(request, review=review.to_dict(), model=row.model, created_at=row.created_at)


def _prepare_licenses(database: Database, ctx: TenantContext, force: bool, daily_limit: int):  # type: ignore[no-untyped-def]
    with database.session() as db:
        data = service.license_input(db, ctx.tenant_id, ctx.inactive_days)
        if data is None:
            return "Ainda não há coleta de uso. Rode uma coleta primeiro."
        if not data.people:
            return "Nenhuma conta sem atividade para analisar."
        fp = service.license_fingerprint(data)
        if not force:
            cached = service.cached_by_fingerprint(db, ctx.tenant_id, KIND_LICENSES, fp)
            if cached is not None:
                return cached
        if service.used_in_last_day(db, ctx.tenant_id) >= daily_limit:
            return _limit_message(daily_limit)
        return data, fp, service.pseudonymizer(db, db.get(Tenant, ctx.tenant_id))  # type: ignore[arg-type]
