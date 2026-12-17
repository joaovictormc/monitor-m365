"""Jinja2: um único ambiente que procura templates no núcleo e em cada módulo."""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, select_autoescape
from starlette.responses import Response

from app.core.security import csrf_token
from app.core.units import format_bytes
from app.core.tenancy import SESSION_PRINCIPAL

APP_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_DIRS = [
    APP_DIR / "templates",
    APP_DIR / "modules" / "usage" / "templates",
    APP_DIR / "modules" / "admin" / "templates",
    APP_DIR / "modules" / "audit" / "templates",
    APP_DIR / "modules" / "permissions" / "templates",
    APP_DIR / "modules" / "health" / "templates",
    APP_DIR / "modules" / "security" / "templates",
    APP_DIR / "modules" / "advisor" / "templates",
]


def _fmt_date(value: date | datetime | None, tz: str = "America/Sao_Paulo") -> str:
    if value is None:
        return "—"
    if isinstance(value, datetime):
        if value.tzinfo is None:  # SQLite não guarda fuso: gravamos sempre em UTC
            value = value.replace(tzinfo=UTC)
        return value.astimezone(ZoneInfo(tz)).strftime("%d/%m/%Y %H:%M")
    return value.strftime("%d/%m/%Y")


def _fmt_iso(value: str | None, tz: str = "America/Sao_Paulo") -> str:
    """Data gravada como texto ISO (fotos em JSON). Texto inválido aparece como "—"."""
    if not value:
        return "—"
    try:
        return _fmt_date(datetime.fromisoformat(value), tz)
    except ValueError:
        return "—"


STATUS_LABELS = {"success": "concluída", "error": "erro", "running": "em andamento", "skipped": "ignorada"}


def build_templates(timezone: str) -> Jinja2Templates:
    env = Environment(
        loader=ChoiceLoader([FileSystemLoader(str(d)) for d in TEMPLATE_DIRS]),
        autoescape=select_autoescape(["html", "xml"]),
    )
    env.filters["date_br"] = lambda v: _fmt_date(v, timezone)
    env.filters["iso_br"] = lambda v: _fmt_iso(v, timezone)
    env.filters["status_br"] = lambda v: STATUS_LABELS.get(v, v)
    env.filters["bytes_br"] = format_bytes
    env.filters["pct"] = lambda v: "—" if v is None else f"{v * 100:.0f}%"
    return Jinja2Templates(env=env)


def render(
    request: Request,
    template: str,
    context: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
) -> Response:
    """Renderiza com o contexto comum (usuário, CSRF e nome do cliente da instalação)."""
    templates: Jinja2Templates = request.app.state.templates
    ctx: dict[str, Any] = {
        "principal": request.session.get(SESSION_PRINCIPAL),
        "csrf_token": csrf_token(request),
        "tenant_name": request.app.state.settings.tenant_name,
        "idle_seconds": request.app.state.settings.session_idle_minutes * 60,
    }
    ctx.update(context or {})
    return templates.TemplateResponse(request, template, ctx, status_code=status_code)
