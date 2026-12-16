"""Consultas do módulo 2. Toda função recebe tenant_id explícito e filtra por ele."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.core import jobs
from app.core.exports import Column, Report, to_xlsx, tone_by_value
from app.core.models import JobRun
from app.modules.audit.collector import JOB_AUDIT
from app.modules.audit.models import AuditQueryRun, FileEvent
from app.modules.audit.operations import (  # noqa: F401 - reexportados para as rotas
    ACTION_LABELS,
    ACTION_OF,
    ACTIONS,
    OPERATION_LABELS,
    WITH_DESTINATION,
)
from app.modules.audit.paths import data_get
from app.modules.permissions.libraries import library_titles  # noqa: F401 - também usado pelas rotas

DEFAULT_PERIOD_DAYS = 7
PAGE_SIZE = 100
EXPORT_MAX_ROWS = 50_000
HISTORY_MAX_ROWS = 500


@dataclass(frozen=True)
class EventFilters:
    start: date
    end: date
    user: str = ""
    action: str = ""
    library: str = ""
    company: str = ""
    year: str = ""
    q: str = ""


@dataclass(frozen=True)
class FilterOptions:
    users: list[str]
    libraries: list[str]
    companies: list[str]
    years: list[str]


def default_period(today: date) -> tuple[date, date]:
    return today - timedelta(days=DEFAULT_PERIOD_DAYS - 1), today


def _utc_bounds(start: date, end: date, tz: str) -> tuple[datetime, datetime]:
    """Dias inteiros no fuso do painel, convertidos para UTC (o log é gravado em UTC)."""
    zone = ZoneInfo(tz)
    lower = datetime.combine(start, time.min, zone).astimezone(UTC)
    upper = datetime.combine(end + timedelta(days=1), time.min, zone).astimezone(UTC)
    return lower, upper


def _filtered(tenant_id: int, f: EventFilters, tz: str) -> Select[tuple[FileEvent]]:
    lower, upper = _utc_bounds(f.start, f.end, tz)
    query = select(FileEvent).where(FileEvent.tenant_id == tenant_id, FileEvent.occurred_at >= lower,
                                    FileEvent.occurred_at < upper)
    if f.user:
        query = query.where(FileEvent.user_upn == f.user.lower())
    if f.action in ACTIONS:
        query = query.where(FileEvent.operation.in_(ACTIONS[f.action]))
    if f.library:
        query = query.where(FileEvent.library == f.library)
    if f.company:
        query = query.where(FileEvent.company == f.company)
    if f.year:
        query = query.where(FileEvent.year == f.year)
    if f.q:
        query = query.where(func.lower(FileEvent.file_name).contains(f.q.lower(), autoescape=True))
    return query


def query_events(db: Session, tenant_id: int, f: EventFilters, tz: str, page: int = 1) -> tuple[list[FileEvent], int]:
    base = _filtered(tenant_id, f, tz)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(FileEvent.occurred_at.desc(), FileEvent.id.desc())
                      .offset((max(page, 1) - 1) * PAGE_SIZE).limit(PAGE_SIZE))
    return list(rows), total


def action_counts(db: Session, tenant_id: int, f: EventFilters, tz: str) -> dict[str, int]:
    """Totais por ação no período e filtros atuais (ignora o próprio filtro de ação)."""
    base = _filtered(tenant_id, EventFilters(f.start, f.end, f.user, "", f.library, f.company, f.year, f.q), tz)
    sub = base.subquery()
    counts = dict(db.execute(select(sub.c.operation, func.count()).group_by(sub.c.operation)).all())
    return {action: sum(counts.get(op, 0) for op in ops) for action, ops in ACTIONS.items()}


def filter_options(db: Session, tenant_id: int) -> FilterOptions:
    def distinct(column) -> list[str]:  # type: ignore[no-untyped-def]
        return [v for v in db.scalars(select(column).where(FileEvent.tenant_id == tenant_id, column.is_not(None))
                                      .distinct().order_by(column)) if v]
    return FilterOptions(distinct(FileEvent.user_upn), distinct(FileEvent.library),
                         distinct(FileEvent.company), distinct(FileEvent.year))


def file_history(db: Session, tenant_id: int, event_id: int) -> tuple[FileEvent, list[FileEvent]] | None:
    """Todos os eventos do mesmo arquivo. None se o evento não pertence ao cliente."""
    event = db.scalar(select(FileEvent).where(FileEvent.id == event_id, FileEvent.tenant_id == tenant_id))
    if event is None:
        return None
    history = db.scalars(select(FileEvent).where(FileEvent.tenant_id == tenant_id,
                                                 FileEvent.object_id == event.object_id)
                         .order_by(FileEvent.occurred_at.desc()).limit(HISTORY_MAX_ROWS))
    return event, list(history)


def latest_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_AUDIT)


def covered_until(db: Session, tenant_id: int) -> datetime | None:
    """Fim da janela da última consulta concluída: o log está coletado até aqui."""
    return covered_until_for(db, tenant_id, "files")


def covered_until_for(db: Session, tenant_id: int, kind: str) -> datetime | None:
    """Fim da janela da última consulta concluída do tipo pedido (files = módulo 2, permissions = módulo 3).
    Consultas sem tipo são anteriores ao módulo 3 e contam como files."""
    same_kind = AuditQueryRun.kind == kind
    if kind == "files":
        same_kind = or_(same_kind, AuditQueryRun.kind.is_(None))
    return db.scalar(select(func.max(AuditQueryRun.window_end)).where(
        AuditQueryRun.tenant_id == tenant_id, AuditQueryRun.status == "succeeded", same_kind))


def destination(event: FileEvent) -> str | None:
    """Para mover, renomear e copiar: para onde foi (DestinationRelativeUrl + DestinationFileName)."""
    if event.operation not in WITH_DESTINATION or not isinstance(event.audit_data, dict):
        return None
    folder = data_get(event.audit_data, "DestinationRelativeUrl")
    name = data_get(event.audit_data, "DestinationFileName")
    parts = [p for p in (folder, name) if isinstance(p, str) and p]
    if not parts:
        return None
    path = "/".join(parts)
    return path if folder != name else folder


# Mesmas cores da tela: consulta em azul, mudança em âmbar, criação em verde, perda em vermelho
ACTION_TONES = {"abriu": "info", "baixou": "info", "editou": "warn", "moveu": "warn", "copiou": "warn",
                "enviou": "ok", "criou": "ok", "excluiu": "bad"}
EXPORT_COLUMNS = [
    Column("Data e hora", 17, "datetime"),
    Column("Ação", 22, tone=tone_by_value({OPERATION_LABELS[op]: ACTION_TONES.get(action, "neutral")
                                            for op, action in ACTION_OF.items()})),
    Column("Usuário", 30), Column("Arquivo ou pasta", 34), Column("Biblioteca", 20), Column("Empresa", 26),
    Column("Ano", 8, "number"), Column("Pasta", 40), Column("IP", 16), Column("Endereço", 50), Column("Destino", 40),
]


def export_xlsx(db: Session, tenant_id: int, f: EventFilters, tz: str, report: Report) -> bytes:
    zone = ZoneInfo(tz)
    titles = library_titles(db, tenant_id)
    rows = db.scalars(_filtered(tenant_id, f, tz).order_by(FileEvent.occurred_at.desc()).limit(EXPORT_MAX_ROWS))
    return to_xlsx(report, EXPORT_COLUMNS, (
        [_as_utc(e.occurred_at).astimezone(zone),
         OPERATION_LABELS.get(e.operation, e.operation), e.user_upn, e.file_name,
         titles.get(e.library, e.library) if e.library else None, e.company, e.year,
         e.folder_path, e.client_ip, e.object_id, destination(e)]
        for e in rows))


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)
