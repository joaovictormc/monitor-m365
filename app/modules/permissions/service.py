"""Consultas do módulo 3. Toda função recebe tenant_id explícito e filtra por ele."""

from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.core import jobs
from app.core.exports import Column, Report, to_xlsx, tone_by_value
from app.core.models import JobRun
from app.modules.audit.service import covered_until_for
from app.modules.permissions.collector import JOB_PERMISSIONS
from app.modules.permissions.libraries import library_titles, renamed  # noqa: F401 - reexportado para as telas
from app.modules.permissions.models import GroupMembership, PermissionEvent, SectorGroup
from app.modules.permissions.operations import (  # noqa: F401 - reexportados para as rotas
    CATEGORIES,
    CATEGORY_LABELS,
    CATEGORY_OF,
    CATEGORY_OPERATIONS,
    GROUP_KIND_LABELS,
    ITEM_TYPE_LABELS,
    MEMBER_TYPE_LABELS,
    OPERATION_LABELS,
    TARGET_TYPE_LABELS,
)
from app.modules.permissions.state import (
    ItemException,
    LibraryAccess,
    item_exceptions,
    library_access,
    target_label,
    target_matches_group,
)

logger = logging.getLogger(__name__)

PAGE_SIZE = 100
EXPORT_MAX_ROWS = 50_000
STATE_MAX_EVENTS = 50_000  # o log tem no máximo 180 dias; serve só de proteção
RECENT_CHANGES_DAYS = 90


@dataclass(frozen=True)
class HistoryFilters:
    start: date
    end: date
    category: str = ""
    q: str = ""


@dataclass(frozen=True)
class GroupSummary:
    group: SectorGroup
    members: int
    joined_recently: int
    left_recently: int


@dataclass(frozen=True)
class GroupDetail:
    group: SectorGroup
    members: list[GroupMembership]
    changes: list[GroupMembership]
    libraries: list[tuple[str, str, str | None, bool]]  # biblioteca, como aparece, permissão, ativo


def latest_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_PERMISSIONS)


def covered_until(db: Session, tenant_id: int) -> datetime | None:
    return covered_until_for(db, tenant_id, "permissions")


def oldest_event(db: Session, tenant_id: int) -> datetime | None:
    return db.scalar(select(func.min(PermissionEvent.occurred_at)).where(PermissionEvent.tenant_id == tenant_id))


def _state_events(db: Session, tenant_id: int, item_types: tuple[str, ...]) -> list[PermissionEvent]:
    """Eventos para montar o estado. Acima do limite de proteção ficam os mais recentes (o estado é montado em
    ordem cronológica em state.py)."""
    rows = list(db.scalars(select(PermissionEvent).where(
        PermissionEvent.tenant_id == tenant_id, PermissionEvent.item_type.in_(item_types))
        .order_by(PermissionEvent.occurred_at.desc()).limit(STATE_MAX_EVENTS)))
    if len(rows) == STATE_MAX_EVENTS:
        logger.warning("Permissões do cliente %s: limite de %s eventos atingido; estado montado com os mais "
                       "recentes", tenant_id, STATE_MAX_EVENTS)
    return rows


def libraries(db: Session, tenant_id: int) -> list[LibraryAccess]:
    return library_access(_state_events(db, tenant_id, ("DocumentLibrary",)), library_titles(db, tenant_id))


def exceptions(db: Session, tenant_id: int, *, only_active: bool, library: str = "") -> list[ItemException]:
    """Exceções com o nome atual da biblioteca; o filtro usa esse nome."""
    titles = library_titles(db, tenant_id)
    found = [replace(x, library=titles.get(x.library, x.library)) if x.library else x
             for x in item_exceptions(_state_events(db, tenant_id, ("File", "Folder")))]
    return [x for x in found if (x.active or not only_active) and (not library or x.library == library)]


# ---------- Grupos de setor ----------

def sector_groups(db: Session, tenant_id: int) -> list[GroupSummary]:
    since = datetime.now(UTC) - timedelta(days=RECENT_CHANGES_DAYS)
    groups = list(db.scalars(select(SectorGroup).where(SectorGroup.tenant_id == tenant_id)
                             .order_by(SectorGroup.display_name)))
    summaries = []
    for group in groups:
        rows = list(db.scalars(select(GroupMembership).where(GroupMembership.tenant_id == tenant_id,
                                                             GroupMembership.entra_group_id == group.entra_group_id)))
        summaries.append(GroupSummary(
            group=group,
            members=sum(1 for r in rows if r.removed_at is None),
            joined_recently=sum(1 for r in rows if not r.baseline and _utc(r.first_seen_at) >= since),
            left_recently=sum(1 for r in rows if r.removed_at is not None and _utc(r.removed_at) >= since)))
    return summaries


def sector_groups_of(db: Session, tenant_id: int) -> list[SectorGroup]:
    return list(db.scalars(select(SectorGroup).where(SectorGroup.tenant_id == tenant_id)
                           .order_by(SectorGroup.display_name)))


def group_detail(db: Session, tenant_id: int, sector_group_id: int) -> GroupDetail | None:
    """None se o grupo não existe ou é de outro cliente (a rota responde 404 nos dois casos)."""
    group = db.scalar(select(SectorGroup).where(SectorGroup.id == sector_group_id,
                                                SectorGroup.tenant_id == tenant_id))
    if group is None:
        return None
    rows = list(db.scalars(select(GroupMembership).where(
        GroupMembership.tenant_id == tenant_id, GroupMembership.entra_group_id == group.entra_group_id)))
    members = sorted((r for r in rows if r.removed_at is None), key=lambda r: (r.display_name or r.upn or "").lower())
    changes = sorted((r for r in rows if not r.baseline or r.removed_at is not None),
                     key=lambda r: _utc(r.removed_at or r.first_seen_at), reverse=True)
    access = [(lib.library, g.target, g.permission, g.active) for lib in libraries(db, tenant_id)
              for g in lib.grants if target_matches_group(g.target, group.display_name)]
    return GroupDetail(group, members, changes, access)


# ---------- Histórico ----------

def _utc_bounds(start: date, end: date, tz: str) -> tuple[datetime, datetime]:
    zone = ZoneInfo(tz)
    return (datetime.combine(start, time.min, zone).astimezone(UTC),
            datetime.combine(end + timedelta(days=1), time.min, zone).astimezone(UTC))


def _history_query(tenant_id: int, f: HistoryFilters, tz: str) -> Select[tuple[PermissionEvent]]:
    lower, upper = _utc_bounds(f.start, f.end, tz)
    query = select(PermissionEvent).where(PermissionEvent.tenant_id == tenant_id,
                                          PermissionEvent.occurred_at >= lower, PermissionEvent.occurred_at < upper)
    if f.category in CATEGORY_OPERATIONS:
        query = query.where(PermissionEvent.operation.in_(list(CATEGORY_OPERATIONS[f.category])))
    if f.q:
        term = f.q.lower()  # % e _ digitados são literais (autoescape)
        query = query.where(or_(*(func.lower(column).contains(term, autoescape=True) for column in (
            PermissionEvent.item_path, PermissionEvent.target_name, PermissionEvent.user_upn,
            PermissionEvent.sharepoint_group))))
    return query


def history(db: Session, tenant_id: int, f: HistoryFilters, tz: str,
            page: int = 1) -> tuple[list[PermissionEvent], int]:
    query = _history_query(tenant_id, f, tz)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = list(db.scalars(query.order_by(PermissionEvent.occurred_at.desc())
                           .offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE)))
    return rows, total


def item_history(db: Session, tenant_id: int, event_id: int) -> tuple[PermissionEvent, list[PermissionEvent]] | None:
    """Todos os eventos do mesmo item (mesmo caminho no mesmo site). None se o evento é de outro cliente."""
    event = db.scalar(select(PermissionEvent).where(PermissionEvent.id == event_id,
                                                    PermissionEvent.tenant_id == tenant_id))
    if event is None:
        return None
    same_item = (PermissionEvent.item_path == event.item_path if event.item_path
                 else PermissionEvent.object_id == event.object_id)
    rows = list(db.scalars(select(PermissionEvent).where(
        PermissionEvent.tenant_id == tenant_id, PermissionEvent.site_url == event.site_url, same_item)
        .order_by(PermissionEvent.occurred_at.desc()).limit(500)))
    return event, rows


# Mesmas cores da tela (classes cat-* em app.css)
CATEGORY_TONES = {"acesso": "info", "convite": "info", "link": "warn", "heranca": "bad", "site": "bad",
                  "grupo_sp": "ok"}
EXPORT_COLUMNS = [
    Column("Data e hora", 17, "datetime"),
    Column("Categoria", 26, tone=tone_by_value({label: CATEGORY_TONES.get(key, "neutral")
                                                for key, label in CATEGORY_LABELS.items()})),
    Column("Ação", 30), Column("Quem fez", 28), Column("Tipo de item", 14), Column("Item", 40),
    Column("Biblioteca", 20), Column("Para quem", 30), Column("Tipo", 18), Column("Permissão", 14),
    Column("Grupo do SharePoint", 24), Column("IP", 16), Column("Endereço", 50),
]


def export_xlsx(db: Session, tenant_id: int, f: HistoryFilters, tz: str, report: Report) -> bytes:
    zone = ZoneInfo(tz)
    titles = library_titles(db, tenant_id)
    rows = db.scalars(_history_query(tenant_id, f, tz).order_by(PermissionEvent.occurred_at.desc())
                      .limit(EXPORT_MAX_ROWS))
    return to_xlsx(report, EXPORT_COLUMNS, (
        [_utc(e.occurred_at).astimezone(zone),
         CATEGORY_LABELS.get(CATEGORY_OF.get(e.operation, ""), ""), OPERATION_LABELS.get(e.operation, e.operation),
         e.user_upn, ITEM_TYPE_LABELS.get(e.item_type or "", e.item_type), e.item_path,
         titles.get(e.library, e.library) if e.library else None, target_label(e.target_name),
         TARGET_TYPE_LABELS.get(e.target_type or "", e.target_type), e.permission, e.sharepoint_group, e.client_ip,
         e.object_id]
        for e in rows))


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)
