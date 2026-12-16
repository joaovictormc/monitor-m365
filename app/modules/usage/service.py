"""Consultas do módulo 1. Toda função recebe tenant_id explícito e filtra por ele."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import jobs
from app.core.exports import Column, Report, to_xlsx, tone_by_value
from app.core.models import JobRun
from app.modules.usage.collector import JOB_USAGE
from app.modules.usage.models import LicenseSnapshot, M365User, UsageSnapshot
from app.modules.usage.reports import SERVICES

# SKUs gratuitos/virais (ex.: FLOW_FREE, POWER_BI_STANDARD) vêm com 10.000+ unidades e distorcem o total
FREE_SKU_UNIT_THRESHOLD = 10_000
PAID_STATUSES = ("Enabled", "Warning")
ACTIVE_RECENT_DAYS = 7
ACTIVE_MONTH_DAYS = 30

STATUS_ACTIVE = "Ativo"
STATUS_INACTIVE = "Inativo"

SORT_KEYS = ("name", "email", "department", "email_last", "onedrive_last", "sharepoint_last", "teams_last",
             "last_any", "status")


@dataclass(frozen=True)
class UserRow:
    id: int
    name: str
    email: str
    department: str | None
    last: dict[str, date | None]
    last_any: date | None
    status: str


@dataclass(frozen=True)
class LicenseTotals:
    purchased: int
    assigned: int
    snapshot_date: date | None
    skus: list[LicenseSnapshot] = field(default_factory=list)


@dataclass(frozen=True)
class Overview:
    report_date: date | None
    total_users: int
    active_7: int
    active_30: int
    inactive: int
    licenses: LicenseTotals
    last_job: JobRun | None


def classify(last_any: date | None, reference: date, inactive_days: int) -> str:
    """Inativo quando não há atividade em nenhum serviço há mais de `inactive_days` dias."""
    if last_any is None or (reference - last_any).days > inactive_days:
        return STATUS_INACTIVE
    return STATUS_ACTIVE


def latest_report_date(db: Session, tenant_id: int) -> date | None:
    return db.scalar(select(func.max(UsageSnapshot.report_date)).where(UsageSnapshot.tenant_id == tenant_id))


def latest_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_USAGE)


def latest_manual_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_USAGE, manual_only=True)


def license_totals(db: Session, tenant_id: int) -> LicenseTotals:
    snapshot_date = db.scalar(
        select(func.max(LicenseSnapshot.snapshot_date)).where(LicenseSnapshot.tenant_id == tenant_id)
    )
    if snapshot_date is None:
        return LicenseTotals(0, 0, None, [])
    skus = list(db.scalars(
        select(LicenseSnapshot).where(LicenseSnapshot.tenant_id == tenant_id,
                                      LicenseSnapshot.snapshot_date == snapshot_date)
        .order_by(LicenseSnapshot.sku_part_number)
    ))
    paid = [s for s in skus if s.applies_to == "User" and s.capability_status in PAID_STATUSES
            and s.purchased < FREE_SKU_UNIT_THRESHOLD]
    return LicenseTotals(sum(s.purchased for s in paid), sum(s.assigned for s in paid), snapshot_date, skus)


def user_rows(db: Session, tenant_id: int, inactive_days: int) -> tuple[list[UserRow], date | None]:
    """Usuários presentes no relatório mais recente do cliente, com a última atividade por serviço."""
    report_date = latest_report_date(db, tenant_id)
    if report_date is None:
        return [], None
    users = db.scalars(select(M365User).where(
        M365User.tenant_id == tenant_id, M365User.last_seen_report_date == report_date,
        M365User.is_deleted.is_(False),
    ))
    snapshots = db.scalars(select(UsageSnapshot).where(
        UsageSnapshot.tenant_id == tenant_id, UsageSnapshot.report_date == report_date,
    ))
    by_user: dict[int, dict[str, date | None]] = {}
    for snap in snapshots:
        by_user.setdefault(snap.user_id, {})[snap.service] = snap.last_activity_date
    rows = []
    for user in users:
        last = {service: by_user.get(user.id, {}).get(service) for service in SERVICES}
        dates = [d for d in last.values() if d is not None]
        last_any = max(dates) if dates else None
        rows.append(UserRow(user.id, user.display_name or user.upn, user.email or user.upn, user.department,
                            last, last_any, classify(last_any, report_date, inactive_days)))
    return rows, report_date


def _sort_value(row: UserRow, sort: str) -> object:
    if sort.endswith("_last"):
        value: object = row.last.get(sort.removesuffix("_last"))
    else:
        value = getattr(row, sort)
    return value.lower() if isinstance(value, str) else value


def filter_and_sort(rows: list[UserRow], *, department: str | None = None, status: str | None = None,
                    sort: str = "name", descending: bool = False) -> list[UserRow]:
    result = [r for r in rows
              if (not department or (r.department or "") == department) and (not status or r.status == status)]
    sort = sort if sort in SORT_KEYS else "name"
    filled = [r for r in result if _sort_value(r, sort) is not None]
    empty = [r for r in result if _sort_value(r, sort) is None]  # vazios sempre no fim
    return sorted(filled, key=lambda r: _sort_value(r, sort), reverse=descending) + empty  # type: ignore[arg-type,return-value]


def departments(rows: list[UserRow]) -> list[str]:
    return sorted({r.department for r in rows if r.department})


def overview(db: Session, tenant_id: int, inactive_days: int) -> Overview:
    rows, report_date = user_rows(db, tenant_id, inactive_days)
    active_7 = active_30 = 0
    if report_date is not None:
        active_7 = sum(1 for r in rows if r.last_any and (report_date - r.last_any).days <= ACTIVE_RECENT_DAYS)
        active_30 = sum(1 for r in rows if r.last_any and (report_date - r.last_any).days <= ACTIVE_MONTH_DAYS)
    inactive = sum(1 for r in rows if r.status == STATUS_INACTIVE)
    return Overview(report_date, len(rows), active_7, active_30, inactive, license_totals(db, tenant_id),
                    latest_job(db, tenant_id))


@dataclass(frozen=True)
class HistoryEntry:
    report_date: date
    services: dict[str, UsageSnapshot]


def user_history(db: Session, tenant_id: int, user_id: int) -> tuple[M365User, list[HistoryEntry]] | None:
    """Histórico das coletas de um usuário. None se o usuário não pertence ao cliente."""
    user = db.scalar(select(M365User).where(M365User.id == user_id, M365User.tenant_id == tenant_id))
    if user is None:
        return None
    snapshots = db.scalars(select(UsageSnapshot).where(
        UsageSnapshot.tenant_id == tenant_id, UsageSnapshot.user_id == user.id,
    ).order_by(UsageSnapshot.report_date.desc()))
    entries: dict[date, dict[str, UsageSnapshot]] = {}
    for snap in snapshots:
        entries.setdefault(snap.report_date, {})[snap.service] = snap
    return user, [HistoryEntry(d, s) for d, s in entries.items()]


EXPORT_COLUMNS = [
    Column("Nome", 28), Column("E-mail", 32), Column("Setor", 20),
    Column("Última atividade: E-mail", 14, "date"), Column("OneDrive", 13, "date"), Column("SharePoint", 13, "date"),
    Column("Teams", 13, "date"), Column("Qualquer serviço", 15, "date"),
    Column("Situação", 12, tone=tone_by_value({"Ativo": "ok", "Inativo": "warn"})),
]


def export_xlsx(rows: list[UserRow], report: Report) -> bytes:
    return to_xlsx(report, EXPORT_COLUMNS, (
        [r.name, r.email, r.department, *(r.last[s] for s in SERVICES), r.last_any, r.status] for r in rows))
