"""Consultas do módulo 1. Toda função recebe tenant_id explícito e filtra por ele."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import jobs
from app.core.exports import Column, Report, to_xlsx, tone_by_value
from app.core.models import JobRun
from app.modules.security.models import SignInEvent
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
# Sem atividade no prazo, mas recebendo e-mails: para a Microsoft só leitura e envio contam como atividade
# ("Last activity date: The last time the user performed a read or send email activity"). Típico de caixa
# de setor aberta por outra pessoa, ou de uso que ainda não chegou ao relatório (24 a 48 horas de atraso).
STATUS_RECEIVE_ONLY = "Só recebe"
STATUSES = (STATUS_ACTIVE, STATUS_RECEIVE_ONLY, STATUS_INACTIVE)
RECEIVE_COUNT = "Receive Count"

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
    received: int = 0  # e-mails recebidos no período do relatório
    last_login: date | None = None  # último login com sucesso (auditoria do Purview); conta como atividade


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
    receive_only: int = 0


def classify(last_any: date | None, reference: date, inactive_days: int, received: int = 0) -> str:
    """Inativo quando não há atividade em nenhum serviço há mais de `inactive_days` dias.

    Quem está nessa situação mas recebeu e-mails no período fica como "Só recebe".
    """
    if last_any is not None and (reference - last_any).days <= inactive_days:
        return STATUS_ACTIVE
    return STATUS_RECEIVE_ONLY if received > 0 else STATUS_INACTIVE


def _received(metrics: dict | None) -> int:
    value = (metrics or {}).get(RECEIVE_COUNT)
    return value if isinstance(value, int) and value > 0 else 0


def last_logins(db: Session, tenant_id: int) -> dict[str, date]:
    """Último login com sucesso por usuário (UPN em minúsculas), pelo log de auditoria do Purview."""
    rows = db.execute(select(SignInEvent.user_upn, func.max(SignInEvent.occurred_at)).where(
        SignInEvent.tenant_id == tenant_id, SignInEvent.success.is_(True), SignInEvent.user_upn.is_not(None),
    ).group_by(SignInEvent.user_upn))
    found: dict[str, date] = {}
    for upn, when in rows:
        day = when.date()
        key = upn.lower()
        found[key] = max(day, found.get(key, day))
    return found


def latest_report_date(db: Session, tenant_id: int) -> date | None:
    return db.scalar(select(func.max(UsageSnapshot.report_date)).where(UsageSnapshot.tenant_id == tenant_id))


def latest_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_USAGE)


def latest_manual_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_USAGE, manual_only=True)


def paid_skus(skus: list[LicenseSnapshot]) -> list[LicenseSnapshot]:
    """Licenças pagas de usuário (exclui gratuitas, de autoatendimento e desativadas)."""
    return [s for s in skus if s.applies_to == "User" and s.capability_status in PAID_STATUSES
            and s.purchased < FREE_SKU_UNIT_THRESHOLD]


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
    paid = paid_skus(skus)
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
    received: dict[int, int] = {}
    for snap in snapshots:
        by_user.setdefault(snap.user_id, {})[snap.service] = snap.last_activity_date
        if snap.service == "email":
            received[snap.user_id] = _received(snap.metrics)
    logins = last_logins(db, tenant_id)
    rows = []
    for user in users:
        login = max((logins[k] for k in {user.upn.lower(), (user.email or "").lower()} if k in logins), default=None)
        last = {service: by_user.get(user.id, {}).get(service) for service in SERVICES}
        dates = [d for d in (*last.values(), login) if d is not None]
        last_any = max(dates) if dates else None
        got = received.get(user.id, 0)
        rows.append(UserRow(user.id, user.display_name or user.upn, user.email or user.upn, user.department,
                            last, last_any, classify(last_any, report_date, inactive_days, got), got, login))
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
    receive_only = sum(1 for r in rows if r.status == STATUS_RECEIVE_ONLY)
    return Overview(report_date, len(rows), active_7, active_30, inactive, license_totals(db, tenant_id),
                    latest_job(db, tenant_id), receive_only)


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
    Column("Teams", 13, "date"), Column("Último login", 13, "date"), Column("Qualquer atividade", 15, "date"),
    Column("Situação", 12, tone=tone_by_value({STATUS_ACTIVE: "ok", STATUS_RECEIVE_ONLY: "info", STATUS_INACTIVE: "warn"})),
]


def export_xlsx(rows: list[UserRow], report: Report) -> bytes:
    return to_xlsx(report, EXPORT_COLUMNS, (
        [r.name, r.email, r.department, *(r.last[s] for s in SERVICES), r.last_login, r.last_any, r.status] for r in rows))
