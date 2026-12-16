"""Consultas da tela Saúde do ambiente. Toda função recebe tenant_id explícito e filtra por ele."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import jobs
from app.core.models import JobRun
from app.modules.health.collector import JOB_HEALTH
from app.modules.health.models import (
    DirectoryAccount,
    EmailAppUsage,
    HealthAlert,
    MailboxUsage,
    StorageUsage,
)
from app.modules.health.notify import JOB_ALERTS_EMAIL
from app.modules.health.rules import (
    latest_health_date,
    open_alerts,
    sharepoint_licenses,
    sharepoint_quota,
)
from app.modules.usage import service as usage

OLD_PASSWORD_DAYS = 365
EMAIL_APP_LABELS = {
    "Outlook For Web": "Outlook na web", "Outlook For Windows": "Outlook (Windows)", "Outlook For Mac": "Outlook (Mac)",
    "Outlook For Mobile": "Outlook no celular", "Other For Mobile": "Outro app no celular", "Mail For Mac": "Mail (Mac)",
    "POP3 App": "POP3", "IMAP4 App": "IMAP", "SMTP App": "SMTP",
}


@dataclass(frozen=True)
class Usage:
    label: str
    detail: str | None
    used: int | None
    limit: int | None
    last_activity: date | None = None

    @property
    def ratio(self) -> float | None:
        return (self.used or 0) / self.limit if self.limit else None


@dataclass(frozen=True)
class StorageSummary:
    used: int
    quota: int
    licenses: int
    estimated: bool = False

    @property
    def ratio(self) -> float:
        return self.used / self.quota if self.quota else 0.0


@dataclass(frozen=True)
class HealthPage:
    report_date: date | None
    alerts: list[HealthAlert]
    sharepoint: StorageSummary | None
    sites: list[Usage]
    mailboxes: list[Usage]
    onedrives: list[Usage]
    free_licenses: int
    guests: list[DirectoryAccount]
    blocked_licensed: list[DirectoryAccount]
    old_passwords: list[DirectoryAccount]
    email_apps: list[tuple[str, str, list[str]]]  # nome, upn, apps
    accounts_loaded: bool
    last_job: JobRun | None
    last_email: JobRun | None

    @property
    def app_counts(self) -> list[tuple[str, int]]:
        """Quantas contas usaram cada app, do mais usado ao menos usado."""
        counts: dict[str, int] = {}
        for _name, _upn, apps in self.email_apps:
            for app in apps:
                counts[app] = counts.get(app, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))

    @property
    def without_app(self) -> list[tuple[str, str, list[str]]]:
        return [row for row in self.email_apps if not row[2]]


def _by_ratio(items: list[Usage]) -> list[Usage]:
    return sorted(items, key=lambda u: (u.ratio is None, -(u.ratio or 0), -(u.used or 0)))


def page(db: Session, tenant_id: int, now: datetime | None = None) -> HealthPage:
    now = now or datetime.now(UTC)
    mail_date = latest_health_date(db, tenant_id, MailboxUsage)
    storage_date = latest_health_date(db, tenant_id, StorageUsage)
    mailboxes = [Usage(m.display_name or m.upn, m.upn, m.storage_used, m.send_quota, m.last_activity_date)
                 for m in db.scalars(select(MailboxUsage).where(MailboxUsage.tenant_id == tenant_id,
                                                                MailboxUsage.report_date == mail_date))]
    storage = list(db.scalars(select(StorageUsage).where(StorageUsage.tenant_id == tenant_id,
                                                         StorageUsage.report_date == storage_date)))
    totals = usage.license_totals(db, tenant_id)
    sites = sorted((Usage(_site_label(s), s.site_url or s.owner_upn, s.storage_used, None, s.last_activity_date)
                    for s in storage if s.kind == "sharepoint"), key=lambda u: -(u.used or 0))
    onedrives = [Usage(s.owner_name or s.owner_upn or s.site_url or "—", s.owner_upn, s.storage_used,
                       s.storage_allocated, s.last_activity_date) for s in storage if s.kind == "onedrive"]
    summary = None
    licenses, estimated = sharepoint_licenses(totals)
    if storage_date is not None and licenses > 0:
        summary = StorageSummary(sum(s.used or 0 for s in sites), sharepoint_quota(licenses), licenses, estimated)

    accounts = list(db.scalars(select(DirectoryAccount).where(DirectoryAccount.tenant_id == tenant_id)))
    cutoff = now - timedelta(days=OLD_PASSWORD_DAYS)
    old_passwords = [a for a in accounts if a.user_type != "Guest" and a.account_enabled and a.password_changed_at
                     and _aware(a.password_changed_at) < cutoff]
    app_date = db.scalar(select(EmailAppUsage.report_date).where(EmailAppUsage.tenant_id == tenant_id)
                         .order_by(EmailAppUsage.report_date.desc()).limit(1))
    apps = [(a.display_name or a.upn, a.upn, [EMAIL_APP_LABELS.get(x, x) for x in a.apps])
            for a in db.scalars(select(EmailAppUsage).where(EmailAppUsage.tenant_id == tenant_id,
                                                            EmailAppUsage.report_date == app_date))]
    return HealthPage(
        report_date=max([d for d in (mail_date, storage_date) if d], default=None),
        alerts=open_alerts(db, tenant_id),
        sharepoint=summary,
        sites=sorted(sites, key=lambda u: -(u.used or 0)),
        mailboxes=_by_ratio(mailboxes),
        onedrives=_by_ratio(onedrives),
        free_licenses=max(totals.purchased - totals.assigned, 0),
        guests=sorted((a for a in accounts if a.user_type == "Guest"),
                      key=lambda a: _aware(a.created_at) if a.created_at else now, reverse=True),
        blocked_licensed=[a for a in accounts if a.account_enabled is False and a.license_count > 0],
        old_passwords=sorted(old_passwords, key=lambda a: _aware(a.password_changed_at)),  # type: ignore[arg-type]
        email_apps=sorted(apps, key=lambda a: a[0].lower()),
        accounts_loaded=bool(accounts),
        last_job=jobs.latest_job(db, tenant_id, JOB_HEALTH),
        last_email=jobs.latest_job(db, tenant_id, JOB_ALERTS_EMAIL),
    )


def latest_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_HEALTH)


def latest_manual_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_HEALTH, manual_only=True)


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


OWNER_PREFIXES = ("Proprietários de ", "Proprietários do ", "Proprietários da ", "Owners of ")


def _site_name(url: str) -> str:
    path = url.rstrip("/").split("/")
    return path[-1] if len(path) > 3 else url


def _site_label(row: StorageUsage) -> str:
    """Nome do site: do endereço quando conhecido; senão do grupo dono (ex.: "Proprietários de Fiscal")."""
    if row.site_url:
        return _site_name(row.site_url)
    owner = row.owner_name or ""
    for prefix in OWNER_PREFIXES:
        if owner.startswith(prefix):
            return owner[len(prefix):] or owner
    return owner or f"Site {row.site_id or '—'}"
