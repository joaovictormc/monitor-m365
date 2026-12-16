"""Coleta da saúde do ambiente: armazenamento, apps de e-mail e contas; depois avalia os alertas.

Usa só permissões que o app já tem: Reports.Read.All (relatórios) e User.Read.All (contas, opcional).
Sem User.Read.All a parte de contas fica de fora e o restante segue.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.db import Database
from app.core.graph_client import (
    HEALTH_REPORT_PERIODS,
    ROLE_USER_READ_ALL,
    DirectoryUser,
    GraphError,
    Report,
)
from app.core.jobs import GraphFactory, TenantCollector, TenantRef
from app.core.models import Tenant
from app.modules.audit.models import FileEvent
from app.modules.health.models import (
    DirectoryAccount,
    EmailAppUsage,
    MailboxUsage,
    StorageUsage,
)
from app.modules.health.notify import AlertNotifier
from app.modules.health.reports import ParsedHealth, parse_health
from app.modules.health.rules import evaluate, sync_alerts
from app.modules.permissions.models import PermissionEvent

logger = logging.getLogger(__name__)

JOB_HEALTH = "health_collection"
ACCOUNTS_OK = "ok"
ACCOUNTS_NO_PERMISSION = "sem permissão User.Read.All"


@dataclass(frozen=True)
class HealthFetch:
    csv_by_report: dict[Report, str]
    accounts: list[DirectoryUser] | None
    accounts_status: str


class HealthCollector(TenantCollector):
    JOB = JOB_HEALTH
    LABEL = "Coleta da saúde do ambiente"

    def __init__(self, database: Database, graph_factory: GraphFactory,
                 notifier: AlertNotifier | None = None) -> None:
        super().__init__(database, graph_factory)
        self._notifier = notifier

    async def _run(self, tenant: TenantRef, job_run_id: int) -> dict[str, Any]:
        fetched = await self._fetch(tenant.entra_tenant_id)
        parsed = parse_health(fetched.csv_by_report)
        details = await asyncio.to_thread(self._persist, tenant.id, job_run_id, parsed, fetched)
        if self._notifier is not None:
            # Falha no e-mail não derruba a coleta: o envio fica registrado em job_runs à parte
            outcome = await self._notifier.send_new_critical(tenant.id)
            details["aviso_critico"] = outcome.message
        return details

    async def _fetch(self, entra_tenant_id: str) -> HealthFetch:
        async with self._graph.open(entra_tenant_id) as graph:
            csv_by_report = {report: await graph.get_report_csv(report, period)
                             for report, period in HEALTH_REPORT_PERIODS.items()}
            roles = await asyncio.to_thread(graph.granted_app_roles)
            if ROLE_USER_READ_ALL not in roles:
                return HealthFetch(csv_by_report, None, ACCOUNTS_NO_PERMISSION)
            try:
                return HealthFetch(csv_by_report, await graph.list_users(), ACCOUNTS_OK)
            except GraphError as exc:
                logger.warning("Leitura das contas falhou; coleta segue sem contas: %s", exc)
                return HealthFetch(csv_by_report, None, f"erro: {str(exc)[:200]}")

    def _persist(self, tenant_id: int, job_run_id: int, parsed: ParsedHealth, fetched: HealthFetch) -> dict:
        now = datetime.now(UTC)
        with self._db.session() as session:
            if parsed.report_date is not None:
                _replace_reports(session, tenant_id, job_run_id, parsed)
            if fetched.accounts is not None:
                _replace_accounts(session, tenant_id, fetched.accounts, now)
            tenant = session.get(Tenant, tenant_id)
            inactive_days = tenant.inactive_days if tenant else 30
            result = sync_alerts(session, tenant_id, evaluate(session, tenant_id, inactive_days, now), now)
            session.commit()
        return {
            "report_date": parsed.report_date.isoformat() if parsed.report_date else None,
            "mailboxes": len(parsed.mailboxes),
            "sites": sum(1 for s in parsed.storage if s.kind == "sharepoint"),
            "onedrives": sum(1 for s in parsed.storage if s.kind == "onedrive"),
            "email_apps": len(parsed.email_apps),
            "accounts": fetched.accounts_status,
            "alerts_open": result.open_total,
            "alerts_new": result.opened,
            "alerts_resolved": result.resolved,
        }


def _replace_reports(session: Session, tenant_id: int, job_run_id: int, parsed: ParsedHealth) -> None:
    """Uma foto por data de referência: coletar duas vezes no mesmo dia substitui a anterior."""
    day = parsed.report_date
    for model in (MailboxUsage, StorageUsage, EmailAppUsage):
        session.execute(delete(model).where(model.tenant_id == tenant_id, model.report_date == day))
    session.add_all(MailboxUsage(
        tenant_id=tenant_id, report_date=day, upn=m.upn, display_name=m.display_name,
        last_activity_date=m.last_activity_date, item_count=m.item_count, storage_used=m.storage_used,
        warning_quota=m.warning_quota, send_quota=m.send_quota, send_receive_quota=m.send_receive_quota,
        has_archive=m.has_archive, job_run_id=job_run_id,
    ) for m in parsed.mailboxes if not m.is_deleted)
    known_urls = site_urls_from_audit(session, tenant_id)
    session.add_all(StorageUsage(
        tenant_id=tenant_id, report_date=day, kind=s.kind, site_id=s.site_id,
        site_url=_site_url(s.site_url, s.site_id, known_urls), owner_name=s.owner_name,
        owner_upn=s.owner_upn, last_activity_date=s.last_activity_date, file_count=s.file_count,
        active_file_count=s.active_file_count, storage_used=s.storage_used, storage_allocated=s.storage_allocated,
        template=s.template, job_run_id=job_run_id,
    ) for s in parsed.storage if not s.is_deleted)
    session.add_all(EmailAppUsage(
        tenant_id=tenant_id, report_date=day, upn=a.upn, display_name=a.display_name,
        last_activity_date=a.last_activity_date, apps=list(a.apps), job_run_id=job_run_id,
    ) for a in parsed.email_apps)
    session.flush()


def _site_url(reported: str | None, site_id: str | None, known: dict[str, str]) -> str | None:
    url = reported or known.get(site_id or "")
    return url[:1000] if url else None


def site_urls_from_audit(session: Session, tenant_id: int) -> dict[str, str]:
    """Site Id -> endereço, a partir dos registros de auditoria já guardados (campos Site e SiteUrl).

    Lê só o registro mais recente de cada site, então o custo não cresce com o volume do log.
    """
    found: dict[str, str] = {}
    for model in (FileEvent, PermissionEvent):
        latest = (select(func.max(model.id)).where(model.tenant_id == tenant_id, model.site_url.is_not(None))
                  .group_by(model.site_url))
        for data in session.scalars(select(model.audit_data).where(model.id.in_(latest))):
            site_id, url = (data or {}).get("Site"), (data or {}).get("SiteUrl")
            if isinstance(site_id, str) and isinstance(url, str) and url.startswith("https://"):
                found.setdefault(site_id.lower(), url.rstrip("/"))
    return found


def _replace_accounts(session: Session, tenant_id: int, accounts: list[DirectoryUser], now: datetime) -> None:
    existing = {a.entra_id: a for a in session.scalars(
        select(DirectoryAccount).where(DirectoryAccount.tenant_id == tenant_id))}
    seen = set()
    for user in accounts:
        if not user.entra_id:
            continue
        seen.add(user.entra_id)
        account = existing.get(user.entra_id)
        if account is None:
            account = DirectoryAccount(tenant_id=tenant_id, entra_id=user.entra_id)
            session.add(account)
        account.upn = user.upn
        account.display_name = user.display_name
        account.mail = user.mail
        account.account_enabled = user.account_enabled
        account.user_type = user.user_type
        account.license_count = user.license_count
        account.created_at = user.created_at
        account.password_changed_at = user.password_changed_at
        account.external_user_state = user.external_user_state
        account.collected_at = now
    for entra_id, account in existing.items():
        if entra_id not in seen:
            session.delete(account)  # conta excluída do Entra
    session.flush()
