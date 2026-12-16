"""Coleta do módulo 1: relatórios de uso (D30), licenças e setor, por cliente (base em app.core.jobs)."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.graph_client import (
    ROLE_USER_READ_ALL,
    USAGE_REPORTS,
    DirectoryUser,
    GraphError,
    GraphGateway,
    Report,
    SkuInfo,
)
from app.core.jobs import CollectionOutcome, GraphFactory, TenantCollector, TenantRef
from app.core.models import Tenant
from app.modules.usage.models import LicenseSnapshot, M365User, UsageSnapshot
from app.modules.usage.reports import ParsedUsage, combine_reports

logger = logging.getLogger(__name__)

JOB_USAGE = "usage_collection"
# CollectionOutcome e GraphFactory vêm da base e continuam importáveis daqui
__all__ = ["JOB_USAGE", "CollectionOutcome", "GraphFactory", "UsageCollector"]
# Situação da leitura de setores, gravada em job_runs.details["departments"]
DEPARTMENT_OK = "ok"
DEPARTMENT_NO_PERMISSION = "sem permissão User.Read.All"
DEPARTMENT_ERROR = "erro"


@dataclass(frozen=True)
class FetchResult:
    csv_by_report: dict[Report, str]
    skus: list[SkuInfo]
    directory: list[DirectoryUser] | None  # None: setor não lido nesta coleta
    department_status: str


class UsageCollector(TenantCollector):
    JOB = JOB_USAGE
    LABEL = "Coleta de uso"

    async def _run(self, tenant: TenantRef, job_run_id: int) -> dict[str, Any]:
        fetched = await self._fetch(tenant.entra_tenant_id)
        parsed = combine_reports(fetched.csv_by_report)
        return await asyncio.to_thread(self._persist, tenant.id, job_run_id, parsed, fetched)

    # ---------- Graph ----------

    async def _fetch(self, entra_tenant_id: str) -> FetchResult:
        async with self._graph.open(entra_tenant_id) as graph:
            # Sequencial de propósito: poucas chamadas e menos chance de throttling
            csv_by_report = {report: await graph.get_report_csv(report) for report in USAGE_REPORTS}
            skus = await graph.list_subscribed_skus()
            directory, department_status = await self._fetch_directory(graph)
        return FetchResult(csv_by_report, skus, directory, department_status)

    async def _fetch_directory(self, graph: GraphGateway) -> tuple[list[DirectoryUser] | None, str]:
        """Setor é opcional: sem User.Read.All (ou com erro) a coleta segue e o setor não é alterado."""
        roles = await asyncio.to_thread(graph.granted_app_roles)
        if ROLE_USER_READ_ALL not in roles:
            return None, DEPARTMENT_NO_PERMISSION
        try:
            return await graph.list_users(), DEPARTMENT_OK
        except GraphError as exc:
            logger.warning("Leitura de setores falhou; coleta segue sem setor: %s", exc)
            return None, f"{DEPARTMENT_ERROR}: {str(exc)[:200]}"

    # ---------- Banco (executado em thread) ----------

    def _persist(self, tenant_id: int, job_run_id: int, parsed: ParsedUsage, fetched: FetchResult) -> dict:
        with self._db.session() as session:
            users = _upsert_users(session, tenant_id, parsed)
            with_department = _apply_directory(users, fetched.directory) if fetched.directory is not None else 0
            snapshots = _upsert_usage(session, tenant_id, job_run_id, parsed, users)
            licenses = _upsert_licenses(session, tenant_id, job_run_id, fetched.skus, datetime.now(UTC).date())
            tenant = session.get(Tenant, tenant_id)
            if tenant is not None:
                tenant.reports_names_concealed = parsed.names_concealed
            session.commit()
        return {
            "report_date": parsed.report_date.isoformat(),
            "users": len(users),
            "usage_snapshots": snapshots,
            "license_skus": licenses,
            "names_concealed": parsed.names_concealed,
            "departments": fetched.department_status,
            "users_with_department": with_department,
        }


def _upsert_users(session: Session, tenant_id: int, parsed: ParsedUsage) -> dict[str, M365User]:
    existing = {
        u.upn.lower(): u for u in session.scalars(select(M365User).where(M365User.tenant_id == tenant_id))
    }
    result: dict[str, M365User] = {}
    for key, usage in parsed.users.items():
        user = existing.get(key)
        if user is None:
            user = M365User(tenant_id=tenant_id, upn=usage.upn)
            session.add(user)
        user.display_name = usage.display_name or user.display_name
        user.email = usage.upn if "@" in usage.upn else user.email
        user.entra_id = usage.entra_id or user.entra_id
        user.is_deleted = usage.is_deleted
        user.assigned_products = usage.assigned_products
        if user.last_seen_report_date is None or parsed.report_date >= user.last_seen_report_date:
            user.last_seen_report_date = parsed.report_date
        result[key] = user
    session.flush()
    return result


def _apply_directory(users: dict[str, M365User], directory: list[DirectoryUser]) -> int:
    """Setor atual de cada usuário do relatório, casando pelo UPN. Retorna quantos têm setor."""
    by_upn = {d.upn.lower(): d for d in directory}
    count = 0
    for key, user in users.items():
        entry = by_upn.get(key)
        if entry is None:
            continue  # ex.: nomes ocultos (hash) ou usuário já excluído do diretório
        user.department = entry.department
        user.entra_id = user.entra_id or entry.entra_id or None
        user.display_name = user.display_name or entry.display_name
        count += entry.department is not None
    return count


def _upsert_usage(
    session: Session, tenant_id: int, job_run_id: int, parsed: ParsedUsage, users: dict[str, M365User]
) -> int:
    existing = {
        (s.user_id, s.service): s
        for s in session.scalars(
            select(UsageSnapshot).where(
                UsageSnapshot.tenant_id == tenant_id, UsageSnapshot.report_date == parsed.report_date
            )
        )
    }
    count = 0
    for key, usage in parsed.users.items():
        user = users[key]
        for service, activity in usage.services.items():
            snapshot = existing.get((user.id, service))
            if snapshot is None:
                snapshot = UsageSnapshot(tenant_id=tenant_id, user_id=user.id, report_date=parsed.report_date,
                                         service=service)
                session.add(snapshot)
            snapshot.last_activity_date = activity.last_activity_date
            snapshot.metrics = activity.metrics
            snapshot.job_run_id = job_run_id
            snapshot.collected_at = utcnow()
            count += 1
    return count


def _upsert_licenses(
    session: Session, tenant_id: int, job_run_id: int, skus: list[SkuInfo], snapshot_date: date
) -> int:
    existing = {
        s.sku_id: s
        for s in session.scalars(
            select(LicenseSnapshot).where(
                LicenseSnapshot.tenant_id == tenant_id, LicenseSnapshot.snapshot_date == snapshot_date
            )
        )
    }
    for sku in skus:
        snap = existing.get(sku.sku_id)
        if snap is None:
            snap = LicenseSnapshot(tenant_id=tenant_id, sku_id=sku.sku_id, snapshot_date=snapshot_date)
            session.add(snap)
        snap.sku_part_number = sku.sku_part_number
        snap.purchased = sku.purchased
        snap.assigned = sku.assigned
        snap.suspended = sku.suspended
        snap.warning = sku.warning
        snap.capability_status = sku.capability_status
        snap.applies_to = sku.applies_to
        snap.job_run_id = job_run_id
        snap.collected_at = utcnow()
    return len(skus)
