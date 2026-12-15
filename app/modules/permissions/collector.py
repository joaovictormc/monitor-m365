"""Coleta do módulo 3 (só leitura), por cliente.

1. Membros dos grupos de setor escolhidos em Configurações (GET /groups/{id}/members, GroupMember.Read.All).
   Cada coleta compara com a anterior: quem entrou ganha um período novo e quem saiu tem o período encerrado.
2. Eventos de compartilhamento e permissão dos sites monitorados, pelo log de auditoria
   (AuditLogsQuery-SharePoint.Read.All), com a mesma busca do módulo 2.

Cada parte roda se a permissão dela foi concedida; sem nenhuma das duas, a coleta é pulada.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import Database, utcnow
from app.core.graph_client import (
    ROLE_AUDIT_SHAREPOINT,
    ROLE_GROUP_MEMBER_READ,
    AuditRecord,
    GraphGateway,
    GraphError,
    GroupMember,
    GroupNotFound,
)
from app.core.jobs import GraphFactory, SkipCollection, TenantCollector, TenantRef
from app.modules.audit.collector import normalize_upn
from app.modules.audit.paths import data_get, matching_site, site_of
from app.modules.audit.search import FIRST_WINDOW, POLL_START_SECONDS, QUERY_TIMEOUT, AuditSearch, SearchResult, SearchSpec
from app.modules.permissions.models import GroupMembership, PermissionEvent, SectorGroup
from app.modules.permissions.operations import PERMISSION_OPERATIONS, PERMISSION_RECORD_TYPES
from app.modules.permissions.parsing import parse_permission

logger = logging.getLogger(__name__)

JOB_PERMISSIONS = "permissions_collection"
PERMISSION_SEARCH = SearchSpec("permissions", PERMISSION_RECORD_TYPES, PERMISSION_OPERATIONS)
OUTSIDE_SITES_SHOWN = 10
MISSING_PERMISSIONS = (f"Faltam as permissões de aplicativo {ROLE_GROUP_MEMBER_READ} (grupos de setor) e "
                       f"{ROLE_AUDIT_SHAREPOINT} (eventos de permissão), com consentimento de administrador.")


@dataclass
class MembershipChanges:
    groups: int = 0
    members: int = 0
    joined: int = 0
    left: int = 0
    missing_groups: list[str] = field(default_factory=list)


@dataclass
class EventsStored:
    stored: int = 0
    outside: Counter[str] = field(default_factory=Counter)
    operations: Counter[str] = field(default_factory=Counter)


class PermissionsCollector(TenantCollector):
    JOB = JOB_PERMISSIONS
    LABEL = "Coleta de permissões"

    def __init__(self, database: Database, graph_factory: GraphFactory, *, sleep: Any = asyncio.sleep,
                 poll_start: float = POLL_START_SECONDS, timeout: timedelta = QUERY_TIMEOUT,
                 first_window: timedelta = FIRST_WINDOW) -> None:
        super().__init__(database, graph_factory)
        self._search = AuditSearch(database, sleep=sleep, poll_start=poll_start, timeout=timeout,
                                   first_window=first_window)

    async def _run(self, tenant: TenantRef, job_run_id: int) -> dict[str, Any]:
        details: dict[str, Any] = {}
        async with self._graph.open(tenant.entra_tenant_id) as graph:
            roles = await asyncio.to_thread(graph.granted_app_roles)
            can_groups, can_audit = ROLE_GROUP_MEMBER_READ in roles, ROLE_AUDIT_SHAREPOINT in roles
            if not can_groups and not can_audit:
                raise SkipCollection(MISSING_PERMISSIONS)
            if can_groups:
                details.update(await self._collect_members(graph, tenant))
            else:
                details["groups_skipped"] = f"Falta a permissão {ROLE_GROUP_MEMBER_READ}"
            found = await self._search.run(graph, tenant, job_run_id, PERMISSION_SEARCH) if can_audit else None
        if found is None:
            details["events_skipped"] = f"Falta a permissão {ROLE_AUDIT_SHAREPOINT}"
            return details
        result = await asyncio.to_thread(self._persist_events, tenant, job_run_id, found)
        details.update({
            "window_start": found.start.isoformat(), "window_end": found.end.isoformat(),
            "query_id": found.state.query_id, "records_received": len(found.records), "new_events": result.stored,
            "outside_monitored_sites": sum(result.outside.values()),
            "outside_sites": dict(result.outside.most_common(OUTSIDE_SITES_SHOWN)),
            "operations": dict(result.operations), "record_limit_exceeded": found.state.record_limit_exceeded,
        })
        return details

    # ---------- Grupos de setor ----------

    async def _collect_members(self, graph: GraphGateway, tenant: TenantRef) -> dict[str, Any]:
        groups = await asyncio.to_thread(self._sector_groups, tenant.id)
        fetched: dict[str, list[GroupMember] | None] = {}
        failed: dict[str, str] = {}
        for group_id in groups:
            try:
                fetched[group_id] = await graph.list_group_members(group_id)
            except GroupNotFound:
                fetched[group_id] = None
            except GraphError as exc:  # grupo não atualizado nesta coleta: membros ficam como estavam
                logger.warning("Membros do grupo %s não lidos: %s", group_id, exc)
                failed[group_id] = str(exc)[:300]
        changes = await asyncio.to_thread(self._persist_members, tenant.id, fetched)
        return {"sector_groups": changes.groups, "members": changes.members, "members_joined": changes.joined,
                "members_left": changes.left, "missing_groups": changes.missing_groups,
                "groups_not_updated": failed}

    def _sector_groups(self, tenant_id: int) -> list[str]:
        with self._db.session() as session:
            return list(session.scalars(select(SectorGroup.entra_group_id).where(SectorGroup.tenant_id == tenant_id)
                                        .order_by(SectorGroup.display_name)))

    def _persist_members(self, tenant_id: int, fetched: dict[str, list[GroupMember] | None]) -> MembershipChanges:
        now = utcnow()
        changes = MembershipChanges()
        with self._db.session() as session:
            for group_id, members in fetched.items():
                group = session.scalar(select(SectorGroup).where(SectorGroup.tenant_id == tenant_id,
                                                                 SectorGroup.entra_group_id == group_id))
                if group is None:  # removido de Configurações durante a coleta
                    continue
                group.missing = members is None
                if members is None:
                    changes.missing_groups.append(group.display_name)
                    continue
                changes.groups += 1
                changes.members += len(members)
                joined, left = sync_memberships(session, tenant_id, group_id, members, now)
                changes.joined += joined
                changes.left += left
            session.commit()
        return changes

    # ---------- Eventos ----------

    def _persist_events(self, tenant: TenantRef, job_run_id: int, found: SearchResult) -> EventsStored:
        with self._db.session() as session:
            result = store_permission_events(session, tenant, job_run_id, found.records)
            AuditSearch.mark_succeeded(session, found, result.stored)
            session.commit()
        return result


def sync_memberships(session: Session, tenant_id: int, group_id: str, members: list[GroupMember],
                     now: datetime) -> tuple[int, int]:
    """Atualiza os períodos abertos do grupo com a lista atual. Devolve (entraram, saíram).

    Na primeira coleta do grupo, todos entram como baseline (a data real de entrada é desconhecida).
    """
    open_rows = {row.member_id: row for row in session.scalars(select(GroupMembership).where(
        GroupMembership.tenant_id == tenant_id, GroupMembership.entra_group_id == group_id,
        GroupMembership.removed_at.is_(None)))}
    first_time = session.scalar(select(GroupMembership.id).where(
        GroupMembership.tenant_id == tenant_id, GroupMembership.entra_group_id == group_id).limit(1)) is None
    current = {m.member_id: m for m in members}
    joined = 0
    for member_id, member in current.items():
        row = open_rows.get(member_id)
        if row is None:
            session.add(GroupMembership(
                tenant_id=tenant_id, entra_group_id=group_id, member_id=member_id, member_type=member.member_type,
                display_name=member.display_name, upn=normalize_upn(member.upn or member.mail),
                baseline=first_time, first_seen_at=now, last_seen_at=now))
            joined += 0 if first_time else 1
        else:
            row.last_seen_at = now
            row.display_name = member.display_name
            row.upn = normalize_upn(member.upn or member.mail)
    left = 0
    for member_id, row in open_rows.items():
        if member_id not in current:
            row.removed_at = now
            left += 1
    return joined, left


def store_permission_events(session: Session, tenant: TenantRef, job_run_id: int,
                            records: list[AuditRecord]) -> EventsStored:
    """Grava os eventos novos dos sites monitorados (todos, se nenhum site estiver configurado)."""
    sites = list(tenant.monitored_sites)
    ids = sorted({r.record_id for r in records})
    existing: set[str] = set()
    for i in range(0, len(ids), 500):
        existing.update(session.scalars(select(PermissionEvent.record_id).where(
            PermissionEvent.tenant_id == tenant.id, PermissionEvent.record_id.in_(ids[i:i + 500]))))
    result = EventsStored()
    for record in records:
        result.operations[record.operation] += 1
        if record.record_id in existing or record.operation not in PERMISSION_OPERATIONS or not record.object_id:
            continue
        if sites and matching_site(_site_or_object(record), sites) is None:
            result.outside[site_of(record.object_id, record.data) or "?"] += 1
            continue
        fields = parse_permission(record.object_id, record.data)
        client_ip = data_get(record.data, "ClientIP")
        session.add(PermissionEvent(
            tenant_id=tenant.id, record_id=record.record_id, occurred_at=record.created,
            operation=record.operation, user_upn=normalize_upn(record.user_upn),
            client_ip=record.client_ip or (client_ip if isinstance(client_ip, str) and client_ip else None),
            object_id=record.object_id, site_url=fields.site_url, item_type=fields.item_type,
            item_path=fields.item_path, library=fields.library, item_name=fields.item_name,
            target_name=fields.target_name, target_type=fields.target_type, permission=fields.permission,
            sharepoint_group=fields.sharepoint_group, sharing_id=fields.sharing_id, audit_data=record.data,
            job_run_id=job_run_id))
        existing.add(record.record_id)
        result.stored += 1
    return result


def _site_or_object(record: AuditRecord) -> str:
    """Endereço usado para saber se o evento é de um site monitorado: o SiteUrl, quando vier."""
    site = data_get(record.data, "SiteUrl")
    return site if isinstance(site, str) and site else (record.object_id or "")
