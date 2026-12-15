"""Escolha dos grupos de setor (tela Configurações, só técnicos da LAB).

A lista vem do Entra na hora (GET /groups); só são aceitos ids que estão nela, então o formulário não consegue
gravar um grupo inventado. Toda mudança fica no audit_log.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import Principal
from app.core.graph_client import ROLE_GROUP_MEMBER_READ, DirectoryGroup, GraphError
from app.core.jobs import GraphFactory
from app.modules.permissions.models import GroupMembership, SectorGroup

MAX_SECTOR_GROUPS = 50
MISSING_GROUP_PERMISSION = (f"Para listar os grupos, conceda {ROLE_GROUP_MEMBER_READ} (aplicativo) com consentimento "
                            "de administrador e teste a conexão de novo.")


class SectorGroupsError(ValueError):
    """Seleção inválida (ex.: mais grupos que o limite): nada é gravado."""


class SectorGroupsUnavailable(Exception):
    """Sem permissão ou sem resposta do Entra: a tela mostra a mensagem."""


@dataclass(frozen=True)
class SaveResult:
    added: list[str]
    removed: list[str]


async def fetch_groups(graph_factory: GraphFactory, entra_tenant_id: str) -> list[DirectoryGroup]:
    try:
        async with graph_factory.open(entra_tenant_id) as graph:
            if ROLE_GROUP_MEMBER_READ not in graph.granted_app_roles():
                raise SectorGroupsUnavailable(MISSING_GROUP_PERMISSION)
            return await graph.list_groups()
    except GraphError as exc:
        raise SectorGroupsUnavailable(f"Não foi possível listar os grupos: {exc}") from exc


def selected_ids(session: Session, tenant_id: int) -> set[str]:
    return set(session.scalars(select(SectorGroup.entra_group_id).where(SectorGroup.tenant_id == tenant_id)))


def save_sector_groups(session: Session, principal: Principal, tenant_id: int, chosen: list[str],
                       live: list[DirectoryGroup]) -> SaveResult:
    """Grava a seleção feita na lista viva do Entra: ids fora dela são recusados. Só sai da seleção o grupo que
    estava na lista e foi desmarcado; um grupo que sumiu do Entra continua (marcado como não encontrado) até
    a LAB decidir. Grupos retirados perdem o histórico de membros. O commit fica com quem chama."""
    by_id = {g.group_id: g for g in live}
    wanted = [gid for gid in dict.fromkeys(chosen) if gid in by_id]
    current = {g.entra_group_id: g for g in session.scalars(select(SectorGroup).where(
        SectorGroup.tenant_id == tenant_id))}
    kept_missing = [gid for gid in current if gid not in by_id]
    if len(wanted) + len(kept_missing) > MAX_SECTOR_GROUPS:
        raise SectorGroupsError(f"Escolha no máximo {MAX_SECTOR_GROUPS} grupos de setor.")
    removed_ids = [gid for gid in current if gid in by_id and gid not in wanted]
    removed = [current[gid].display_name for gid in removed_ids]
    if removed_ids:
        session.execute(delete(GroupMembership).where(GroupMembership.tenant_id == tenant_id,
                                                      GroupMembership.entra_group_id.in_(removed_ids)))
        session.execute(delete(SectorGroup).where(SectorGroup.tenant_id == tenant_id,
                                                  SectorGroup.entra_group_id.in_(removed_ids)))
    added = []
    for gid in wanted:
        group = by_id[gid]
        row = current.get(gid)
        if row is None:
            session.add(SectorGroup(tenant_id=tenant_id, entra_group_id=gid, display_name=group.display_name,
                                    group_kind=group.kind))
            added.append(group.display_name)
        else:
            row.display_name, row.group_kind, row.missing = group.display_name, group.kind, False
    if added or removed:
        audit.record(session, principal, "sector_groups.update", tenant_id=tenant_id,
                     target=", ".join(sorted(by_id[g].display_name for g in wanted)) or "(nenhum da lista)",
                     details={"added": added, "removed": removed})
    return SaveResult(added, removed)
