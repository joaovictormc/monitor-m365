"""Regras de banco das alterações do módulo 3 (só técnicos da LAB, com o token delegado de quem age).

Tudo é filtrado pelo cliente da sessão: o navegador manda só ids internos (evento, grupo, usuário, período de
membro), e cada id é conferido contra o tenant_id antes de qualquer chamada ao Graph.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.audit.collector import normalize_upn
from app.modules.permissions.models import GroupMembership, PermissionEvent, SectorGroup
from app.modules.usage.models import M365User

# Itens cujo acesso pode ser alterado pela API de arquivos (bibliotecas e sites ficam no SharePoint)
ACTIONABLE_ITEM_TYPES = frozenset({"File", "Folder"})
# A API não altera membros de grupos de distribuição nem de segurança com e-mail
MANAGEABLE_GROUP_KINDS = frozenset({"m365", "security"})


@dataclass(frozen=True)
class ItemTarget:
    event_id: int
    site_url: str
    library: str
    item_path: str
    item_name: str | None
    item_type: str


def item_target(db: Session, tenant_id: int, event_id: int) -> tuple[PermissionEvent, ItemTarget | None] | None:
    """None se o evento não existe ou é de outro cliente. ItemTarget None se o item não é pasta/arquivo."""
    event = db.scalar(select(PermissionEvent).where(PermissionEvent.id == event_id,
                                                    PermissionEvent.tenant_id == tenant_id))
    if event is None:
        return None
    if event.item_type not in ACTIONABLE_ITEM_TYPES or not (event.site_url and event.library and event.item_path):
        return event, None
    return event, ItemTarget(event.id, event.site_url, event.library, event.item_path, event.item_name,
                             event.item_type)


def sector_group(db: Session, tenant_id: int, group_id: int) -> SectorGroup | None:
    return db.scalar(select(SectorGroup).where(SectorGroup.id == group_id, SectorGroup.tenant_id == tenant_id))


def can_manage(group: SectorGroup) -> bool:
    return not group.missing and group.group_kind in MANAGEABLE_GROUP_KINDS


def candidate_users(db: Session, tenant_id: int, group: SectorGroup) -> list[M365User]:
    """Pessoas do ambiente (módulo 1) que ainda não são membros do grupo."""
    members = set(db.scalars(select(GroupMembership.member_id).where(
        GroupMembership.tenant_id == tenant_id, GroupMembership.entra_group_id == group.entra_group_id,
        GroupMembership.removed_at.is_(None))))
    users = db.scalars(select(M365User).where(M365User.tenant_id == tenant_id, M365User.is_deleted.is_(False),
                                              M365User.entra_id.is_not(None)))
    return sorted((u for u in users if u.entra_id not in members),
                  key=lambda u: (u.display_name or u.upn).lower())


def user_for_add(db: Session, tenant_id: int, user_id: int) -> M365User | None:
    return db.scalar(select(M365User).where(M365User.id == user_id, M365User.tenant_id == tenant_id,
                                            M365User.is_deleted.is_(False), M365User.entra_id.is_not(None)))


def active_membership(db: Session, tenant_id: int, group: SectorGroup, membership_id: int) -> GroupMembership | None:
    return db.scalar(select(GroupMembership).where(
        GroupMembership.id == membership_id, GroupMembership.tenant_id == tenant_id,
        GroupMembership.entra_group_id == group.entra_group_id, GroupMembership.removed_at.is_(None)))


def record_member_added(db: Session, tenant_id: int, group: SectorGroup, user: M365User,
                        now: datetime | None = None) -> None:
    """Abre o período de membro na hora (a próxima coleta só confirma)."""
    now = now or datetime.now(UTC)
    exists = db.scalar(select(GroupMembership.id).where(
        GroupMembership.tenant_id == tenant_id, GroupMembership.entra_group_id == group.entra_group_id,
        GroupMembership.member_id == user.entra_id, GroupMembership.removed_at.is_(None)))
    if exists is None:
        db.add(GroupMembership(tenant_id=tenant_id, entra_group_id=group.entra_group_id, member_id=user.entra_id,
                               member_type="user", display_name=user.display_name,
                               upn=normalize_upn(user.upn or user.email), baseline=False,
                               first_seen_at=now, last_seen_at=now))


def record_member_removed(membership: GroupMembership, now: datetime | None = None) -> None:
    membership.removed_at = now or datetime.now(UTC)
