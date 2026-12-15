"""Estado das permissões montado a partir dos eventos do log (funções puras).

Limite importante: o log só cobre os últimos 180 dias. O que foi configurado antes disso, ou herdado do site,
não aparece aqui; o painel mostra o que MUDOU no período, não uma varredura das permissões atuais (essa exigiria
Sites.FullControl.All, que a LAB decidiu não pedir).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from app.modules.permissions.models import PermissionEvent
from app.modules.permissions.operations import LINK_CREATED, LINK_KIND_LABELS, LINK_REMOVED

ITEM_LEVEL = frozenset({"File", "Folder"})


@dataclass(frozen=True)
class LibraryGrant:
    target: str
    target_type: str | None
    permission: str | None
    active: bool
    changed_at: datetime
    changed_by: str | None


@dataclass(frozen=True)
class LibraryAccess:
    site_url: str | None
    library: str  # nome exibido
    address: str  # endereço (chave)
    inheritance: str | None  # "separada" | "herdando" | None (sem evento no período)
    inheritance_at: datetime | None
    grants: tuple[LibraryGrant, ...]


@dataclass(frozen=True)
class ItemException:
    item_path: str
    item_type: str | None
    library: str | None
    item_name: str | None
    kind: str  # heranca | acesso | link | convite
    label: str
    target: str | None
    permission: str | None
    since: datetime
    by: str | None
    active: bool = True
    ended_at: datetime | None = None
    ended_by: str | None = None
    event_id: int | None = None  # evento que abriu a exceção (link para o histórico do item)


@dataclass
class _LibraryBuilder:
    inheritance: str | None = None
    inheritance_at: datetime | None = None
    grants: dict[str, LibraryGrant] = field(default_factory=dict)


def library_access(events: Iterable[PermissionEvent], titles: dict[str, str] | None = None) -> list[LibraryAccess]:
    """Por biblioteca (pelo endereço): se as permissões estão separadas do site e quem recebeu ou perdeu acesso
    direto. Os grupos internos de links de compartilhamento ficam de fora (o link já aparece nas exceções)."""
    titles = titles or {}
    libraries: dict[tuple[str, str], _LibraryBuilder] = {}
    names: dict[tuple[str, str], tuple[str | None, str]] = {}
    for e in _chronological(events):
        if e.item_type != "DocumentLibrary" or not e.library:
            continue
        key = ((e.site_url or "").casefold(), e.library.casefold())
        names.setdefault(key, (e.site_url, e.library))
        lib = libraries.setdefault(key, _LibraryBuilder())
        if e.operation == "SharingInheritanceBroken":
            lib.inheritance, lib.inheritance_at = "separada", e.occurred_at
        elif e.operation == "SharingInheritanceReset":
            lib.inheritance, lib.inheritance_at = "herdando", e.occurred_at
        elif e.operation in ("SharingSet", "SharingRevoked") and e.target_name and not is_link_group(e.target_name):
            previous = lib.grants.get(e.target_name.lower())
            active = e.operation == "SharingSet"
            permission = e.permission if active else (previous.permission if previous else None)
            lib.grants[e.target_name.lower()] = LibraryGrant(e.target_name, e.target_type, permission, active,
                                                             e.occurred_at, e.user_upn)
    return [LibraryAccess(names[key][0], titles.get(names[key][1], names[key][1]), names[key][1], b.inheritance,
                          b.inheritance_at,
                          tuple(sorted(b.grants.values(), key=lambda g: (not g.active, g.target.lower()))))
            for key, b in sorted(libraries.items(),
                                 key=lambda kv: (titles.get(names[kv[0]][1], names[kv[0]][1]).casefold(), kv[0][0]))]


def item_exceptions(events: Iterable[PermissionEvent]) -> list[ItemException]:
    """Exceções em pastas e arquivos: permissões separadas, acesso direto, links e convites.

    Uma exceção fica desfeita quando o item volta a herdar, o acesso é removido, o link é apagado ou o convite
    é cancelado. Mais recentes primeiro.
    """
    # Chave: (site, caminho sem diferenciar maiúsculas, tipo, alvo). O SharePoint não diferencia maiúsculas.
    open_: dict[tuple[str, str, str, str], ItemException] = {}
    closed: list[ItemException] = []

    def close(key: tuple[str, str, str, str], e: PermissionEvent) -> None:
        current = open_.pop(key, None)
        if current is not None:
            closed.append(replace(current, active=False, ended_at=e.occurred_at, ended_by=e.user_upn))

    for e in _chronological(events):
        if e.item_type not in ITEM_LEVEL or not e.item_path:
            continue
        site = (e.site_url or "").casefold()
        path = e.item_path.casefold()
        op = e.operation
        target = (e.target_name or "").casefold()
        if is_link_group(target):  # grupo interno criado pelo link: o link já é a exceção
            continue
        if op == "SharingInheritanceReset":
            for key in [k for k in open_ if k[:2] == (site, path)]:
                close(key, e)
        elif op == "SharingInheritanceBroken":
            _open(open_, (site, path, "heranca", ""), e, "heranca", "Permissões próprias", None)
        elif op == "SharingSet" and target:
            _open(open_, (site, path, "acesso", target), e, "acesso", "Acesso direto", e.target_name)
        elif op == "SharingRevoked" and target:
            close((site, path, "acesso", target), e)
        elif op in LINK_CREATED:
            _open(open_, (site, path, "link", e.sharing_id or e.record_id), e, "link",
                  LINK_KIND_LABELS.get(op, "Link"), None)
        elif op in LINK_REMOVED:
            by_id = (site, path, "link", e.sharing_id or "")
            key = by_id if by_id in open_ else _latest_open(open_, site, path, "link")
            if key is not None:
                close(key, e)
        elif op == "SharingInvitationCreated" and target:
            _open(open_, (site, path, "convite", target), e, "convite", "Convite", e.target_name)
        elif op == "SharingInvitationRevoked" and target:
            close((site, path, "convite", target), e)
    return sorted([*open_.values(), *closed], key=lambda x: (not x.active, -_ts(x.ended_at or x.since)))


def _open(open_: dict[tuple[str, str, str, str], ItemException], key: tuple[str, str, str, str], e: PermissionEvent,
          kind: str, label: str, target: str | None) -> None:
    current = open_.get(key)
    if current is not None:  # mudou a permissão de algo que já estava aberto: mantém a data de início
        # O mesmo link costuma vir em dois registros (SharingLinkCreated e CompanyLinkCreated): fica o rótulo
        # mais específico
        specific = label if current.label == "Link" else current.label
        open_[key] = replace(current, permission=e.permission or current.permission, label=specific)
        return
    open_[key] = ItemException(item_path=e.item_path or "", item_type=e.item_type, library=e.library, item_name=e.item_name,
                               kind=kind, label=label, target=target, permission=e.permission,
                               since=e.occurred_at, by=e.user_upn, event_id=e.id)


def _latest_open(open_: dict[tuple[str, str, str, str], ItemException], site: str, path: str,
                 kind: str) -> tuple[str, str, str, str] | None:
    keys = [k for k in open_ if k[:3] == (site, path, kind)]
    return max(keys, key=lambda k: _ts(open_[k].since)) if keys else None


def _chronological(events: Iterable[PermissionEvent]) -> list[PermissionEvent]:
    return sorted(events, key=lambda e: (_ts(e.occurred_at), e.record_id))


def _ts(value: datetime) -> float:
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp()  # SQLite devolve sem fuso


LINK_GROUP_PREFIX = "sharinglinks."
LINK_GROUP_KINDS = {
    "organizationedit": "Link para a organização (edição)",
    "organizationview": "Link para a organização (leitura)",
    "anonymousedit": "Link para qualquer pessoa (edição)",
    "anonymousview": "Link para qualquer pessoa (leitura)",
    "flexible": "Link para pessoas específicas",
}


def is_link_group(target: str | None) -> bool:
    """Grupo interno que o SharePoint cria para cada link (SharingLinks.<item>.<tipo>.<link>)."""
    return bool(target) and target.casefold().startswith(LINK_GROUP_PREFIX)


def target_label(target: str | None) -> str | None:
    """Nome legível para a tela: o grupo interno de link vira o tipo do link."""
    if not is_link_group(target):
        return target
    parts = target.split(".")
    kind = parts[2].casefold() if len(parts) > 2 else ""
    return LINK_GROUP_KINDS.get(kind, "Link de compartilhamento")


def target_matches_group(target: str | None, group_name: str) -> bool:
    """O SharePoint mostra o grupo do Microsoft 365 "Projetos" como "Membros de Projetos" (ou
    "Projetos Members", "Proprietários de Projetos"...). Grupos de segurança aparecem com o próprio nome."""
    if not target:
        return False
    t, g = target.strip().lower(), group_name.strip().lower()
    return t in {g, f"membros de {g}", f"{g} members", f"proprietários de {g}", f"proprietarios de {g}",
                 f"{g} owners", f"visitantes de {g}", f"{g} visitors"}
