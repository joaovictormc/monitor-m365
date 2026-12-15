"""Acesso a pastas: navegar pelas bibliotecas dos sites monitorados, ver quem tem acesso a uma pasta,
conceder (pessoa ou grupo de setor, Leitura ou Edição) e remover. Só técnicos da LAB, com a própria conta.

O navegador manda o índice do site monitorado, o id da biblioteca e o caminho da pasta. O site vem da configuração
do cliente; a biblioteca precisa estar na lista lida do próprio site; o caminho é limpo antes de ir ao Graph.
Pessoa e grupo são ids internos conferidos contra o cliente da sessão.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Query, Request
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core import audit as audit_trail
from app.core.db import Database
from app.core.delegated import DelegatedToken
from app.core.delegated_graph import (
    DelegatedGateway,
    DelegatedGraphFactory,
    DriveInfo,
    FolderEntry,
    ItemNotFound,
    ItemPermission,
    ItemRef,
    PermissionGone,
    Recipient,
    clean_folder_path,
)
from app.core.graph_client import GraphError
from app.core.models import Tenant
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import TenantContext, get_delegated_token, get_tenant_context
from app.modules.permissions.actions import (
    ACCESS_LABELS,
    ALREADY_GONE,
    REMOVED,
    ActionResult,
    _describe,
    _graph_error,
    _is_htmx,
)
from app.modules.permissions.models import SectorGroup
from app.modules.usage.models import M365User

router = APIRouter(prefix="/permissions/folders")

MAX_PATH_LENGTH = 1000
MAX_DRIVE_ID_LENGTH = 200
TARGET_RE = re.compile(r"^(group|user):(\d{1,10})$")
ROLE_LABELS_GRANT = {"read": "Leitura", "write": "Edição"}


@dataclass
class FolderView(ActionResult):
    sites: list[str] = field(default_factory=list)
    site: int = 0
    drives: list[DriveInfo] = field(default_factory=list)
    drive: DriveInfo | None = None
    path: str = ""
    item: ItemRef | None = None
    subfolders: list[FolderEntry] = field(default_factory=list)
    permissions: list[ItemPermission] = field(default_factory=list)
    blocked: bool = False  # sem site configurado ou caminho inválido: não consulta o Graph
    drive_id: str = ""  # biblioteca pedida (antes de conferir no Graph)

    @property
    def crumbs(self) -> list[tuple[str, str]]:
        parts = self.path.split("/") if self.path else []
        return [(part, "/".join(parts[: i + 1])) for i, part in enumerate(parts)]

    def url(self, path: str | None = None, *, drive: DriveInfo | None = None, site: int | None = None) -> str:
        params: dict[str, object] = {"site": self.site if site is None else site}
        chosen = drive.drive_id if drive is not None else (self.drive.drive_id if self.drive else self.drive_id)
        if chosen and site is None:
            params["drive"] = chosen
            if path and drive is None:
                params["path"] = path
        return f"/permissions/folders?{urlencode(params)}"


@dataclass(frozen=True)
class Choices:
    groups: list[tuple[int, str]]
    users: list[tuple[int, str]]


def _load_sites(database: Database, tenant_id: int) -> list[str]:
    with database.session() as db:
        tenant = db.get(Tenant, tenant_id)
        return list(tenant.monitored_sites or []) if tenant else []


def _load_choices(database: Database, tenant_id: int) -> Choices:
    with database.session() as db:
        groups = [(g.id, g.display_name) for g in db.scalars(
            select(SectorGroup).where(SectorGroup.tenant_id == tenant_id, SectorGroup.missing.is_(False))
            .order_by(SectorGroup.display_name))]
        users = [(u.id, f"{u.display_name or u.upn} · {u.upn}") for u in db.scalars(
            select(M365User).where(M365User.tenant_id == tenant_id, M365User.is_deleted.is_(False),
                                   M365User.entra_id.is_not(None)))]
        return Choices(groups, sorted(users, key=lambda u: u[1].casefold()))


async def _browse(graph: DelegatedGateway, view: FolderView, drive_id: str) -> None:
    """Preenche bibliotecas, pasta atual, subpastas e acessos. A biblioteca precisa ser do site escolhido."""
    view.drives = await graph.list_drives(view.sites[view.site])
    view.drive = next((d for d in view.drives if d.drive_id == drive_id), None)
    if view.drive is None:
        view.path, view.drive_id = "", ""
        return
    view.item = await graph.folder(view.drive.drive_id, view.path)
    if not view.item.is_folder:
        raise ItemNotFound("O caminho não é uma pasta")
    view.subfolders = await graph.list_subfolders(view.item)
    if view.path:  # acessos da biblioteca inteira ficam no SharePoint
        view.permissions = await graph.list_permissions(view.item)


async def _view(request: Request, ctx: TenantContext, token: DelegatedToken | None, site: int, drive_id: str,
                path: str) -> FolderView:
    view = FolderView(sites=await run_in_threadpool(_load_sites, request.app.state.database, ctx.tenant_id))
    if not view.sites:
        view.error, view.blocked = "Nenhum site monitorado configurado. Informe os sites em Configurações.", True
        return view
    view.site = site if site < len(view.sites) else 0
    view.drive_id = drive_id
    try:
        view.path = clean_folder_path(path)
    except ItemNotFound as exc:
        view.error, view.blocked = str(exc), True
        return view
    if token is None:
        view.need_auth = True
        return view
    return view


def _render(request: Request, ctx: TenantContext, view: FolderView, choices: Choices | None) -> Response:
    context = {"ctx": ctx, "view": view, "choices": choices, "grant_roles": ROLE_LABELS_GRANT,
               "auth_next": view.url(view.path), **ACCESS_LABELS}
    template = "permissions/_folder.html" if _is_htmx(request) else "permissions/folders.html"
    return render(request, template, context)


async def _complete(request: Request, ctx: TenantContext, token: DelegatedToken | None, view: FolderView,
                    drive_id: str) -> Response:
    """Lê o estado atual (depois de uma alteração, se houve) e monta a tela."""
    if token is not None and not view.blocked and not view.need_auth:
        factory: DelegatedGraphFactory = request.app.state.delegated_graph
        try:
            async with factory.open(token) as graph:
                await _browse(graph, view, drive_id)
        except GraphError as exc:
            result = _graph_error(request, exc)
            view.error = view.error or result.error
            view.need_auth = result.need_auth
    choices = (await run_in_threadpool(_load_choices, request.app.state.database, ctx.tenant_id)
               if view.item is not None and view.path else None)
    return _render(request, ctx, view, choices)


@router.get("")
async def folders(request: Request, site: int = Query(0, ge=0, le=100),
                  drive: str = Query("", max_length=MAX_DRIVE_ID_LENGTH),
                  path: str = Query("", max_length=MAX_PATH_LENGTH),
                  ctx: TenantContext = Depends(get_tenant_context),
                  token: DelegatedToken | None = Depends(get_delegated_token)) -> Response:
    view = await _view(request, ctx, token, site, drive, path)
    return await _complete(request, ctx, token, view, drive)


async def _target_folder(graph: DelegatedGateway, view: FolderView, drive_id: str) -> ItemRef:
    """Pasta alvo de uma alteração: biblioteca do site escolhido e caminho abaixo da raiz."""
    if not view.path:
        raise ItemNotFound("Escolha uma pasta: acessos da biblioteca inteira são alterados no SharePoint")
    view.drives = await graph.list_drives(view.sites[view.site])
    drive = next((d for d in view.drives if d.drive_id == drive_id), None)
    if drive is None:
        raise ItemNotFound("Biblioteca não encontrada no site")
    item = await graph.folder(drive.drive_id, view.path)
    if not item.is_folder:
        raise ItemNotFound("O caminho não é uma pasta")
    return item


@router.post("/remove", dependencies=[Depends(verify_csrf)])
async def remove(request: Request, site: int = Form(0, ge=0, le=100),
                 drive: str = Form(..., min_length=1, max_length=MAX_DRIVE_ID_LENGTH),
                 path: str = Form("", max_length=MAX_PATH_LENGTH),
                 permission_id: str = Form(..., min_length=1, max_length=400),
                 ctx: TenantContext = Depends(get_tenant_context),
                 token: DelegatedToken | None = Depends(get_delegated_token)) -> Response:
    view = await _view(request, ctx, token, site, drive, path)
    if token is not None and not view.need_auth and not view.blocked:
        factory: DelegatedGraphFactory = request.app.state.delegated_graph
        try:
            async with factory.open(token) as graph:
                item = await _target_folder(graph, view, drive)
                chosen = next((p for p in await graph.list_permissions(item) if p.permission_id == permission_id),
                              None)
                if chosen is None:
                    view.error = "Acesso não encontrado na pasta (já foi removido?)."
                else:
                    try:
                        await graph.delete_permission(item, permission_id)
                        outcome, view.message = REMOVED, f"Acesso removido: {_describe(chosen)}."
                    except PermissionGone:
                        outcome, view.message = ALREADY_GONE, f"O acesso ({_describe(chosen)}) já não existia."
                    await run_in_threadpool(_audit, request.app.state.database, ctx, "permissions.remove_access",
                                            view, item, {"permission_id": permission_id, "tipo": chosen.kind,
                                                         "para_quem": _describe(chosen), "papeis": list(chosen.roles),
                                                         "resultado": outcome})
        except GraphError as exc:
            result = _graph_error(request, exc, removing_access=True)
            view.error, view.need_auth = result.error, result.need_auth
    return await _complete(request, ctx, token, view, drive)


@router.post("/grant", dependencies=[Depends(verify_csrf)])
async def grant(request: Request, site: int = Form(0, ge=0, le=100),
                drive: str = Form(..., min_length=1, max_length=MAX_DRIVE_ID_LENGTH),
                path: str = Form("", max_length=MAX_PATH_LENGTH),
                target: str = Form(..., max_length=30), role: Literal["read", "write"] = Form(...),
                ctx: TenantContext = Depends(get_tenant_context),
                token: DelegatedToken | None = Depends(get_delegated_token)) -> Response:
    view = await _view(request, ctx, token, site, drive, path)
    match = TARGET_RE.match(target)
    if match is None:
        view.error = "Escolha uma pessoa ou um grupo de setor."
    if token is not None and not view.need_auth and not view.blocked and match is not None:
        who = await run_in_threadpool(_load_target, request.app.state.database, ctx.tenant_id, match[1], int(match[2]))
        if who is None:
            view.error = "Pessoa ou grupo não encontrado."
        else:
            await _do_grant(request, ctx, token, view, drive, who, role)
    return await _complete(request, ctx, token, view, drive)


@dataclass(frozen=True)
class Target:
    kind: str  # group | user
    entra_id: str
    label: str


def _load_target(database: Database, tenant_id: int, kind: str, internal_id: int) -> Target | None:
    with database.session() as db:
        if kind == "group":
            group = db.scalar(select(SectorGroup).where(SectorGroup.id == internal_id, SectorGroup.tenant_id == tenant_id,
                                                        SectorGroup.missing.is_(False)))
            return Target("group", group.entra_group_id, group.display_name) if group else None
        user = db.scalar(select(M365User).where(M365User.id == internal_id, M365User.tenant_id == tenant_id,
                                                M365User.is_deleted.is_(False), M365User.entra_id.is_not(None)))
        return Target("user", user.entra_id, user.display_name or user.upn) if user and user.entra_id else None


async def _do_grant(request: Request, ctx: TenantContext, token: DelegatedToken, view: FolderView, drive_id: str,
                    who: Target, role: str) -> None:
    factory: DelegatedGraphFactory = request.app.state.delegated_graph
    try:
        async with factory.open(token) as graph:
            item = await _target_folder(graph, view, drive_id)
            if who.kind == "group":
                # A documentação não confirma objectId de grupo como destinatário: usa o e-mail do grupo se houver
                mail = await graph.group_mail(who.entra_id)
                recipient = Recipient(email=mail) if mail else Recipient(object_id=who.entra_id)
            else:
                recipient = Recipient(object_id=who.entra_id)
            created = await graph.grant_access(item, recipient, role)
        view.message = f"Acesso de {ROLE_LABELS_GRANT[role]} concedido a {who.label} em {item.name}."
        await run_in_threadpool(_audit, request.app.state.database, ctx, "permissions.grant_access", view, item,
                                {"para_quem": who.label, "tipo": who.kind, "entra_id": who.entra_id, "papel": role,
                                 "permission_ids": [p.permission_id for p in created]})
    except GraphError as exc:
        result = _graph_error(request, exc)
        view.error, view.need_auth = result.error, result.need_auth


def _audit(database: Database, ctx: TenantContext, action: str, view: FolderView, item: ItemRef,
           details: dict[str, object]) -> None:
    library = next((d.name for d in view.drives if d.drive_id == item.drive_id), None)
    with database.session() as db:
        audit_trail.record(db, ctx.principal, action, tenant_id=ctx.tenant_id, target=view.path, details={
            "site": view.sites[view.site], "biblioteca": library, "drive_id": item.drive_id, "pasta": view.path,
            "drive_item_id": item.item_id, **details})
        db.commit()
