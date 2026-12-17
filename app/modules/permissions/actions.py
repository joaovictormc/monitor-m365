"""Alterações do módulo 3: remover acesso de pasta/arquivo e incluir/remover membro de grupo de setor.

- Só técnicos da LAB (get_delegated_token exige o grupo de técnicos); o gestor do cliente continua só vendo.
- Cada alteração usa o token delegado de quem clica (login extra da Microsoft), nunca o token de aplicativo.
- O navegador manda só ids internos; cada um é conferido contra o cliente da sessão antes do Graph.
- Toda alteração bem-sucedida fica no audit_log; formulários com CSRF e confirmação (hx-confirm).
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from app.core import audit as audit_trail
from app.core.db import Database
from app.core.delegated import DelegatedToken, DelegatedTokenStore
from app.core.delegated_graph import (
    AlreadyMember,
    DelegatedGraphFactory,
    ItemNotFound,
    ItemPermission,
    ItemRef,
    NotMember,
    PermissionGone,
)
from app.core.graph_client import GraphAuthError, GraphError
from app.core.security import verify_csrf
from app.core.templating import render
from app.core.tenancy import SESSION_DELEGATED, TenantContext, get_db, get_delegated_token, get_tenant_context
from app.modules.permissions import manage, service
from app.modules.permissions.operations import (
    LINK_SCOPE_LABELS,
    LINK_TYPE_LABELS,
    PERMISSION_KIND_LABELS,
    ROLE_LABELS,
)
from app.modules.permissions.routes import _common

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/permissions")

MAX_PERMISSION_ID_LENGTH = 400
NO_RIGHTS = ("Sua conta não tem permissão para esta alteração no Microsoft 365. Para ver e remover todos os "
             "acessos de um item, a conta precisa ser proprietária do site (Controle Total); para alterar "
             "membros, proprietária do grupo ou administradora de grupos no Entra.")
INHERITED_HINT = ("Se o acesso é herdado da biblioteca ou do site, a API não o remove: altere na biblioteca ou "
                  "interrompa a herança no SharePoint.")
# Resultado gravado no audit_log: a alteração foi feita agora ou o estado já era o pedido
REMOVED, ALREADY_GONE, ADDED, ALREADY_MEMBER = "removido", "já não existia", "incluído", "já era membro"
# Uma inclusão por vez (o app roda com 1 processo): evita dois períodos abertos para a mesma pessoa
_MEMBERSHIP_LOCK = threading.Lock()
EXPIRED = "A autorização com sua conta expirou. Autorize de novo para continuar."
ACCESS_LABELS = {"kind_labels": PERMISSION_KIND_LABELS, "role_labels": ROLE_LABELS,
                 "scope_labels": LINK_SCOPE_LABELS, "link_type_labels": LINK_TYPE_LABELS}


@dataclass
class ActionResult:
    message: str | None = None
    error: str | None = None
    need_auth: bool = False


@dataclass
class AccessView(ActionResult):
    item: ItemRef | None = None
    permissions: list[ItemPermission] = field(default_factory=list)


def _graph_error(request: Request, exc: GraphError, *, removing_access: bool = False) -> ActionResult:
    if isinstance(exc, ItemNotFound | PermissionGone | AlreadyMember | NotMember):
        return ActionResult(error=str(exc))
    if exc.status_code == 401:
        _drop_token(request)
        return ActionResult(error=EXPIRED, need_auth=True)
    logger.warning("Alteração recusada pelo Graph: %s", exc)
    text = NO_RIGHTS if isinstance(exc, GraphAuthError) or exc.status_code == 403 else f"A Microsoft recusou: {exc}"
    return ActionResult(error=f"{text} {INHERITED_HINT}" if removing_access else text)


def _drop_token(request: Request) -> None:
    store: DelegatedTokenStore = request.app.state.delegated_tokens
    store.discard(request.session.pop(SESSION_DELEGATED, None))


def _is_htmx(request: Request) -> bool:
    return bool(request.headers.get("HX-Request"))


# ---------- Acessos atuais de uma pasta/arquivo ----------

def _load_item(database: Database, tenant_id: int, event_id: int) -> tuple[Any, manage.ItemTarget | None]:
    with database.session() as db:
        found = manage.item_target(db, tenant_id, event_id)
        if found is None:
            raise HTTPException(status_code=404, detail="Evento não encontrado")
        event, target = found
        db.expunge(event)
        return event, target


async def _live_access(request: Request, target: manage.ItemTarget | None,
                       token: DelegatedToken | None) -> AccessView:
    if target is None:
        return AccessView(error="Só é possível ver e alterar acessos de pastas e arquivos dentro de uma biblioteca.")
    if token is None:
        return AccessView(need_auth=True)
    factory: DelegatedGraphFactory = request.app.state.delegated_graph
    try:
        async with factory.open(token) as graph:
            item = await graph.resolve_item(target.site_url, target.library, target.item_path)
            return AccessView(item=item, permissions=await graph.list_permissions(item))
    except GraphError as exc:
        return AccessView(**vars(_graph_error(request, exc)))


def _render_access(request: Request, ctx: TenantContext, event: Any, view: AccessView) -> Response:
    context = {"ctx": ctx, "event": event, "view": view, "auth_next": f"/permissions/events/{event.id}/access",
               "item_types": service.ITEM_TYPE_LABELS, **ACCESS_LABELS}
    template = "permissions/_access.html" if _is_htmx(request) else "permissions/access.html"
    return render(request, template, context)


@router.get("/events/{event_id}/access")
async def access(request: Request, event_id: int, ctx: TenantContext = Depends(get_tenant_context),
                 token: DelegatedToken | None = Depends(get_delegated_token)) -> Response:
    event, target = await run_in_threadpool(_load_item, request.app.state.database, ctx.tenant_id, event_id)
    return _render_access(request, ctx, event, await _live_access(request, target, token))


@router.post("/events/{event_id}/access/remove", dependencies=[Depends(verify_csrf)])
async def remove_access(request: Request, event_id: int,
                        permission_id: str = Form(..., min_length=1, max_length=MAX_PERMISSION_ID_LENGTH),
                        ctx: TenantContext = Depends(get_tenant_context),
                        token: DelegatedToken | None = Depends(get_delegated_token)) -> Response:
    database: Database = request.app.state.database
    event, target = await run_in_threadpool(_load_item, database, ctx.tenant_id, event_id)
    if target is None or token is None:
        return _render_access(request, ctx, event, await _live_access(request, target, token))
    factory: DelegatedGraphFactory = request.app.state.delegated_graph
    view = AccessView()
    try:
        async with factory.open(token) as graph:
            view.item = await graph.resolve_item(target.site_url, target.library, target.item_path)
            chosen = next((p for p in await graph.list_permissions(view.item) if p.permission_id == permission_id),
                          None)
            if chosen is None:
                view.error = "Acesso não encontrado no item (já foi removido?)."
            else:
                try:
                    await graph.delete_permission(view.item, permission_id)
                    outcome = REMOVED
                    view.message = (f"Acesso removido: {_describe(chosen)}. O histórico mostra a remoção depois da "
                                    "próxima coleta (o log da Microsoft leva de 60 a 90 minutos).")
                except PermissionGone:
                    outcome = ALREADY_GONE
                    view.message = f"O acesso ({_describe(chosen)}) já não existia no item."
                await run_in_threadpool(_audit_removal, database, ctx, target, view.item, chosen, outcome)
            view.permissions = await graph.list_permissions(view.item)
    except GraphError as exc:
        result = _graph_error(request, exc, removing_access=True)
        view.error, view.need_auth = result.error, result.need_auth
    return _render_access(request, ctx, event, view)


def _describe(p: ItemPermission) -> str:
    if p.kind == "link":
        scope = LINK_SCOPE_LABELS.get(p.link_scope or "", p.link_scope or "")
        kind = LINK_TYPE_LABELS.get(p.link_type or "", p.link_type or "")
        return f"link para {scope} ({kind})".replace(" ()", "")
    return f"{PERMISSION_KIND_LABELS.get(p.kind, p.kind).lower()} {p.target}"


def _audit_removal(database: Database, ctx: TenantContext, target: manage.ItemTarget, item: ItemRef,
                   p: ItemPermission, outcome: str) -> None:
    with database.session() as db:
        audit_trail.record(db, ctx.principal, "permissions.remove_access", tenant_id=ctx.tenant_id,
                           target=target.item_path, details={
                               "site": target.site_url, "item": target.item_path, "drive_item_id": item.item_id,
                               "permission_id": p.permission_id, "tipo": p.kind, "para_quem": _describe(p),
                               "papeis": list(p.roles), "link_scope": p.link_scope, "link_type": p.link_type,
                               "resultado": outcome})
        db.commit()


# ---------- Grupo de setor: membros ----------

@dataclass(frozen=True)
class GroupRef:
    id: int
    entra_group_id: str
    display_name: str


def _staff_token(request: Request, ctx: TenantContext) -> DelegatedToken | None:
    if not ctx.principal.is_lab_staff:
        return None
    store: DelegatedTokenStore = request.app.state.delegated_tokens
    return store.get(request.session.get(SESSION_DELEGATED), ctx.principal.oid)


def _group_page(request: Request, db: Session, ctx: TenantContext, group_id: int,
                result: ActionResult | None = None) -> Response:
    detail = service.group_detail(db, ctx.tenant_id, group_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Grupo não encontrado")
    staff = ctx.principal.is_lab_staff
    manageable = staff and manage.can_manage(detail.group)
    context = {**_common(db, ctx), "detail": detail, "result": result or ActionResult(), "can_manage": manageable,
               "delegated_ready": manageable and _staff_token(request, ctx) is not None,
               "candidates": manage.candidate_users(db, ctx.tenant_id, detail.group) if manageable else [],
               "auth_next": f"/permissions/groups/{group_id}"}
    template = "permissions/_members.html" if _is_htmx(request) and result else "permissions/group.html"
    return render(request, template, context)


@router.get("/groups/{group_id}")
def group(request: Request, group_id: int, ctx: TenantContext = Depends(get_tenant_context),
          db: Session = Depends(get_db)) -> Response:
    return _group_page(request, db, ctx, group_id)


def _load_group(database: Database, tenant_id: int, group_id: int) -> GroupRef:
    with database.session() as db:
        group = manage.sector_group(db, tenant_id, group_id)
        if group is None:
            raise HTTPException(status_code=404, detail="Grupo não encontrado")
        if not manage.can_manage(group):
            raise HTTPException(status_code=400, detail="Este grupo não pode ser alterado pelo painel")
        return GroupRef(group.id, group.entra_group_id, group.display_name)


def _respond(request: Request, database: Database, ctx: TenantContext, group_id: int, result: ActionResult) -> Response:
    with database.session() as db:
        return _group_page(request, db, ctx, group_id, result)


@router.post("/groups/{group_id}/members/add", dependencies=[Depends(verify_csrf)])
async def add_member(request: Request, group_id: int, user_id: int = Form(..., ge=1),
                     ctx: TenantContext = Depends(get_tenant_context),
                     token: DelegatedToken | None = Depends(get_delegated_token)) -> Response:
    database: Database = request.app.state.database
    group = await run_in_threadpool(_load_group, database, ctx.tenant_id, group_id)
    user = await run_in_threadpool(_load_user, database, ctx.tenant_id, user_id)
    result = ActionResult(need_auth=token is None)
    if token is not None:
        factory: DelegatedGraphFactory = request.app.state.delegated_graph
        try:
            async with factory.open(token) as graph:
                await graph.add_member(group.entra_group_id, user["entra_id"])
            result.message, outcome = f"{user['name']} incluído(a) em {group.display_name}.", ADDED
        except AlreadyMember:
            result.message, outcome = f"{user['name']} já era membro de {group.display_name}.", ALREADY_MEMBER
        except GraphError as exc:
            result = _graph_error(request, exc)
        if result.error is None:
            await run_in_threadpool(_apply_add, database, ctx, group, user_id, outcome)
    return await run_in_threadpool(_respond, request, database, ctx, group_id, result)


def _load_user(database: Database, tenant_id: int, user_id: int) -> dict[str, str]:
    with database.session() as db:
        user = manage.user_for_add(db, tenant_id, user_id)
        if user is None or not user.entra_id:
            raise HTTPException(status_code=404, detail="Usuário não encontrado")
        return {"entra_id": user.entra_id, "name": user.display_name or user.upn}


def _apply_add(database: Database, ctx: TenantContext, group: GroupRef, user_id: int, outcome: str) -> None:
    with _MEMBERSHIP_LOCK, database.session() as db:
        sector = manage.sector_group(db, ctx.tenant_id, group.id)
        user = manage.user_for_add(db, ctx.tenant_id, user_id)
        if sector is None or user is None:
            return
        manage.record_member_added(db, ctx.tenant_id, sector, user)
        audit_trail.record(db, ctx.principal, "permissions.group_member_add", tenant_id=ctx.tenant_id,
                           target=group.display_name, details={"grupo": group.entra_group_id, "membro": user.entra_id,
                                                               "upn": user.upn, "resultado": outcome})
        db.commit()


@router.post("/groups/{group_id}/members/{membership_id}/remove", dependencies=[Depends(verify_csrf)])
async def remove_member(request: Request, group_id: int, membership_id: int,
                        ctx: TenantContext = Depends(get_tenant_context),
                        token: DelegatedToken | None = Depends(get_delegated_token)) -> Response:
    database: Database = request.app.state.database
    group = await run_in_threadpool(_load_group, database, ctx.tenant_id, group_id)
    member = await run_in_threadpool(_load_membership, database, ctx.tenant_id, group, membership_id)
    result = ActionResult(need_auth=token is None)
    if token is not None:
        factory: DelegatedGraphFactory = request.app.state.delegated_graph
        try:
            async with factory.open(token) as graph:
                await graph.remove_member(group.entra_group_id, member["member_id"])
            result.message, outcome = f"{member['name']} removido(a) de {group.display_name}.", REMOVED
        except NotMember:
            result.message, outcome = f"{member['name']} já não era membro de {group.display_name}.", ALREADY_GONE
        except GraphError as exc:
            result = _graph_error(request, exc)
        if result.error is None:
            await run_in_threadpool(_apply_remove, database, ctx, group, membership_id, outcome)
    return await run_in_threadpool(_respond, request, database, ctx, group_id, result)


def _load_membership(database: Database, tenant_id: int, group: GroupRef, membership_id: int) -> dict[str, str]:
    with database.session() as db:
        sector = manage.sector_group(db, tenant_id, group.id)
        row = manage.active_membership(db, tenant_id, sector, membership_id) if sector else None
        if row is None:
            raise HTTPException(status_code=404, detail="Membro não encontrado")
        return {"member_id": row.member_id, "name": row.display_name or row.upn or row.member_id}


def _apply_remove(database: Database, ctx: TenantContext, group: GroupRef, membership_id: int,
                  outcome: str) -> None:
    with _MEMBERSHIP_LOCK, database.session() as db:
        sector = manage.sector_group(db, ctx.tenant_id, group.id)
        row = manage.active_membership(db, ctx.tenant_id, sector, membership_id) if sector else None
        if row is None:
            return
        manage.record_member_removed(row)
        audit_trail.record(db, ctx.principal, "permissions.group_member_remove", tenant_id=ctx.tenant_id,
                           target=group.display_name, details={"grupo": group.entra_group_id, "membro": row.member_id,
                                                               "upn": row.upn, "resultado": outcome})
        db.commit()
