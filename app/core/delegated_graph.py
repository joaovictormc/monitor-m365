"""Chamadas ao Graph com o token delegado do técnico (alterações do módulo 3).

Endpoints, permissões e respostas conferidos na documentação oficial do Graph v1.0:
- GET /sites/{hostname}:/{caminho-do-site}           (Sites.Read.All)  localizar o site
- GET /sites/{site-id}/drives                         (Files.Read)      bibliotecas do site
- GET /drives/{drive-id}/root:/{caminho-do-item}      (Files.Read)      localizar a pasta/arquivo
- GET /drives/{drive-id}/items/{item-id}/permissions  (Files.Read)      acessos atuais
  Quem é proprietário do site vê todos os acessos; os demais veem só os que se aplicam a eles.
  Bibliotecas do SharePoint não devolvem inheritedFrom: não dá para saber pela API se um acesso é herdado.
- DELETE /drives/{drive-id}/items/{item-id}/permissions/{perm-id}  (Files.ReadWrite)  204
  Só acessos que NÃO são herdados podem ser removidos; para os herdados a API devolve erro.
- GET /drives/{drive-id}/items/{item-id}/children    (Files.Read)  subpastas ($select, $top, nextLink; sem $filter)
- POST /drives/{drive-id}/items/{item-id}/invite     (Files.ReadWrite) conceder acesso direto. Com sendInvitation=false
  a permissão é dada sem notificação; retainInheritedPermissions=true mantém os acessos herdados no primeiro
  compartilhamento (com false, a Microsoft REMOVE todos os acessos existentes; o modelo do SDK usa false por padrão).
  Destinatário: um só entre email, alias e objectId. A documentação não confirma objectId de grupo: para grupos o app
  usa o e-mail do grupo (GET /groups/{id}?$select=mail), e o objectId só quando o grupo não tem e-mail.
- POST /groups/{id}/members/$ref        (GroupMember.ReadWrite.All)  204; 400 se já for membro
- DELETE /groups/{id}/members/{id}/$ref (GroupMember.ReadWrite.All)  204
  Sempre com /$ref: sem ele o DELETE apagaria o próprio objeto do Entra.
Quem age precisa ser proprietário do grupo (ou ter função de administrador de grupos no Entra).
Voltar a herdar as permissões da biblioteca não existe no Graph: continua sendo feito no SharePoint.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import quote, unquote, urlparse

import httpx
from msgraph import GraphServiceClient
from kiota_abstractions.base_request_configuration import RequestConfiguration
from msgraph.generated.drives.item.items.item.children.children_request_builder import ChildrenRequestBuilder
from msgraph.generated.drives.item.items.item.invite.invite_post_request_body import InvitePostRequestBody
from msgraph.generated.groups.item.group_item_request_builder import GroupItemRequestBuilder
from msgraph.generated.models.drive_recipient import DriveRecipient
from msgraph.generated.models.permission import Permission
from msgraph.generated.models.reference_create import ReferenceCreate

from app.core.delegated import DELEGATED_SCOPES, DelegatedToken, StaticTokenCredential
from app.core.graph_client import (
    DEFAULT_ATTEMPTS,
    GRAPH_BASE_URL,
    GraphError,
    SleepFn,
    graph_service_client,
    with_transient_retry,
)

GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SHAREPOINT_HOST_SUFFIX = ".sharepoint.com"
MAX_PERMISSION_PAGES = 20
DIRECTORY_OBJECTS_URL = f"{GRAPH_BASE_URL}/directoryObjects"
# Alterações não são repetidas por este código: uma resposta perdida depois de aplicada viraria 404/400 na repetição.
# (429 continua com o RetryHandler do SDK, que respeita Retry-After.)
WRITE_ATTEMPTS = 1
DOT_SEGMENTS = frozenset({".", ".."})
GRANT_ROLES = frozenset({"read", "write"})
CHILDREN_PAGE_SIZE = 200
MAX_CHILDREN_PAGES = 10
MAX_DRIVE_PAGES = 10


class ItemNotFound(GraphError):
    """Site, biblioteca ou item não encontrado (apagado, movido ou renomeado depois do evento)."""


class PermissionGone(GraphError):
    """O acesso já não existe no item."""


class AlreadyMember(GraphError):
    """A pessoa já é membro do grupo."""


class NotMember(GraphError):
    """A pessoa já não é membro do grupo."""


@dataclass(frozen=True)
class ItemRef:
    drive_id: str
    item_id: str
    name: str
    web_url: str | None
    is_folder: bool


@dataclass(frozen=True)
class DriveInfo:
    drive_id: str
    name: str  # nome exibido da biblioteca (ex.: Contábil)
    address: str  # trecho do endereço (ex.: Contbil)


@dataclass(frozen=True)
class FolderEntry:
    item_id: str
    name: str
    child_count: int | None


@dataclass(frozen=True)
class Recipient:
    """Quem recebe o acesso: um só entre e-mail e objectId (regra do driveRecipient)."""

    email: str | None = None
    object_id: str | None = None


class GrantFailed(GraphError):
    """A Microsoft não devolveu a permissão criada (ex.: 207 com erro para o destinatário)."""


@dataclass(frozen=True)
class ItemPermission:
    permission_id: str
    kind: str  # link | user | group | site_group | site_user | invite | other
    target: str
    roles: tuple[str, ...]
    link_scope: str | None = None  # anonymous | organization | users | existingAccess
    link_type: str | None = None  # view | edit | ...
    link_users: tuple[str, ...] = ()
    inherited: bool | None = None  # None: o SharePoint não informa


class DelegatedGateway(Protocol):
    async def resolve_item(self, site_url: str, library: str, item_path: str) -> ItemRef: ...

    async def list_drives(self, site_url: str) -> list[DriveInfo]: ...

    async def folder(self, drive_id: str, path: str) -> ItemRef: ...

    async def list_subfolders(self, item: ItemRef) -> list[FolderEntry]: ...

    async def grant_access(self, item: ItemRef, recipient: Recipient, role: str) -> list[ItemPermission]: ...

    async def group_mail(self, group_id: str) -> str | None: ...

    async def list_permissions(self, item: ItemRef) -> list[ItemPermission]: ...

    async def delete_permission(self, item: ItemRef, permission_id: str) -> None: ...

    async def add_member(self, group_id: str, user_id: str) -> None: ...

    async def remove_member(self, group_id: str, member_id: str) -> None: ...


def split_site_url(site_url: str) -> tuple[str, str]:
    """('contoso.sharepoint.com', '/sites/Nome'). Só aceita sites do SharePoint Online."""
    parsed = urlparse(site_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host.endswith(SHAREPOINT_HOST_SUFFIX):
        raise ItemNotFound(f"Endereço de site inválido: {site_url}")
    path = unquote(parsed.path).rstrip("/")
    if any(part in DOT_SEGMENTS for part in path.split("/")):
        raise ItemNotFound(f"Endereço de site inválido: {site_url}")
    return host, path


def clean_folder_path(path: str) -> str:
    """Caminho dentro da biblioteca vindo do navegador: sem '.', '..', barra invertida ou trechos vazios."""
    parts = [p for p in (path or "").strip().strip("/").split("/") if p]
    if "\\" in (path or "") or any(p in DOT_SEGMENTS for p in parts):
        raise ItemNotFound("Caminho de pasta inválido")
    return "/".join(parts)


def path_in_library(item_path: str, library: str) -> str:
    """Caminho do item dentro da biblioteca ('Contbil/A/B.pdf' -> 'A/B.pdf')."""
    parts = [p for p in item_path.strip("/").split("/") if p]
    if len(parts) < 2 or parts[0].casefold() != library.casefold() or any(p in DOT_SEGMENTS for p in parts):
        raise ItemNotFound("Só é possível alterar acessos de pastas e arquivos dentro de uma biblioteca")
    return "/".join(parts[1:])


def _require_guid(value: str, what: str) -> str:
    if not GUID_RE.match(value or ""):
        raise GraphError(f"Identificador de {what} inválido")
    return value


def _identity_name(identity: Any) -> str | None:
    if identity is None:
        return None
    extra = getattr(identity, "additional_data", None) or {}
    name = getattr(identity, "display_name", None)
    email = extra.get("email") or getattr(identity, "login_name", None)
    if name and email and str(email).lower() != str(name).lower():
        return f"{name} ({email})"
    return name or email or getattr(identity, "id", None)


def parse_permission(p: Permission) -> ItemPermission:
    roles = tuple(p.roles or ())
    inherited = True if p.inherited_from is not None else None
    if p.link is not None:
        users = tuple(n for n in (_identity_name(getattr(i, "user", None) or getattr(i, "site_user", None))
                                  for i in (p.granted_to_identities_v2 or [])) if n)
        return ItemPermission(p.id or "", "link", "", roles, p.link.scope, p.link.type, users, inherited)
    granted = p.granted_to_v2
    if granted is not None:
        for attr, kind in (("user", "user"), ("group", "group"), ("site_group", "site_group"),
                           ("site_user", "site_user")):
            name = _identity_name(getattr(granted, attr, None))
            if name:
                return ItemPermission(p.id or "", kind, name, roles, inherited=inherited)
    if p.invitation is not None:
        return ItemPermission(p.id or "", "invite", p.invitation.email or "convite", roles, inherited=inherited)
    return ItemPermission(p.id or "", "other", "—", roles, inherited=inherited)


class MsDelegatedGateway:
    def __init__(self, client: GraphServiceClient, *, sleep: SleepFn = asyncio.sleep) -> None:
        self._client = client
        self._sleep = sleep

    async def _call(self, operation: Any, description: str, *, attempts: int = DEFAULT_ATTEMPTS) -> Any:
        return await with_transient_retry(operation, attempts=attempts, sleep=self._sleep, description=description)

    async def _not_found_as(self, operation: Any, description: str, error: type[GraphError], message: str,
                            *, attempts: int = DEFAULT_ATTEMPTS) -> Any:
        try:
            return await self._call(operation, description, attempts=attempts)
        except GraphError as exc:
            if exc.status_code == 404:
                raise error(message, 404) from exc
            raise

    async def resolve_item(self, site_url: str, library: str, item_path: str) -> ItemRef:
        relative = path_in_library(item_path, library)
        drive = next((d for d in await self.list_drives(site_url) if d.address.casefold() == library.casefold()), None)
        if drive is None:
            raise ItemNotFound(f"Biblioteca '{library}' não encontrada no site")
        return await self.folder(drive.drive_id, relative)

    async def list_drives(self, site_url: str) -> list[DriveInfo]:
        """Bibliotecas do site, com o nome exibido e o trecho do endereço (que identifica a biblioteca no log)."""
        host, site_path = split_site_url(site_url)
        # Site raiz do domínio: /sites/{host}; demais: /sites/{host}:/{caminho}
        site_url_graph = f"{GRAPH_BASE_URL}/sites/{host}" + (f":{quote(site_path, safe='/')}" if site_path else "")
        site = await self._not_found_as(self._client.sites.by_site_id("x").with_url(site_url_graph).get,
                                        "localizar site", ItemNotFound, "Site não encontrado")
        if site is None or not site.id:
            raise ItemNotFound("Site não encontrado")
        builder = self._client.sites.by_site_id(site.id).drives
        page = await self._call(builder.get, "listar bibliotecas")
        drives: list[DriveInfo] = []
        for _ in range(MAX_DRIVE_PAGES):
            if page is None:
                break
            for drive in page.value or []:
                path = unquote(urlparse(drive.web_url or "").path).rstrip("/")
                prefix = f"{site_path}/"
                if drive.id and path.casefold().startswith(prefix.casefold()):
                    address = path[len(prefix):]
                    drives.append(DriveInfo(drive.id, drive.name or address, address))
            if not page.odata_next_link:
                break
            page = await self._call(builder.with_url(page.odata_next_link).get, "listar bibliotecas")
        return sorted(drives, key=lambda d: d.name.casefold())

    async def folder(self, drive_id: str, path: str) -> ItemRef:
        """Item pelo caminho dentro da biblioteca ('' = raiz da biblioteca)."""
        relative = clean_folder_path(path)
        url = f"{GRAPH_BASE_URL}/drives/{quote(drive_id, safe='!')}/root"
        if relative:
            url += f":/{quote(relative, safe='/')}"
        item_builder = self._client.drives.by_drive_id(drive_id).items.by_drive_item_id("x").with_url(url)
        item = await self._not_found_as(item_builder.get, "localizar item", ItemNotFound,
                                        "Pasta ou arquivo não encontrado (apagado, movido ou renomeado?)")
        if item is None or not item.id:
            raise ItemNotFound("Pasta ou arquivo não encontrado")
        return ItemRef(drive_id, item.id, item.name or relative.rsplit("/", 1)[-1], item.web_url,
                       item.folder is not None)

    async def list_subfolders(self, item: ItemRef) -> list[FolderEntry]:
        builder = self._client.drives.by_drive_id(item.drive_id).items.by_drive_item_id(item.item_id).children
        config = RequestConfiguration(query_parameters=ChildrenRequestBuilder.ChildrenRequestBuilderGetQueryParameters(
            select=["id", "name", "folder"], top=CHILDREN_PAGE_SIZE))
        page = await self._call(lambda: builder.get(request_configuration=config), "listar subpastas")
        folders: list[FolderEntry] = []
        for _ in range(MAX_CHILDREN_PAGES):
            if page is None:
                break
            folders.extend(FolderEntry(c.id, c.name or c.id, c.folder.child_count)
                           for c in page.value or [] if c.folder is not None and c.id)
            if not page.odata_next_link:
                break
            page = await self._call(builder.with_url(page.odata_next_link).get, "listar subpastas")
        return sorted(folders, key=lambda f: f.name.casefold())

    async def grant_access(self, item: ItemRef, recipient: Recipient, role: str) -> list[ItemPermission]:
        if role not in GRANT_ROLES:
            raise GraphError("Nível de acesso inválido")
        if bool(recipient.email) == bool(recipient.object_id):
            raise GraphError("Informe um destinatário")
        if recipient.object_id:
            _require_guid(recipient.object_id, "destinatário")
        body = InvitePostRequestBody(
            recipients=[DriveRecipient(email=recipient.email, object_id=recipient.object_id)],
            roles=[role], require_sign_in=True, send_invitation=False,
            # Obrigatório: com false a Microsoft remove os acessos existentes no primeiro compartilhamento
            retain_inherited_permissions=True,
        )
        invite = self._client.drives.by_drive_id(item.drive_id).items.by_drive_item_id(item.item_id).invite
        result = await self._call(lambda: invite.post(body), "conceder acesso", attempts=WRITE_ATTEMPTS)
        created = [parse_permission(p) for p in (result.value if result else None) or []]
        if not created:
            raise GrantFailed("A Microsoft não concedeu o acesso ao destinatário")
        return created

    async def group_mail(self, group_id: str) -> str | None:
        builder = self._client.groups.by_group_id(_require_guid(group_id, "grupo"))
        config = RequestConfiguration(query_parameters=GroupItemRequestBuilder.GroupItemRequestBuilderGetQueryParameters(
            select=["id", "mail"]))
        group = await self._not_found_as(lambda: builder.get(request_configuration=config), "ler grupo",
                                         ItemNotFound, "Grupo não encontrado no Entra")
        return group.mail if group is not None else None

    def _permissions(self, item: ItemRef) -> Any:
        return self._client.drives.by_drive_id(item.drive_id).items.by_drive_item_id(item.item_id).permissions

    async def list_permissions(self, item: ItemRef) -> list[ItemPermission]:
        builder = self._permissions(item)
        page = await self._call(builder.get, "listar acessos")
        found: list[ItemPermission] = []
        for _ in range(MAX_PERMISSION_PAGES):
            if page is None:
                break
            found.extend(parse_permission(p) for p in page.value or [])
            if not page.odata_next_link:
                break
            page = await self._call(builder.with_url(page.odata_next_link).get, "listar acessos")
        return found

    async def delete_permission(self, item: ItemRef, permission_id: str) -> None:
        builder = self._permissions(item).by_permission_id(permission_id)
        await self._not_found_as(builder.delete, "remover acesso", PermissionGone, "O acesso já não existe no item",
                                 attempts=WRITE_ATTEMPTS)

    async def add_member(self, group_id: str, user_id: str) -> None:
        group = self._client.groups.by_group_id(_require_guid(group_id, "grupo"))
        body = ReferenceCreate(odata_id=f"{DIRECTORY_OBJECTS_URL}/{_require_guid(user_id, 'usuário')}")
        try:
            await self._call(lambda: group.members.ref.post(body), "incluir membro", attempts=WRITE_ATTEMPTS)
        except GraphError as exc:
            if exc.status_code == 400 and "already exist" in str(exc).lower():
                raise AlreadyMember("A pessoa já é membro do grupo", 400) from exc
            raise

    async def remove_member(self, group_id: str, member_id: str) -> None:
        ref = (self._client.groups.by_group_id(_require_guid(group_id, "grupo"))
               .members.by_directory_object_id(_require_guid(member_id, "membro")).ref)
        await self._not_found_as(ref.delete, "remover membro", NotMember, "A pessoa já não é membro do grupo",
                                 attempts=WRITE_ATTEMPTS)


class DelegatedGraphFactory:
    """Abre um gateway com o token delegado de quem está agindo (nunca o token de aplicativo)."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None, sleep: SleepFn = asyncio.sleep) -> None:
        self._transport = transport
        self._sleep = sleep

    @asynccontextmanager
    async def open(self, token: DelegatedToken) -> AsyncIterator[DelegatedGateway]:
        async with graph_service_client(StaticTokenCredential(token), DELEGATED_SCOPES, self._transport) as client:
            yield MsDelegatedGateway(client, sleep=self._sleep)
