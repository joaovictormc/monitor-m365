"""Graph em nome do técnico (endereços, corpo e erros) e guarda do token delegado. Sem chamar ambientes reais."""

from __future__ import annotations

import json
import time

import httpx
import pytest

from app.core.auth import AccessDenied, OidcClient
from app.core.config import Settings
from app.core.delegated import DelegatedToken, DelegatedTokenStore
from app.core.delegated_graph import (
    AlreadyMember,
    DelegatedGraphFactory,
    ItemNotFound,
    NotMember,
    PermissionGone,
    path_in_library,
    split_site_url,
)
from app.core.graph_client import GraphError
from tests.fakes import FakeGraphServer, json_response

GRAPH = "graph.microsoft.com/v1.0"
SITE = "https://barboza.sharepoint.com/sites/Central"
GROUP = "6f1c2a3b-0000-4000-8000-000000000001"
USER = "7a2b3c4d-0000-4000-8000-000000000002"


async def _no_sleep(_seconds: float) -> None:
    return None


def _token(oid: str = "oid-1", expires_in: int = 3600) -> DelegatedToken:
    return DelegatedToken("tok", int(time.time()) + expires_in, oid, "tid", "tecnico@barboza.com.br")


def _factory(server: FakeGraphServer) -> DelegatedGraphFactory:
    return DelegatedGraphFactory(transport=server.transport, sleep=_no_sleep)


def _site_routes(server: FakeGraphServer) -> None:
    server.add(f"{GRAPH}/sites/barboza.sharepoint.com:/sites/Central", json_response(200, {"id": "site-1"}))
    server.add(f"{GRAPH}/sites/site-1/drives", json_response(200, {"value": [
        {"id": "b!docs", "webUrl": f"{SITE}/Documentos%20Compartilhados"},
        {"id": "b!fiscal", "webUrl": f"{SITE}/Fiscal"},
    ]}))
    server.add(f"{GRAPH}/drives/b!docs/root:/Empresas%20INATIVAS/2024",
               json_response(200, {"id": "item-1", "name": "2024", "folder": {"childCount": 3},
                                   "webUrl": f"{SITE}/Documentos%20Compartilhados/Empresas%20INATIVAS/2024"}))


async def test_resolve_item_by_site_library_and_path() -> None:
    server = FakeGraphServer()
    _site_routes(server)
    async with _factory(server).open(_token()) as graph:
        item = await graph.resolve_item(SITE, "Documentos Compartilhados", "Documentos Compartilhados/Empresas INATIVAS/2024")
    assert (item.drive_id, item.item_id, item.name, item.is_folder) == ("b!docs", "item-1", "2024", True)
    assert all(r.headers["Authorization"] == "Bearer tok" for r in server.requests)  # token do técnico


async def test_resolve_item_on_root_site_uses_host_only() -> None:
    server = FakeGraphServer()
    root = "https://barboza.sharepoint.com"
    server.add(f"{GRAPH}/sites/barboza.sharepoint.com", json_response(200, {"id": "root-site"}))
    server.add(f"{GRAPH}/sites/root-site/drives", json_response(200, {"value": [
        {"id": "b!root", "webUrl": f"{root}/Documentos%20Compartilhados"}]}))
    server.add(f"{GRAPH}/drives/b!root/root:/Pasta", json_response(200, {"id": "item-r", "name": "Pasta", "folder": {}}))
    async with _factory(server).open(_token()) as graph:
        item = await graph.resolve_item(root, "Documentos Compartilhados", "Documentos Compartilhados/Pasta")
    assert item.item_id == "item-r"


async def test_writes_are_not_repeated_by_app_retry() -> None:
    """Uma resposta perdida depois de aplicada não deve virar uma segunda alteração."""
    from app.core.delegated_graph import ItemRef

    server = FakeGraphServer()
    server.add(f"{GRAPH}/drives/b%21docs/items/item-1/permissions/p-link",
               json_response(500, {"error": {"code": "generalException", "message": "x"}}))
    server.add(f"{GRAPH}/groups/{GROUP}/members/$ref", json_response(502, {"error": {"code": "x", "message": "x"}}))
    async with _factory(server).open(_token()) as graph:
        with pytest.raises(GraphError):
            await graph.delete_permission(ItemRef("b!docs", "item-1", "x", None, True), "p-link")
        with pytest.raises(GraphError):
            await graph.add_member(GROUP, USER)
    assert [r.method for r in server.requests] == ["DELETE", "POST"]


async def test_resolve_item_missing_library_or_item() -> None:
    server = FakeGraphServer()
    _site_routes(server)
    async with _factory(server).open(_token()) as graph:
        with pytest.raises(ItemNotFound, match="Biblioteca 'Contbil'"):
            await graph.resolve_item(SITE, "Contbil", "Contbil/A")
        with pytest.raises(ItemNotFound, match="Pasta ou arquivo"):
            await graph.resolve_item(SITE, "Fiscal", "Fiscal/apagado.pdf")


async def test_list_permissions_parses_links_people_and_site_groups() -> None:
    server = FakeGraphServer()
    base = f"{GRAPH}/drives/b%21docs/items/item-1/permissions"  # o SDK codifica o "!" do id da biblioteca
    second_page = json_response(200, {"value": [
        {"id": "p-grp", "roles": ["owner"], "grantedToV2": {"siteGroup": {"id": "3", "displayName": "Proprietários de Central"}}},
        {"id": "p-inh", "roles": ["read"], "inheritedFrom": {"id": "root"},
         "grantedToV2": {"group": {"id": "g1", "displayName": "Fiscal"}}},
    ]})
    for query in ("?$skiptoken=2", "?%24skiptoken=2"):
        server.add(f"{base}{query}", second_page)
    server.add(base, json_response(200, {
        "value": [
            {"id": "p-link", "roles": ["write"], "link": {"scope": "organization", "type": "edit"}},
            {"id": "p-user", "roles": ["read"],
             "grantedToV2": {"user": {"id": "u1", "displayName": "Ana", "email": "ana@barboza.com.br"}}},
        ],
        "@odata.nextLink": f"https://{base}?$skiptoken=2",
    }))
    async with _factory(server).open(_token()) as graph:
        from app.core.delegated_graph import ItemRef

        found = await graph.list_permissions(ItemRef("b!docs", "item-1", "2024", None, True))
    assert [(p.permission_id, p.kind, p.target) for p in found] == [
        ("p-link", "link", ""), ("p-user", "user", "Ana (ana@barboza.com.br)"),
        ("p-grp", "site_group", "Proprietários de Central"), ("p-inh", "group", "Fiscal")]
    assert found[0].link_scope == "organization" and found[0].link_type == "edit"
    assert found[3].inherited is True and found[0].inherited is None
    assert len(server.requests) == 2  # segue o nextLink


async def test_delete_permission_uses_item_endpoint_and_maps_404() -> None:
    from app.core.delegated_graph import ItemRef

    server = FakeGraphServer()
    url = f"{GRAPH}/drives/b%21docs/items/item-1/permissions/p-link"
    server.add(url, lambda _r: httpx.Response(204), json_response(404, {"error": {"code": "itemNotFound", "message": "x"}}))
    item = ItemRef("b!docs", "item-1", "2024", None, True)
    async with _factory(server).open(_token()) as graph:
        await graph.delete_permission(item, "p-link")
        with pytest.raises(PermissionGone):
            await graph.delete_permission(item, "p-link")
    assert [r.method for r in server.requests] == ["DELETE", "DELETE"]


async def test_add_member_posts_directory_object_reference() -> None:
    server = FakeGraphServer()
    server.add(f"{GRAPH}/groups/{GROUP}/members/$ref", lambda _r: httpx.Response(204),
               json_response(400, {"error": {"code": "Request_BadRequest",
                                             "message": "One or more added object references already exist"}}))
    async with _factory(server).open(_token()) as graph:
        await graph.add_member(GROUP, USER)
        with pytest.raises(AlreadyMember):
            await graph.add_member(GROUP, USER)
    first = server.requests[0]
    assert first.method == "POST"
    assert json.loads(first.content) == {"@odata.id": f"https://graph.microsoft.com/v1.0/directoryObjects/{USER}"}


async def test_remove_member_always_uses_ref() -> None:
    server = FakeGraphServer()
    server.add(f"{GRAPH}/groups/{GROUP}/members/{USER}/$ref", lambda _r: httpx.Response(204),
               json_response(404, {"error": {"code": "Request_ResourceNotFound", "message": "x"}}))
    async with _factory(server).open(_token()) as graph:
        await graph.remove_member(GROUP, USER)
        with pytest.raises(NotMember):
            await graph.remove_member(GROUP, USER)
    assert all(r.method == "DELETE" and r.url.raw_path.decode().endswith("/$ref") for r in server.requests)


async def test_member_ids_must_be_guids() -> None:
    server = FakeGraphServer()
    async with _factory(server).open(_token()) as graph:
        with pytest.raises(GraphError, match="inválido"):
            await graph.remove_member(GROUP, "../../users/x")
        with pytest.raises(GraphError, match="inválido"):
            await graph.add_member("grupo", USER)
    assert server.requests == []


def test_site_and_path_helpers() -> None:
    assert split_site_url("https://Barboza.SharePoint.com/sites/Central/") == ("barboza.sharepoint.com", "/sites/Central")
    for bad in ("http://barboza.sharepoint.com/sites/x", "https://evil.example/sites/x",
                "https://barboza.sharepoint.com/sites/../teams/x"):
        with pytest.raises(ItemNotFound):
            split_site_url(bad)
    assert path_in_library("Fiscal/EMPRESAS/2024", "fiscal") == "EMPRESAS/2024"
    for bad in ("Fiscal", "Contbil/A", "Fiscal/../Contbil/A", "Fiscal/./A"):
        with pytest.raises(ItemNotFound):
            path_in_library(bad, "Fiscal")


# ---------- Guarda do token ----------

def test_token_store_returns_only_valid_token_of_same_account() -> None:
    store = DelegatedTokenStore()
    key = store.put(_token("oid-1"))
    assert store.get(key, "oid-2") is None  # outra conta: descarta
    assert store.get(key, "oid-1") is None
    key = store.put(_token("oid-1"))
    assert store.get(key, "oid-1") is not None
    expired = store.put(_token("oid-1", expires_in=60))  # dentro da margem de expiração
    assert store.get(expired, "oid-1") is None
    assert store.get(None, "oid-1") is None and store.get("nao-existe", "oid-1") is None
    assert "tok" not in repr(_token())


def test_token_store_is_bounded() -> None:
    store = DelegatedTokenStore(max_tokens=2)
    first = store.put(_token(expires_in=1000))
    store.put(_token(expires_in=3000))
    store.put(_token(expires_in=2000))
    assert len(store) == 2 and store.get(first, "oid-1") is None


class _FakeMsal:
    def __init__(self, result: dict) -> None:
        self.result = result
        self.removed: list[dict] = []
        self.flows: list[dict] = []

    def initiate_auth_code_flow(self, **kwargs: object) -> dict:
        self.flows.append(kwargs)
        return {"state": "s", "auth_uri": "https://login"}

    def acquire_token_by_auth_code_flow(self, flow: dict, params: dict) -> dict:
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def get_accounts(self) -> list[dict]:
        return [{"home_account_id": "oid-1.tid-1"}, {"home_account_id": "outra.tid-1"}]

    def remove_account(self, account: dict) -> None:
        self.removed.append(account)


def _result(settings: Settings, scope: str) -> dict:
    return {"access_token": "tok", "expires_in": 3600, "scope": scope,
            "id_token_claims": {"oid": "oid-1", "tid": "tid-1", "preferred_username": "t@x",
                                "iss": f"https://login.microsoftonline.com/{settings.tenant_id}/v2.0",
                                "aud": settings.client_id}}


def test_finish_delegated_accepts_short_scope_names_and_drops_refresh_token(settings: Settings) -> None:
    fake = _FakeMsal(_result(settings, "Files.ReadWrite.All GroupMember.ReadWrite.All openid profile "
                                       "https://graph.microsoft.com/Sites.Read.All email"))
    oidc = OidcClient(settings, None, app=fake)  # type: ignore[arg-type]
    token = oidc.finish_delegated({}, {})
    assert token.oid == "oid-1" and token.access_token == "tok" and token.expires_at > time.time()
    assert fake.removed == [{"home_account_id": "oid-1.tid-1"}]  # só a conta que autorizou sai do cache
    oidc.start_delegated("t@x")
    assert fake.flows[-1]["login_hint"] == "t@x"
    assert {s.rsplit("/", 1)[1] for s in fake.flows[-1]["scopes"]} == {
        "Files.ReadWrite.All", "Sites.Read.All", "GroupMember.ReadWrite.All"}


def test_finish_delegated_refuses_missing_scopes_and_errors(settings: Settings) -> None:
    oidc = OidcClient(settings, None, app=_FakeMsal(_result(settings, "Files.ReadWrite.All openid")))  # type: ignore[arg-type]
    with pytest.raises(AccessDenied, match="Sites.Read.All, GroupMember.ReadWrite.All"):
        oidc.finish_delegated({}, {})
    failed = OidcClient(settings, None, app=_FakeMsal({"error": "consent_required"}))  # type: ignore[arg-type]
    with pytest.raises(AccessDenied, match="recusou"):
        failed.finish_delegated({}, {})
    other_app = _result(settings, "Files.ReadWrite.All Sites.Read.All GroupMember.ReadWrite.All")
    other_app["id_token_claims"]["aud"] = "outro-app"
    with pytest.raises(AccessDenied, match="outro aplicativo"):
        OidcClient(settings, None, app=_FakeMsal(other_app)).finish_delegated({}, {})  # type: ignore[arg-type]
    broken = OidcClient(settings, None, app=_FakeMsal(ValueError("state mismatch")))  # type: ignore[arg-type]
    with pytest.raises(AccessDenied, match="Falha no login"):
        broken.finish_delegated({}, {})
    with pytest.raises(AccessDenied, match="Falha no login"):
        broken.finish({}, {})


def test_normal_login_does_not_keep_refresh_token_in_msal_cache(settings: Settings) -> None:
    fake = _FakeMsal(_result(settings, "openid profile"))
    OidcClient(settings, None, app=fake).finish({}, {})  # type: ignore[arg-type]
    assert fake.removed == [{"home_account_id": "oid-1.tid-1"}]


# ---------- Tela de pastas ----------

async def test_list_drives_keeps_display_name_and_address() -> None:
    server = FakeGraphServer()
    server.add(f"{GRAPH}/sites/barboza.sharepoint.com:/sites/Central", json_response(200, {"id": "site-1"}))
    server.add(f"{GRAPH}/sites/site-1/drives", json_response(200, {"value": [
        {"id": "b!fiscal", "name": "Fiscal", "webUrl": f"{SITE}/Fiscal"},
        {"id": "b!cont", "name": "Contábil", "webUrl": f"{SITE}/Contbil"},
        {"id": "b!outro", "name": "Outro site", "webUrl": "https://barboza.sharepoint.com/sites/Outro/Docs"},
    ]}))
    async with _factory(server).open(_token()) as graph:
        drives = await graph.list_drives(SITE)
    assert [(d.drive_id, d.name, d.address) for d in drives] == [("b!cont", "Contábil", "Contbil"),
                                                                 ("b!fiscal", "Fiscal", "Fiscal")]


async def test_folder_by_path_and_library_root() -> None:
    server = FakeGraphServer()
    server.add(f"{GRAPH}/drives/b!docs/root", json_response(200, {"id": "root-1", "name": "root", "folder": {}}))
    server.add(f"{GRAPH}/drives/b!docs/root:/A%20B/C", json_response(200, {"id": "c-1", "name": "C", "folder": {}}))
    async with _factory(server).open(_token()) as graph:
        assert (await graph.folder("b!docs", "")).item_id == "root-1"
        assert (await graph.folder("b!docs", "/A B/C/")).item_id == "c-1"
        with pytest.raises(ItemNotFound, match="Caminho de pasta inválido"):
            await graph.folder("b!docs", "A/../B")
    assert len(server.requests) == 2


async def test_list_subfolders_selects_and_keeps_only_folders() -> None:
    from app.core.delegated_graph import ItemRef

    server = FakeGraphServer()
    base = f"{GRAPH}/drives/b%21docs/items/item-1/children"
    server.add(f"{base}?$select=id,name,folder&$top=200", json_response(200, {
        "value": [{"id": "f2", "name": "Zeta", "folder": {"childCount": 1}}, {"id": "x", "name": "nota.pdf"}],
        "@odata.nextLink": f"https://{base}?$skiptoken=2"}))
    server.add(f"{base}?$skiptoken=2", json_response(200, {"value": [{"id": "f1", "name": "alfa", "folder": {"childCount": 0}}]}))
    async with _factory(server).open(_token()) as graph:
        folders = await graph.list_subfolders(ItemRef("b!docs", "item-1", "x", None, True))
    assert [(f.item_id, f.name, f.child_count) for f in folders] == [("f1", "alfa", 0), ("f2", "Zeta", 1)]


async def test_grant_access_keeps_inherited_permissions_and_does_not_notify() -> None:
    from app.core.delegated_graph import GrantFailed, ItemRef, Recipient

    server = FakeGraphServer()
    server.add(f"{GRAPH}/drives/b%21docs/items/item-1/invite",
               json_response(200, {"value": [{"id": "new-1", "roles": ["write"],
                                              "grantedToV2": {"user": {"id": USER, "displayName": "Ana"}}}]}),
               json_response(200, {"value": []}))
    item = ItemRef("b!docs", "item-1", "x", None, True)
    async with _factory(server).open(_token()) as graph:
        created = await graph.grant_access(item, Recipient(object_id=USER), "write")
        with pytest.raises(GrantFailed):
            await graph.grant_access(item, Recipient(email="grupo@barboza.com.br"), "read")
        with pytest.raises(GraphError, match="Nível de acesso"):
            await graph.grant_access(item, Recipient(email="a@b.com"), "owner")
        with pytest.raises(GraphError, match="destinatário"):
            await graph.grant_access(item, Recipient(), "read")
    assert [p.permission_id for p in created] == ["new-1"]
    body = json.loads(server.requests[0].content)
    # retainInheritedPermissions=false faria a Microsoft remover todos os acessos da pasta
    assert body == {"recipients": [{"objectId": USER}], "roles": ["write"], "requireSignIn": True,
                    "sendInvitation": False, "retainInheritedPermissions": True}
    assert json.loads(server.requests[1].content)["recipients"] == [{"email": "grupo@barboza.com.br"}]
    assert len(server.requests) == 2  # entradas inválidas não chegam ao Graph


async def test_group_mail() -> None:
    server = FakeGraphServer()
    server.add(f"{GRAPH}/groups/{GROUP}?$select=id,mail", json_response(200, {"id": GROUP, "mail": "fiscal@barboza.com.br"}))
    async with _factory(server).open(_token()) as graph:
        assert await graph.group_mail(GROUP) == "fiscal@barboza.com.br"
