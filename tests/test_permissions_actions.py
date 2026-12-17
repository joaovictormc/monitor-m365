"""Alterações do módulo 3: autorização delegada do técnico, remoção de acesso e membros de grupo.

Regras verificadas: só técnicos da LAB, token só em memória e da mesma conta, ids conferidos contra o cliente
da sessão, CSRF, registro no audit_log e mensagens claras quando a Microsoft recusa.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select

from app.core.delegated_graph import AlreadyMember, ItemPermission, PermissionGone
from app.core.graph_client import GraphAuthError, GraphError
from app.core.models import AuditLog
from app.modules.permissions.models import GroupMembership, SectorGroup
from app.modules.usage.models import M365User
from tests.conftest import Web
from tests.test_permissions_routes import SITE, _seed

FOLDER_PERMS = [
    ItemPermission("perm-link", "link", "", ("write",), "organization", "edit"),
    ItemPermission("perm-user", "user", "Alertas (alertas@barboza.com.br)", ("write",)),
    ItemPermission("perm-owners", "site_group", "Proprietários de Central", ("owner",)),
]


def _setup(web: Web) -> dict[str, int]:
    ids = _seed(web)
    web.delegated.gateway.add_item(SITE, "Fiscal", "Fiscal/Empresas INATIVAS", "item-folder", FOLDER_PERMS)
    return ids


def _audit(web: Web, action: str) -> list[AuditLog]:
    with web.database.session() as s:
        return list(s.scalars(select(AuditLog).where(AuditLog.action == action)))


def _user(web: Web, tenant_id: int, entra_id: str, name: str) -> int:
    with web.database.session() as s:
        user = M365User(tenant_id=tenant_id, entra_id=entra_id, upn=f"{name.lower()}@barboza.com.br",
                        display_name=name, is_deleted=False)
        s.add(user)
        s.commit()
        return user.id


def _membership_id(web: Web, member_id: str) -> int:
    with web.database.session() as s:
        return s.scalar(select(GroupMembership.id).where(GroupMembership.member_id == member_id))


# ---------- Autorização delegada ----------

def test_manager_cannot_reach_any_change_route(web: Web) -> None:
    ids = _setup(web)
    web.login_manager_a()
    token = web.csrf("/permissions")
    assert web.client.post("/auth/delegated", data={"csrf_token": token}, follow_redirects=False).status_code == 403
    assert web.client.get(f"/permissions/events/{ids['link']}/access").status_code == 403
    posts = [(f"/permissions/events/{ids['link']}/access/remove", {"permission_id": "perm-link"}),
             (f"/permissions/groups/{ids['group_a']}/members/add", {"user_id": "1"}),
             (f"/permissions/groups/{ids['group_a']}/members/{_membership_id(web, 'u1')}/remove", {})]
    for url, data in posts:
        assert web.client.post(url, data={**data, "csrf_token": token}).status_code == 403
    assert web.delegated.gateway.calls == []
    page = web.client.get(f"/permissions/groups/{ids['group_a']}").text
    assert "Remover" not in page and "Incluir pessoa" not in page and "Autorizar" not in page
    item = web.client.get(f"/permissions/events/{ids['link']}").text
    assert "Ver acessos atuais" not in item


def test_staff_without_authorization_is_asked_to_authorize(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    page = web.client.get(f"/permissions/events/{ids['link']}/access")
    assert page.status_code == 200
    assert "Autorizar com minha conta" in page.text
    assert f'name="next" value="/permissions/events/{ids['link']}/access"' in page.text
    assert 'action="/auth/delegated"' in page.text
    assert web.delegated.gateway.calls == []


def test_authorization_keeps_token_server_side_and_returns_to_page(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    target = f"/permissions/events/{ids['link']}/access"
    done = web.authorize(target)
    assert done.status_code == 303 and done.headers["location"] == target
    assert web.oidc.login_hints == ["tecnico@aaaa.test"]
    assert "delegated-token" not in web.client.cookies.get("m365_session", "")
    page = web.client.get(target)
    assert "Grupo do SharePoint" in page.text and "pessoas da organização" in page.text
    assert web.delegated.gateway.tokens and web.delegated.gateway.tokens[-1].startswith("delegated-token-")
    assert len(_audit(web, "auth.delegated")) == 1


def test_authorization_start_requires_post_with_csrf(web: Web) -> None:
    _setup(web)
    web.login_lab()
    assert web.client.get("/auth/delegated", follow_redirects=False).status_code == 405
    assert web.client.post("/auth/delegated", data={"next": "/permissions"}, follow_redirects=False).status_code == 403
    assert web.oidc.login_hints == []


def test_authorization_rejects_external_next(web: Web) -> None:
    _setup(web)
    web.login_lab()
    for evil in ("//evil.example/x", "https://evil.example", "/\\evil.example"):
        done = web.authorize(evil)
        assert done.headers["location"] == "/permissions", evil


def test_authorization_with_another_account_is_refused(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    done = web.authorize(oid="outra-conta")
    assert done.status_code == 403
    page = web.client.get(f"/permissions/events/{ids['link']}/access")
    assert "Autorizar com minha conta" in page.text
    assert len(web.client.app.state.delegated_tokens) == 0


def test_logout_and_new_login_discard_token(web: Web) -> None:
    _setup(web)
    web.login_lab()
    web.authorize()
    store = web.client.app.state.delegated_tokens
    assert len(store) == 1
    web.client.post("/auth/logout", data={"csrf_token": web.csrf("/permissions")})
    assert len(store) == 0
    web.login_lab()
    web.authorize()
    assert len(store) == 1
    # Novo login no mesmo navegador (mesmo cookie de sessão)
    web.oidc.claims_by_code["relogin"] = dict(web.last_claims)
    web.client.get("/auth/login", follow_redirects=False)
    web.client.get("/auth/callback?code=relogin&state=fixed-state", follow_redirects=False)
    assert len(store) == 0


def test_manager_session_cannot_use_staff_token_of_other_session(web: Web) -> None:
    """O token é da conta que autorizou: outra sessão (outra conta) não o encontra."""
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    web.login_lab()  # nova sessão, outra conta (novo oid): precisa autorizar de novo
    assert "Autorizar com minha conta" in web.client.get(f"/permissions/events/{ids['link']}/access").text


# ---------- Acessos atuais e remoção ----------

def test_remove_access_calls_graph_records_audit_and_refreshes(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    url = f"/permissions/events/{ids['link']}/access"
    removed = web.client.post(f"{url}/remove", data={"permission_id": "perm-link", "csrf_token": web.csrf(url)})
    assert removed.status_code == 200
    gw = web.delegated.gateway
    assert ("delete_permission", "item-folder", "perm-link") in gw.calls
    assert [c for c in gw.calls if c[0] == "delete_permission"] == [("delete_permission", "item-folder", "perm-link")]
    assert ("resolve_item", SITE, "Fiscal", "Fiscal/Empresas INATIVAS") in gw.calls
    assert "Acesso removido: link para pessoas da organização (edição)" in removed.text
    assert "perm-link" not in removed.text  # lista recarregada sem o acesso
    [entry] = _audit(web, "permissions.remove_access")
    assert entry.actor == "tecnico@aaaa.test" and entry.target == "Fiscal/Empresas INATIVAS"
    assert entry.details["permission_id"] == "perm-link" and entry.details["link_scope"] == "organization"
    assert entry.details["resultado"] == "removido"


def test_remove_access_already_gone_is_recorded_as_such(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    web.delegated.gateway.fail["delete_permission"] = PermissionGone("O acesso já não existe no item", 404)
    url = f"/permissions/events/{ids['link']}/access"
    page = web.client.post(f"{url}/remove", data={"permission_id": "perm-user", "csrf_token": web.csrf(url)})
    assert "já não existia no item" in page.text
    [entry] = _audit(web, "permissions.remove_access")
    assert entry.details["resultado"] == "já não existia"


def test_remove_access_htmx_returns_fragment(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    url = f"/permissions/events/{ids['link']}/access"
    token = web.csrf(url)
    part = web.client.post(f"{url}/remove", data={"permission_id": "perm-user"},
                           headers={"HX-Request": "true", "X-CSRF-Token": token})
    assert part.status_code == 200 and part.text.lstrip().startswith('<section class="panel" id="access">')


def test_remove_unknown_permission_does_not_delete(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    url = f"/permissions/events/{ids['link']}/access"
    page = web.client.post(f"{url}/remove", data={"permission_id": "nao-existe", "csrf_token": web.csrf(url)})
    assert "Acesso não encontrado no item" in page.text
    assert not [c for c in web.delegated.gateway.calls if c[0] == "delete_permission"]
    assert _audit(web, "permissions.remove_access") == []


def test_remove_access_refused_by_microsoft_shows_reason(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    web.delegated.gateway.fail["delete_permission"] = GraphAuthError("Graph 403: accessDenied", 403)
    url = f"/permissions/events/{ids['link']}/access"
    page = web.client.post(f"{url}/remove", data={"permission_id": "perm-owners", "csrf_token": web.csrf(url)})
    assert "proprietária do site" in page.text and "herdado" in page.text
    assert _audit(web, "permissions.remove_access") == []


def test_expired_token_asks_for_new_authorization(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    web.delegated.gateway.fail["resolve_item"] = GraphError("Graph 401: InvalidAuthenticationToken", 401)
    page = web.client.get(f"/permissions/events/{ids['link']}/access")
    assert "expirou" in page.text and "Autorizar com minha conta" in page.text
    assert len(web.client.app.state.delegated_tokens) == 0


def test_access_only_for_folders_and_files(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    page = web.client.get(f"/permissions/events/{ids['lib']}/access")
    assert "Só é possível ver e alterar acessos de pastas e arquivos" in page.text
    assert web.delegated.gateway.calls == []


def test_other_client_event_is_not_found_even_for_staff(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    assert web.client.get(f"/permissions/events/{ids['b1']}/access").status_code == 404
    token = web.csrf("/permissions")
    gone = web.client.post(f"/permissions/events/{ids['b1']}/access/remove",
                           data={"permission_id": "x", "csrf_token": token})
    assert gone.status_code == 404
    assert web.delegated.gateway.calls == []


def test_remove_access_requires_csrf(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    denied = web.client.post(f"/permissions/events/{ids['link']}/access/remove", data={"permission_id": "perm-link"})
    assert denied.status_code == 403
    assert not [c for c in web.delegated.gateway.calls if c[0] == "delete_permission"]


def test_item_page_offers_live_access_to_staff(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    assert f"/permissions/events/{ids['link']}/access" in web.client.get(f"/permissions/events/{ids['link']}").text
    assert "Ver acessos atuais" not in web.client.get(f"/permissions/events/{ids['lib']}").text


def test_exceptions_link_to_item_history(web: Web) -> None:
    ids = _setup(web)
    web.login_manager_a()
    assert f'href="/permissions/events/{ids["file"]}"' in web.client.get("/permissions").text


# ---------- Membros dos grupos de setor ----------

def test_add_member_updates_group_and_audit(web: Web) -> None:
    ids = _setup(web)
    user_id = _user(web, web.tenant_a, "d1d1d1d1-0000-0000-0000-000000000001", "Diana")
    web.login_lab()
    web.authorize()
    page_url = f"/permissions/groups/{ids['group_a']}"
    page = web.client.get(page_url).text
    assert "Incluir pessoa" in page and "Diana" in page
    done = web.client.post(f"{page_url}/members/add", data={"user_id": user_id, "csrf_token": web.csrf(page_url)})
    assert done.status_code == 200 and "Diana incluído(a) em Projetos" in done.text
    assert ("add_member", "g-projetos", "d1d1d1d1-0000-0000-0000-000000000001") in web.delegated.gateway.calls
    with web.database.session() as s:
        row = s.scalar(select(GroupMembership).where(GroupMembership.member_id == "d1d1d1d1-0000-0000-0000-000000000001"))
        assert row is not None and row.removed_at is None and not row.baseline and row.tenant_id == web.tenant_a
    [entry] = _audit(web, "permissions.group_member_add")
    assert entry.target == "Projetos" and entry.details["membro"] == "d1d1d1d1-0000-0000-0000-000000000001"


def test_add_member_already_in_group_is_not_an_error(web: Web) -> None:
    ids = _setup(web)
    user_id = _user(web, web.tenant_a, "d1d1d1d1-0000-0000-0000-000000000002", "Edu")
    web.login_lab()
    web.authorize()
    web.delegated.gateway.fail["add_member"] = AlreadyMember("A pessoa já é membro do grupo", 400)
    url = f"/permissions/groups/{ids['group_a']}"
    done = web.client.post(f"{url}/members/add", data={"user_id": user_id, "csrf_token": web.csrf(url)})
    assert "Edu já era membro de Projetos" in done.text
    [entry] = _audit(web, "permissions.group_member_add")
    assert entry.details["resultado"] == "já era membro"


def test_remove_member_updates_group_and_audit(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    url = f"/permissions/groups/{ids['group_a']}"
    membership = _membership_id(web, "u2")
    done = web.client.post(f"{url}/members/{membership}/remove", data={"csrf_token": web.csrf(url)},
                           headers={"HX-Request": "true"})
    assert done.status_code == 200 and done.text.lstrip().startswith('<section class="panel" id="members">')
    assert "Bruno removido(a) de Projetos" in done.text
    assert ("remove_member", "g-projetos", "u2") in web.delegated.gateway.calls
    with web.database.session() as s:
        assert s.get(GroupMembership, membership).removed_at is not None
    [entry] = _audit(web, "permissions.group_member_remove")
    assert entry.details["resultado"] == "removido"


def test_member_change_refused_keeps_local_state(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    web.delegated.gateway.fail["remove_member"] = GraphAuthError("Graph 403: Authorization_RequestDenied", 403)
    url = f"/permissions/groups/{ids['group_a']}"
    membership = _membership_id(web, "u1")
    done = web.client.post(f"{url}/members/{membership}/remove", data={"csrf_token": web.csrf(url)})
    assert "proprietária do grupo" in done.text
    with web.database.session() as s:
        assert s.get(GroupMembership, membership).removed_at is None
    assert _audit(web, "permissions.group_member_remove") == []


def test_member_ids_from_other_client_are_rejected(web: Web) -> None:
    ids = _setup(web)
    rival_user = _user(web, web.tenant_b, "d1d1d1d1-0000-0000-0000-00000000000b", "Rival")
    web.login_lab()
    web.authorize()
    token = web.csrf("/permissions")
    url = f"/permissions/groups/{ids['group_a']}"
    assert web.client.post(f"{url}/members/add", data={"user_id": rival_user, "csrf_token": token}).status_code == 404
    rival_member = _membership_id(web, "z1")
    assert web.client.post(f"{url}/members/{rival_member}/remove", data={"csrf_token": token}).status_code == 404
    other_group = f"/permissions/groups/{ids['group_b']}"
    assert web.client.post(f"{other_group}/members/{rival_member}/remove",
                           data={"csrf_token": token}).status_code == 404
    assert web.delegated.gateway.calls == []


def test_distribution_or_missing_group_cannot_be_changed(web: Web) -> None:
    ids = _setup(web)
    with web.database.session() as s:
        s.get(SectorGroup, ids["group_a"]).missing = True
        s.commit()
    web.login_lab()
    web.authorize()
    url = f"/permissions/groups/{ids['group_a']}"
    assert "não podem ser alterados pelo painel" in web.client.get(url).text
    done = web.client.post(f"{url}/members/{_membership_id(web, 'u1')}/remove", data={"csrf_token": web.csrf(url)})
    assert done.status_code == 400
    assert web.delegated.gateway.calls == []


def test_group_page_without_authorization_shows_button_only(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    page = web.client.get(f"/permissions/groups/{ids['group_a']}").text
    assert "Autorizar com minha conta" in page and "Incluir pessoa" not in page
    url = f"/permissions/groups/{ids['group_a']}"
    done = web.client.post(f"{url}/members/{_membership_id(web, 'u1')}/remove", data={"csrf_token": web.csrf(url)})
    assert done.status_code == 200 and "Autorizar com minha conta" in done.text
    assert web.delegated.gateway.calls == []
    with web.database.session() as s:
        assert s.scalar(select(GroupMembership.removed_at).where(GroupMembership.member_id == "u1")) is None


def test_candidates_exclude_current_members_deleted_and_other_client(web: Web) -> None:
    ids = _setup(web)
    _user(web, web.tenant_b, "d1d1d1d1-0000-0000-0000-0000000000b2", "Forasteiro")
    with web.database.session() as s:
        s.add(M365User(tenant_id=web.tenant_a, entra_id="u1", upn="ana2@barboza.com.br", display_name="Ana Membro",
                       is_deleted=False, first_seen_at=datetime.now(UTC)))
        s.add(M365User(tenant_id=web.tenant_a, entra_id="d1d1d1d1-0000-0000-0000-0000000000d9",
                       upn="saiu@barboza.com.br", display_name="Excluido", is_deleted=True))
        s.commit()
    web.login_lab()
    web.authorize()
    page = web.client.get(f"/permissions/groups/{ids['group_a']}").text
    select_html = page[page.index('name="user_id"'):page.index("</select>")]
    for absent in ("Forasteiro", "Ana Membro", "Excluido"):
        assert absent not in select_html
