"""Tela "Acesso a pastas": navegar, conceder e remover acesso, só técnicos e só no cliente da sessão."""

from __future__ import annotations

from urllib.parse import urlencode

from sqlalchemy import select

from app.core.delegated_graph import DriveInfo, ItemPermission, Recipient
from app.core.graph_client import GraphAuthError
from app.core.models import AuditLog
from app.modules.permissions.models import SectorGroup
from app.modules.usage.models import M365User
from tests.conftest import Web
from tests.test_permissions_routes import _seed

SITE = "https://barboza.sharepoint.com/sites/Central"  # site monitorado do cliente A nos testes
FISCAL = DriveInfo("drive-fiscal", "Fiscal", "Fiscal")
CONTABIL = DriveInfo("drive-contabil", "Contábil", "Contbil")
ACME_PERMS = [ItemPermission("perm-ana", "user", "Ana (ana@barboza.com.br)", ("write",)),
              ItemPermission("perm-link", "link", "", ("read",), "organization", "view")]
ANA_ID = "a1a1a1a1-0000-0000-0000-000000000001"
RIVAL_ID = "b1b1b1b1-0000-0000-0000-000000000001"


def _setup(web: Web) -> dict[str, int]:
    ids = _seed(web)
    gw = web.delegated.gateway
    gw.drives[SITE] = [CONTABIL, FISCAL]
    gw.add_folder("drive-fiscal", "", "fiscal-root", subfolders=["EMPRESAS"])
    gw.add_folder("drive-fiscal", "EMPRESAS", "empresas", subfolders=["ACME"])
    gw.add_folder("drive-fiscal", "EMPRESAS/ACME", "acme", ACME_PERMS, subfolders=["2026"])
    with web.database.session() as s:
        ana = M365User(tenant_id=web.tenant_a, entra_id=ANA_ID, upn="ana.pastas@barboza.com.br", display_name="Ana")
        rival = M365User(tenant_id=web.tenant_b, entra_id=RIVAL_ID, upn="zeca.pastas@rival.com.br", display_name="Zeca Rival")
        s.add_all([ana, rival])
        s.commit()
        ids["ana"], ids["rival"] = ana.id, rival.id
    return ids


def _url(**params: object) -> str:
    return f"/permissions/folders?{urlencode(params)}"


def _post(web: Web, action: str, **data: object):
    token = web.csrf(_url(site=0, drive="drive-fiscal", path="EMPRESAS/ACME"))
    form = {"site": 0, "drive": "drive-fiscal", "path": "EMPRESAS/ACME", "csrf_token": token, **data}
    return web.client.post(f"/permissions/folders/{action}", data=form)


def _audit(web: Web, action: str) -> list[AuditLog]:
    with web.database.session() as s:
        return list(s.scalars(select(AuditLog).where(AuditLog.action == action)))


def _calls(web: Web, name: str) -> list[tuple]:
    return [c for c in web.delegated.gateway.calls if c[0] == name]


def test_manager_cannot_open_or_change_folders(web: Web) -> None:
    ids = _setup(web)
    web.login_manager_a()
    assert web.client.get("/permissions/folders").status_code == 403
    token = web.csrf("/permissions")
    base = {"site": 0, "drive": "drive-fiscal", "path": "EMPRESAS/ACME", "csrf_token": token}
    assert web.client.post("/permissions/folders/grant",
                           data={**base, "target": f"user:{ids['ana']}", "role": "read"}).status_code == 403
    assert web.client.post("/permissions/folders/remove", data={**base, "permission_id": "perm-ana"}).status_code == 403
    assert "Acesso a pastas" not in web.client.get("/permissions").text
    assert web.delegated.gateway.calls == []


def test_staff_must_authorize_first(web: Web) -> None:
    _setup(web)
    web.login_lab()
    assert "Acesso a pastas" in web.client.get("/permissions").text
    page = web.client.get(_url(site=0, drive="drive-fiscal", path="EMPRESAS/ACME")).text
    assert "Autorizar com minha conta" in page
    assert 'name="next" value="/permissions/folders?site=0&amp;drive=drive-fiscal&amp;path=EMPRESAS%2FACME"' in page
    assert web.delegated.gateway.calls == []


def test_browse_libraries_folders_and_access(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    libraries = web.client.get("/permissions/folders").text
    assert "Contábil" in libraries and "Escolha uma biblioteca" in libraries
    root = web.client.get(_url(site=0, drive="drive-fiscal")).text
    assert "EMPRESAS" in root and "Escolha uma pasta" in root and 'action="/permissions/folders/grant"' not in root
    page = web.client.get(_url(site=0, drive="drive-fiscal", path="EMPRESAS/ACME")).text
    assert "Quem tem acesso a ACME" in page and "Ana (ana@barboza.com.br)" in page and "2026" in page
    assert "pessoas da organização" in page and 'value="perm-ana"' in page
    # Opções de concessão: só grupos e pessoas do cliente da sessão
    assert f'value="group:{ids["group_a"]}"' in page and f'value="user:{ids["ana"]}"' in page
    assert "Zeca Rival" not in page and "Rival Secreto" not in page


def test_grant_to_group_uses_group_email_and_is_audited(web: Web) -> None:
    ids = _setup(web)
    web.delegated.gateway.group_mails["g-projetos"] = "projetos@barboza.com.br"
    web.login_lab()
    web.authorize()
    done = _post(web, "grant", target=f"group:{ids['group_a']}", role="write")
    assert done.status_code == 200 and "Acesso de Edição concedido a Projetos em ACME" in done.text
    [(_, item_id, recipient, role)] = _calls(web, "grant_access")
    assert (item_id, recipient, role) == ("acme", Recipient(email="projetos@barboza.com.br"), "write")
    [entry] = _audit(web, "permissions.grant_access")
    assert entry.target == "EMPRESAS/ACME" and entry.details["biblioteca"] == "Fiscal"
    assert entry.details["papel"] == "write" and entry.details["para_quem"] == "Projetos"


def test_grant_to_group_without_email_uses_object_id(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    _post(web, "grant", target=f"group:{ids['group_a']}", role="read")
    [(_, _, recipient, _)] = _calls(web, "grant_access")
    assert recipient == Recipient(object_id="g-projetos")


def test_grant_to_person_uses_entra_id(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    done = _post(web, "grant", target=f"user:{ids['ana']}", role="read")
    assert "Acesso de Leitura concedido a Ana" in done.text
    [(_, _, recipient, role)] = _calls(web, "grant_access")
    assert recipient == Recipient(object_id=ANA_ID) and role == "read"


def test_grant_rejects_other_client_and_bad_input(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    assert "Pessoa ou grupo não encontrado" in _post(web, "grant", target=f"user:{ids['rival']}", role="read").text
    assert "Pessoa ou grupo não encontrado" in _post(web, "grant", target=f"group:{ids['group_b']}", role="read").text
    assert "Escolha uma pessoa ou um grupo" in _post(web, "grant", target="user:abc", role="read").text
    assert _post(web, "grant", target=f"user:{ids['ana']}", role="owner").status_code == 422
    assert _calls(web, "grant_access") == []


def test_grant_requires_folder_below_library_and_known_library(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    at_root = _post(web, "grant", target=f"user:{ids['ana']}", role="read", path="")
    assert "acessos da biblioteca inteira são alterados no SharePoint" in at_root.text
    other_drive = _post(web, "grant", target=f"user:{ids['ana']}", role="read", drive="drive-de-outro-site")
    assert "Biblioteca não encontrada no site" in other_drive.text
    bad_path = _post(web, "grant", target=f"user:{ids['ana']}", role="read", path="EMPRESAS/../../x")
    assert "Caminho de pasta inválido" in bad_path.text
    assert _calls(web, "grant_access") == []


def test_grant_refused_by_microsoft(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    web.delegated.gateway.fail["grant_access"] = GraphAuthError("Graph 403: accessDenied", 403)
    done = _post(web, "grant", target=f"user:{ids['ana']}", role="read")
    assert "proprietária do site" in done.text
    assert _audit(web, "permissions.grant_access") == []


def test_remove_access_from_folder(web: Web) -> None:
    _setup(web)
    web.login_lab()
    web.authorize()
    done = _post(web, "remove", permission_id="perm-ana")
    assert "Acesso removido: pessoa Ana (ana@barboza.com.br)" in done.text
    assert _calls(web, "delete_permission") == [("delete_permission", "acme", "perm-ana")]
    assert 'value="perm-ana"' not in done.text
    [entry] = _audit(web, "permissions.remove_access")
    assert entry.details["pasta"] == "EMPRESAS/ACME" and entry.details["resultado"] == "removido"


def test_remove_unknown_permission_does_nothing(web: Web) -> None:
    _setup(web)
    web.login_lab()
    web.authorize()
    assert "Acesso não encontrado na pasta" in _post(web, "remove", permission_id="nao-existe").text
    assert _calls(web, "delete_permission") == []


def test_folder_changes_require_csrf_and_return_fragment_for_htmx(web: Web) -> None:
    ids = _setup(web)
    web.login_lab()
    web.authorize()
    form = {"site": 0, "drive": "drive-fiscal", "path": "EMPRESAS/ACME", "target": f"user:{ids['ana']}", "role": "read"}
    assert web.client.post("/permissions/folders/grant", data=form).status_code == 403
    token = web.csrf(_url(site=0, drive="drive-fiscal", path="EMPRESAS/ACME"))
    part = web.client.post("/permissions/folders/grant", data=form, headers={"HX-Request": "true", "X-CSRF-Token": token})
    assert part.text.lstrip().startswith('<section class="panel" id="folder">')


def test_without_monitored_sites(web: Web) -> None:
    _setup(web)
    from app.core.models import Tenant

    with web.database.session() as s:
        s.get(Tenant, web.tenant_a).monitored_sites = []
        s.commit()
    web.login_lab()
    web.authorize()
    assert "Nenhum site monitorado configurado" in web.client.get("/permissions/folders").text
    assert web.delegated.gateway.calls == []


def test_missing_group_is_not_offered(web: Web) -> None:
    ids = _setup(web)
    with web.database.session() as s:
        s.get(SectorGroup, ids["group_a"]).missing = True
        s.commit()
    web.login_lab()
    web.authorize()
    page = web.client.get(_url(site=0, drive="drive-fiscal", path="EMPRESAS/ACME")).text
    assert f'value="group:{ids["group_a"]}"' not in page
    assert "Pessoa ou grupo não encontrado" in _post(web, "grant", target=f"group:{ids['group_a']}", role="read").text
