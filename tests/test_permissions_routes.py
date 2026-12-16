"""Telas do módulo 3 e escolha dos grupos de setor: conteúdo, filtros, CSV, isolamento e permissões de acesso."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.exports import XLSX_MEDIA_TYPE
from app.core.graph_client import DirectoryGroup
from app.core.models import AuditLog, JobRun
from app.modules.permissions.collector import JOB_PERMISSIONS
from app.modules.permissions.models import GroupMembership, PermissionEvent, SectorGroup
from tests.conftest import TENANT_A, Web, xlsx_rows, xlsx_text

SITE = "https://barboza.sharepoint.com/sites/Central"
RECENT = datetime.now(UTC) - timedelta(days=2)
GROUPS_ROLE = "GroupMember.Read.All"
LIVE_GROUPS = [DirectoryGroup("g-fiscal", "Fiscal", "Setor fiscal", "m365"),
               DirectoryGroup("g-projetos", "Projetos", None, "m365"),
               DirectoryGroup("g-ti", "TI", None, "security")]


def _event(tenant_id: int, rid: str, operation: str, *, item_type: str, path: str | None, target: str | None = None,
           permission: str | None = None, hours: float = 0, sharing_id: str | None = None,
           user: str = "admin@barboza.com.br") -> PermissionEvent:
    library = path.split("/", 1)[0] if path and item_type in ("File", "Folder", "DocumentLibrary") else None
    return PermissionEvent(tenant_id=tenant_id, record_id=rid, occurred_at=RECENT + timedelta(hours=hours),
                           operation=operation, user_upn=user, object_id=f"{SITE}/{path or ''}", site_url=SITE,
                           item_type=item_type, item_path=path, library=library,
                           item_name=path.rsplit("/", 1)[-1] if path else None, target_name=target,
                           target_type="SecurityGroup" if target and "@" not in target else "Member",
                           permission=permission, sharing_id=sharing_id, audit_data={})


def _seed(web: Web) -> dict[str, int]:
    a, b = web.tenant_a, web.tenant_b
    with web.database.session() as s:
        events = {
            "lib": _event(a, "p1", "SharingSet", item_type="DocumentLibrary", path="Contábil",
                          target="Membros de Projetos", permission="Editar"),
            "broken": _event(a, "p2", "SharingInheritanceBroken", item_type="DocumentLibrary", path="Contábil",
                             hours=-1),
            "file": _event(a, "p3", "SharingSet", item_type="File", path="Fiscal/treinamento.pdf",
                           target="alertas@barboza.com.br", permission="Colaboração", hours=1),
            "link": _event(a, "p4", "CompanyLinkCreated", item_type="Folder", path="Fiscal/Empresas INATIVAS",
                           hours=2, sharing_id="l1"),
            "link_gone": _event(a, "p5", "CompanyLinkRemoved", item_type="Folder", path="Fiscal/Empresas INATIVAS",
                                hours=3, sharing_id="l1"),
            "sp_group": _event(a, "p6", "AddedToGroup", item_type="Web", path=None, target="nova@barboza.com.br",
                               hours=4),
            "b1": _event(b, "b1", "SharingSet", item_type="File", path="Segredo/plano-secreto.pdf",
                         target="zeca@rival.com.br", permission="Editar"),
            "b_lib": _event(b, "b2", "SharingSet", item_type="DocumentLibrary", path="BibliotecaRival",
                            target="Membros de Rival", permission="Controle total"),
        }
        s.add_all(events.values())
        s.add_all([
            SectorGroup(tenant_id=a, entra_group_id="g-projetos", display_name="Projetos", group_kind="m365"),
            SectorGroup(tenant_id=b, entra_group_id="g-rival", display_name="Rival Secreto", group_kind="m365"),
        ])
        now = datetime.now(UTC)
        s.add_all([
            GroupMembership(tenant_id=a, entra_group_id="g-projetos", member_id="u1", member_type="user",
                            display_name="Ana", upn="ana@barboza.com.br", baseline=True,
                            first_seen_at=now - timedelta(days=10), last_seen_at=now),
            GroupMembership(tenant_id=a, entra_group_id="g-projetos", member_id="u2", member_type="user",
                            display_name="Bruno", upn="bruno@barboza.com.br", baseline=False,
                            first_seen_at=now - timedelta(days=3), last_seen_at=now),
            GroupMembership(tenant_id=a, entra_group_id="g-projetos", member_id="u3", member_type="user",
                            display_name="Carla Saiu", upn="carla@barboza.com.br", baseline=True,
                            first_seen_at=now - timedelta(days=10), last_seen_at=now - timedelta(days=1),
                            removed_at=now - timedelta(days=1)),
            GroupMembership(tenant_id=b, entra_group_id="g-rival", member_id="z1", member_type="user",
                            display_name="Zeca Rival", upn="zeca@rival.com.br", baseline=True,
                            first_seen_at=now, last_seen_at=now),
        ])
        s.commit()
        ids = {k: e.id for k, e in events.items()}
        ids["group_a"] = s.scalar(select(SectorGroup.id).where(SectorGroup.entra_group_id == "g-projetos"))
        ids["group_b"] = s.scalar(select(SectorGroup.id).where(SectorGroup.entra_group_id == "g-rival"))
        return ids


def test_overview_shows_libraries_exceptions_and_groups(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    page = web.client.get("/permissions")
    assert page.status_code == 200
    text = page.text
    assert "Contábil" in text and "permissões próprias" in text and "Membros de Projetos" in text
    assert "treinamento.pdf" in text and "alertas@barboza.com.br" in text
    assert "Empresas INATIVAS" not in text  # link apagado: não é exceção ativa
    assert "Projetos" in text and "/permissions/groups/" in text
    assert "Configurações" not in text  # gestor não vê o menu da LAB
    for leak in ("plano-secreto", "zeca@", "BibliotecaRival", "Rival Secreto"):
        assert leak not in text


def test_exception_filters(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    all_ = web.client.get("/permissions?status=todas", headers={"HX-Request": "true"}).text
    assert "<html" not in all_ and "Empresas INATIVAS" in all_ and "desfeita" in all_
    other_lib = web.client.get("/permissions?status=todas&library=DP", headers={"HX-Request": "true"}).text
    assert "treinamento.pdf" not in other_lib
    assert web.client.get("/permissions?status=qualquer").status_code == 422


def test_group_detail_and_other_tenant_404(web: Web) -> None:
    ids = _seed(web)
    web.login_manager_a()
    page = web.client.get(f"/permissions/groups/{ids['group_a']}")
    assert page.status_code == 200
    text = page.text
    assert "Ana" in text and "Bruno" in text
    assert "saiu" in text and "Carla Saiu" in text and "entrou" in text
    assert "Contábil" in text and "Editar" in text  # acesso dado como "Membros de Projetos"
    assert web.client.get(f"/permissions/groups/{ids['group_b']}").status_code == 404
    assert web.client.get("/permissions/groups/999999").status_code == 404


def test_history_filters_csv_and_isolation(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    page = web.client.get("/permissions/history").text
    assert "Concedeu acesso" in page and "Incluiu no grupo" in page and "nova@barboza.com.br" in page
    links = web.client.get("/permissions/history?category=link").text
    assert "Criou link para a organização" in links and "treinamento.pdf" not in links
    search = web.client.get("/permissions/history?q=ALERTAS").text
    assert "treinamento.pdf" in search and "Empresas INATIVAS" not in search
    assert web.client.get("/permissions/history?category=tudo").status_code == 422

    export = web.client.get("/permissions/history.xlsx?start=2000-01-01")
    assert export.status_code == 200 and export.headers["content-type"] == XLSX_MEDIA_TYPE
    assert xlsx_rows(export.content)[0][:3] == ["Data e hora", "Categoria", "Ação"]
    text = xlsx_text(export.content)
    assert "treinamento.pdf" in text and "plano-secreto" not in text and "zeca@" not in text


def test_item_history_and_other_tenant_404(web: Web) -> None:
    ids = _seed(web)
    web.login_manager_a()
    page = web.client.get(f"/permissions/events/{ids['link']}")
    assert page.status_code == 200 and "2 evento(s)" in page.text  # criado e apagado
    assert web.client.get(f"/permissions/events/{ids['b1']}").status_code == 404


def test_query_parameters_cannot_switch_tenant(web: Web) -> None:
    _seed(web)
    web.login_lab()
    for qs in (f"tenant_id={web.tenant_b}", f"tid={web.tenant_b}"):
        for path in ("/permissions", "/permissions/history", "/permissions/history.xlsx"):
            text = web.client.get(f"{path}?{qs}&start=2000-01-01&status=todas").text
            assert "plano-secreto" not in text and "Rival" not in text


def test_requires_login(web: Web) -> None:
    web.client.cookies.clear()
    assert web.client.get("/permissions", follow_redirects=False).status_code in (302, 303, 401)


def _wait_job(web: Web) -> JobRun:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with web.database.session() as s:
            job = s.scalars(select(JobRun).where(JobRun.job == JOB_PERMISSIONS).order_by(JobRun.id.desc())).first()
            if job and job.status != "running":
                return job
        time.sleep(0.05)
    raise AssertionError("coleta de permissões não terminou")


def test_manual_collection_runs_for_installation_tenant(web: Web) -> None:
    gateway = web.factory.gateways[TENANT_A]
    gateway.roles = gateway.roles | {GROUPS_ROLE}
    web.login_lab()
    token = web.csrf("/permissions")
    response = web.client.post(f"/permissions/collect?tenant_id={web.tenant_b}", data={"tenant_id": web.tenant_b},
                               headers={"X-CSRF-Token": token})
    assert response.status_code == 200
    job = _wait_job(web)
    assert (job.tenant_id, job.status, job.trigger) == (web.tenant_a, "success", "manual")
    with web.database.session() as s:
        assert s.scalars(select(AuditLog).where(AuditLog.action == "permissions.collect_manual")).first()
    assert "Coleta parcial" in web.client.get("/permissions").text  # sem a permissão do log
    assert web.client.get("/permissions/collect/status").status_code == 200


def test_manual_collection_without_permissions_notice_only_for_staff(web: Web) -> None:
    web.login_lab()
    web.client.post("/permissions/collect", headers={"X-CSRF-Token": web.csrf("/permissions")})
    assert _wait_job(web).status == "skipped"
    assert GROUPS_ROLE in web.client.get("/permissions").text
    web.login_manager_a()
    assert GROUPS_ROLE not in web.client.get("/permissions").text


def test_collect_requires_csrf(web: Web) -> None:
    web.login_manager_a()
    assert web.client.post("/permissions/collect").status_code == 403


# ---------- Configurações: grupos de setor ----------

def _allow_groups(web: Web) -> None:
    gateway = web.factory.gateways[TENANT_A]
    gateway.roles = gateway.roles | {GROUPS_ROLE}
    gateway.groups = list(LIVE_GROUPS)


def test_staff_lists_live_groups(web: Web) -> None:
    _allow_groups(web)
    _seed(web)
    web.login_lab()
    fragment = web.client.get("/admin/groups").text
    assert "Fiscal" in fragment and "TI" in fragment and "Grupo de segurança" in fragment
    assert 'value="g-projetos" checked' in fragment and 'value="g-fiscal" checked' not in fragment


def test_groups_without_permission_show_message(web: Web) -> None:
    web.login_lab()
    fragment = web.client.get("/admin/groups").text
    assert GROUPS_ROLE in fragment and "checkbox" not in fragment


def test_save_groups_accepts_only_live_ids_and_records_audit(web: Web) -> None:
    _allow_groups(web)
    _seed(web)
    web.login_lab()
    token = web.csrf("/admin")
    response = web.client.post("/admin/groups", data={"csrf_token": token,
                                                      "group_ids": ["g-fiscal", "g-ti", "g-inventado", "g-rival"]})
    assert response.status_code == 204 and response.headers["HX-Redirect"] == "/admin"
    with web.database.session() as s:
        chosen = set(s.scalars(select(SectorGroup.entra_group_id).where(SectorGroup.tenant_id == web.tenant_a)))
        assert chosen == {"g-fiscal", "g-ti"}  # g-projetos desmarcado; ids fora do Entra recusados
        assert not list(s.scalars(select(GroupMembership).where(GroupMembership.tenant_id == web.tenant_a)))
        # Cliente B intocado
        assert s.scalar(select(SectorGroup.id).where(SectorGroup.entra_group_id == "g-rival")) is not None
        log = s.scalars(select(AuditLog).where(AuditLog.action == "sector_groups.update")).one()
        assert sorted(log.details["added"]) == ["Fiscal", "TI"] and log.details["removed"] == ["Projetos"]
    assert "Fiscal" in web.client.get("/admin").text


def test_manager_cannot_manage_groups(web: Web) -> None:
    _allow_groups(web)
    web.login_manager_a()
    assert web.client.get("/admin/groups").status_code == 403
    token = web.csrf("/permissions")
    assert web.client.post("/admin/groups", data={"csrf_token": token, "group_ids": ["g-ti"]}).status_code == 403


def test_save_groups_requires_csrf(web: Web) -> None:
    _allow_groups(web)
    web.login_lab()
    assert web.client.post("/admin/groups", data={"group_ids": ["g-ti"]}).status_code == 403


def test_connection_test_reports_groups(web: Web) -> None:
    web.login_lab()
    response = web.client.post("/admin/test", headers={"X-CSRF-Token": web.csrf("/admin")})
    assert "Grupos de setor: indisponível" in response.text
    _allow_groups(web)
    response = web.client.post("/admin/test", headers={"X-CSRF-Token": web.csrf("/admin")})
    assert f"Grupos de setor: ativo ({GROUPS_ROLE})" in response.text


def test_missing_group_is_kept_when_saving(web: Web) -> None:
    _allow_groups(web)
    _seed(web)
    with web.database.session() as s:
        s.add(SectorGroup(tenant_id=web.tenant_a, entra_group_id="g-apagado", display_name="Apagado",
                          group_kind="security", missing=True))
        s.commit()
    web.login_lab()
    token = web.csrf("/admin")
    web.client.post("/admin/groups", data={"csrf_token": token, "group_ids": ["g-ti"]})
    with web.database.session() as s:
        chosen = set(s.scalars(select(SectorGroup.entra_group_id).where(SectorGroup.tenant_id == web.tenant_a)))
    assert chosen == {"g-ti", "g-apagado"}  # só sai o que estava na lista e foi desmarcado


def test_oversized_group_selection_is_refused(web: Web) -> None:
    _allow_groups(web)
    web.login_lab()
    token = web.csrf("/admin")
    many = [f"g-{i}" for i in range(201)]
    assert web.client.post("/admin/groups", data={"csrf_token": token, "group_ids": many}).status_code == 422
    assert web.client.post("/admin/groups", data={"csrf_token": token, "group_ids": ["x" * 65]}).status_code == 422


def test_more_than_limit_of_live_groups_is_refused(web: Web) -> None:
    gateway = web.factory.gateways[TENANT_A]
    gateway.roles = gateway.roles | {GROUPS_ROLE}
    gateway.groups = [DirectoryGroup(f"g{i}", f"Grupo {i}", None, "security") for i in range(51)]
    web.login_lab()
    response = web.client.post("/admin/groups", data={"csrf_token": web.csrf("/admin"),
                                                      "group_ids": [f"g{i}" for i in range(51)]})
    assert response.status_code == 422 and "no máximo 50" in response.text
    with web.database.session() as s:
        assert not list(s.scalars(select(SectorGroup).where(SectorGroup.tenant_id == web.tenant_a)))


def test_extreme_dates_and_like_wildcards(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    assert web.client.get("/permissions/history?end=9999-12-31").status_code == 422
    assert web.client.get("/audit?end=9999-12-31").status_code == 422
    assert "treinamento.pdf" not in web.client.get("/permissions/history?q=%25").text  # % é literal



def test_file_screen_shows_current_library_name(web: Web) -> None:
    """Módulo 2 usa o nome atual da biblioteca vindo dos eventos de permissão (endereço sem acento no log)."""
    from app.modules.audit.models import FileEvent

    with web.database.session() as s:
        s.add(PermissionEvent(tenant_id=web.tenant_a, record_id="t1", occurred_at=RECENT, operation="SharingSet",
                              object_id=f"{SITE}/Societrio", site_url=SITE, item_type="DocumentLibrary",
                              item_path="Societário", library="Societrio", audit_data={}))
        s.add(PermissionEvent(tenant_id=web.tenant_b, record_id="t2", occurred_at=RECENT, operation="SharingSet",
                              object_id=f"{SITE}/Societrio", site_url=SITE, item_type="DocumentLibrary",
                              item_path="Nome do Rival", library="Societrio", audit_data={}))
        s.add(FileEvent(tenant_id=web.tenant_a, record_id="f1", occurred_at=datetime.now(UTC) - timedelta(hours=1),
                        operation="FileAccessed", user_upn="ana@barboza.com.br", object_id=f"{SITE}/Societrio/a.pdf",
                        site_url=SITE, library="Societrio", folder_path="Societrio", file_name="a.pdf",
                        audit_data={}))
        s.commit()
    web.login_manager_a()
    page = web.client.get("/audit").text
    assert "Societário" in page and "Nome do Rival" not in page
    assert 'value="Societrio"' in page  # o filtro continua pelo endereço
    assert "Societário" in xlsx_text(web.client.get("/audit.xlsx").content)
