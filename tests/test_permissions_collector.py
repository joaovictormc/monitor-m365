"""Módulo 3 com o Graph simulado: leitura dos registros, estado derivado, membros dos grupos e coleta."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.db import Database
from app.core.graph_client import AuditRecord, GroupMember, GroupNotFound, group_kind
from app.core.models import JobRun
from app.modules.audit.models import AuditQueryRun
from app.modules.permissions.collector import (
    JOB_PERMISSIONS,
    MISSING_PERMISSIONS,
    PermissionsCollector,
)
from app.modules.permissions.models import GroupMembership, PermissionEvent, SectorGroup
from app.modules.permissions.operations import (
    CATEGORY_OF,
    OPERATION_LABELS,
    PERMISSION_OPERATIONS,
    PERMISSION_RECORD_TYPES,
)
from app.modules.permissions.parsing import event_data, parse_permission
from app.modules.permissions.state import item_exceptions, library_access, target_matches_group
from tests.conftest import TENANT_A, TENANT_B
from tests.fakes import ALL_ROLES, FakeFactory, FakeGateway
from tests.test_audit_collector import _no_sleep, add_tenant

SITE = "https://barboza.sharepoint.com/sites/Central"
GROUPS_ROLE = "GroupMember.Read.All"
AUDIT_ROLE = "AuditLogsQuery-SharePoint.Read.All"
NOW = datetime.now(UTC)


def rec(rid: str, operation: str, *, hours_ago: float = 1, object_path: str = "", site: str = SITE,
        user: str = "Admin@Barboza.com.br", **data: object) -> AuditRecord:
    object_id = f"{site}/{object_path}" if object_path else site
    return AuditRecord(rid, NOW - timedelta(hours=hours_ago), operation, user, None, object_id,
                       {"SiteUrl": site, **data})


# Registros no formato visto no log real (ItemType, SourceRelativeUrl, EventData com entidades HTML)
LIB_BROKEN = rec("r1", "SharingInheritanceBroken", hours_ago=50, object_path="Contbil", ItemType="DocumentLibrary",
                 SourceRelativeUrl="Contábil",
                 EventData="<copyRoleAssignments>True</copyRoleAssignments><clearSubScopes>False</clearSubScopes>")
LIB_REVOKED = rec("r2", "SharingRevoked", hours_ago=49, object_path="Contbil", ItemType="DocumentLibrary",
                  SourceRelativeUrl="Contábil", TargetUserOrGroupName="Membros de Central",
                  TargetUserOrGroupType="SharePointGroup",
                  EventData="<Scope>Remove all roles from current scope and subscopes</Scope>")
LIB_GRANTED = rec("r3", "SharingSet", hours_ago=48, object_path="Contbil", ItemType="DocumentLibrary",
                  SourceRelativeUrl="Contábil", TargetUserOrGroupName="Membros de Projetos",
                  TargetUserOrGroupType="SecurityGroup",
                  EventData="<PermissionsGranted>Editar</PermissionsGranted><MembersCanShareApplied>False</MembersCanShareApplied>")
FILE_SHARED = rec("r4", "SharingSet", hours_ago=30, object_path="Arquivo Digital/treinamento.pdf", ItemType="File",
                  SourceRelativeUrl="Arquivo Digital/treinamento.pdf", SourceFileName="treinamento.pdf",
                  TargetUserOrGroupName="alertas@barboza.com.br", TargetUserOrGroupType="Member",
                  EventData="<PermissionsGranted>Colabora&#231;&#227;o</PermissionsGranted>")
FOLDER_LINK = rec("r5", "SharingLinkCreated", hours_ago=20, object_path="Documentos/Empresas INATIVAS",
                  ItemType="Folder", SourceRelativeUrl="Documentos/Empresas INATIVAS", UniqueSharingId="link-1",
                  Permission="Edit")
FOLDER_BROKEN = rec("r6", "SharingInheritanceBroken", hours_ago=10, object_path="Arquivo Digital/EMPRESAS",
                    ItemType="Folder", SourceRelativeUrl="Arquivo Digital/EMPRESAS")
ADDED_TO_SP_GROUP = rec("r7", "AddedToGroup", hours_ago=5, ItemType="Web", TargetUserOrGroupName="nova@barboza.com.br",
                        TargetUserOrGroupType="Member",
                        EventData="<Group>Membros de Barboza - Nuvem</Group><GroupId>5</GroupId>")
OTHER_SITE = rec("r8", "SharingSet", object_path="Docs/x.pdf", site="https://barboza.sharepoint.com/sites/dptofiscal",
                 ItemType="File", SourceRelativeUrl="Docs/x.pdf", TargetUserOrGroupName="x@barboza.com.br")
PAGE_VIEW = rec("r9", "PageViewed", object_path="SitePages/Home.aspx")
ALL_RECORDS = [LIB_BROKEN, LIB_REVOKED, LIB_GRANTED, FILE_SHARED, FOLDER_LINK, FOLDER_BROKEN, ADDED_TO_SP_GROUP,
               OTHER_SITE, PAGE_VIEW]


def collector(db: Database, gateways: dict[str, FakeGateway]) -> PermissionsCollector:
    return PermissionsCollector(db, FakeFactory(gateways), sleep=_no_sleep)


def add_group(db: Database, tenant_id: int, group_id: str, name: str = "Fiscal") -> None:
    with db.session() as s:
        s.add(SectorGroup(tenant_id=tenant_id, entra_group_id=group_id, display_name=name, group_kind="m365"))
        s.commit()


def member(mid: str, name: str, upn: str | None = None, kind: str = "user") -> GroupMember:
    return GroupMember(mid, kind, name, upn or f"{mid}@Barboza.com.br", None)


def _job(db: Database, job_id: int) -> JobRun:
    with db.session() as s:
        return s.get(JobRun, job_id)


def _events(db: Database, tenant_id: int) -> dict[str, PermissionEvent]:
    with db.session() as s:
        return {e.record_id: e for e in s.scalars(select(PermissionEvent).where(PermissionEvent.tenant_id == tenant_id))}


def _memberships(db: Database, tenant_id: int) -> list[GroupMembership]:
    with db.session() as s:
        return list(s.scalars(select(GroupMembership).where(GroupMembership.tenant_id == tenant_id)
                              .order_by(GroupMembership.id)))


# ---------- Catálogo e leitura dos registros ----------

def test_operations_catalog_is_consistent() -> None:
    assert len(PERMISSION_OPERATIONS) == len(set(PERMISSION_OPERATIONS)) == len(OPERATION_LABELS)
    assert set(CATEGORY_OF) == set(PERMISSION_OPERATIONS)
    assert not any(op.endswith("Used") for op in PERMISSION_OPERATIONS)  # uso de link não é mudança
    assert {"SharingSet", "SharingRevoked", "SharingInheritanceBroken", "SharingInheritanceReset",
            "SharingLinkCreated", "AddedToGroup"} <= set(PERMISSION_OPERATIONS)
    assert PERMISSION_RECORD_TYPES == ("SharePointSharingOperation", "SharePoint")


def test_event_data_unescapes_entities() -> None:
    data = {"EventData": "<PermissionsGranted>Colabora&#231;&#227;o</PermissionsGranted><Group>Propriet&#225;rios"
                         " do Site</Group><GroupId>3</GroupId>"}
    assert event_data(data) == {"PermissionsGranted": "Colaboração", "Group": "Proprietários do Site", "GroupId": "3"}
    assert event_data({"EventData": "<Cortado>sem fim"}) == {}
    assert event_data({}) == {}


def test_parse_library_file_folder_and_site() -> None:
    lib = parse_permission(LIB_GRANTED.object_id, LIB_GRANTED.data)
    # Chave = endereço (sem acento, como no módulo 2); o nome atual com acento fica no caminho do evento
    assert (lib.library, lib.item_path, lib.item_type) == ("Contbil", "Contábil", "DocumentLibrary")
    assert (lib.target_name, lib.target_type, lib.permission) == ("Membros de Projetos", "SecurityGroup", "Editar")
    assert lib.site_url == SITE

    shared = parse_permission(FILE_SHARED.object_id, FILE_SHARED.data)
    assert (shared.library, shared.item_name, shared.permission) == ("Arquivo Digital", "treinamento.pdf", "Colaboração")

    link = parse_permission(FOLDER_LINK.object_id, FOLDER_LINK.data)
    assert (link.permission, link.sharing_id, link.item_name) == ("Edit", "link-1", "Empresas INATIVAS")

    site = parse_permission(ADDED_TO_SP_GROUP.object_id, ADDED_TO_SP_GROUP.data)
    assert (site.item_path, site.library, site.sharepoint_group) == (None, None, "Membros de Barboza - Nuvem")


def test_parse_file_path_without_name_and_claims_target() -> None:
    data = {"SiteUrl": SITE, "ItemType": "File", "SourceRelativeUrl": "Fiscal/2026", "SourceFileName": "nf.pdf",
            "TargetUserOrGroupName": "i:0#.f|membership|Ana@Barboza.com.br", "Permission": "None"}
    parsed = parse_permission(f"{SITE}/Fiscal/2026/nf.pdf", data)
    assert parsed.item_path == "Fiscal/2026/nf.pdf"
    assert parsed.target_name == "ana@barboza.com.br"
    assert parsed.permission is None  # "None" do log não é permissão


def test_parse_without_relative_url_uses_object_path() -> None:
    parsed = parse_permission(f"{SITE}/Fiscal/Pasta%20A", {"SiteUrl": SITE, "ItemType": "Folder"})
    assert (parsed.item_path, parsed.library, parsed.item_name) == ("Fiscal/Pasta A", "Fiscal", "Pasta A")


def test_group_kind_follows_documentation() -> None:
    assert group_kind(["Unified"], False, True) == "m365"
    assert group_kind([], True, False) == "security"
    assert group_kind([], True, True) == "mail_security"
    assert group_kind([], False, True) == "distribution"


def test_target_matches_m365_group_names() -> None:
    assert target_matches_group("Membros de Projetos", "Projetos")
    assert target_matches_group("projetos members", "Projetos")
    assert target_matches_group("Proprietários de Projetos", "Projetos")
    assert target_matches_group("Fiscal", "Fiscal")
    assert not target_matches_group("Membros de Projetos Antigos", "Projetos")
    assert not target_matches_group(None, "Projetos")


# ---------- Estado derivado ----------

def _as_events(records: list[AuditRecord]) -> list[PermissionEvent]:
    events = []
    for r in records:
        f = parse_permission(r.object_id or "", r.data)
        events.append(PermissionEvent(record_id=r.record_id, occurred_at=r.created, operation=r.operation,
                                      user_upn=(r.user_upn or "").lower(), object_id=r.object_id, site_url=f.site_url,
                                      item_type=f.item_type, item_path=f.item_path, library=f.library,
                                      item_name=f.item_name, target_name=f.target_name, target_type=f.target_type,
                                      permission=f.permission, sharepoint_group=f.sharepoint_group,
                                      sharing_id=f.sharing_id, audit_data=r.data))
    return events


def test_library_access_keeps_latest_state_per_target() -> None:
    later_revoke = rec("r10", "SharingRevoked", hours_ago=2, object_path="Contbil", ItemType="DocumentLibrary",
                       SourceRelativeUrl="Contábil", TargetUserOrGroupName="Membros de Projetos",
                       TargetUserOrGroupType="SecurityGroup")
    [lib] = library_access(_as_events([LIB_GRANTED, LIB_BROKEN, LIB_REVOKED]), {"Contbil": "Contábil"})
    assert (lib.library, lib.address, lib.inheritance) == ("Contábil", "Contbil", "separada")
    assert [(g.target, g.active, g.permission) for g in lib.grants] == [
        ("Membros de Projetos", True, "Editar"), ("Membros de Central", False, None)]

    [lib] = library_access(_as_events([LIB_GRANTED, later_revoke]))
    assert [(g.target, g.active, g.permission) for g in lib.grants] == [("Membros de Projetos", False, "Editar")]


def test_item_exceptions_open_and_close() -> None:
    reset = rec("r11", "SharingInheritanceReset", hours_ago=2, object_path="Arquivo Digital/EMPRESAS",
                ItemType="Folder", SourceRelativeUrl="Arquivo Digital/EMPRESAS", user="Joao@Barboza.com.br")
    link_removed = rec("r12", "CompanyLinkRemoved", hours_ago=1, object_path="Documentos/Empresas INATIVAS",
                       ItemType="Folder", SourceRelativeUrl="Documentos/Empresas INATIVAS")
    found = item_exceptions(_as_events([FILE_SHARED, FOLDER_LINK, FOLDER_BROKEN, LIB_GRANTED]))
    assert [(x.item_name, x.kind, x.active) for x in found] == [
        ("EMPRESAS", "heranca", True), ("Empresas INATIVAS", "link", True), ("treinamento.pdf", "acesso", True)]
    assert found[2].target == "alertas@barboza.com.br" and found[2].permission == "Colaboração"

    found = item_exceptions(_as_events([FILE_SHARED, FOLDER_LINK, FOLDER_BROKEN, reset, link_removed]))
    by_name = {x.item_name: x for x in found}
    assert by_name["EMPRESAS"].active is False and by_name["EMPRESAS"].ended_by == "joao@barboza.com.br"
    assert by_name["Empresas INATIVAS"].active is False  # link apagado sem id: fecha o link aberto do item
    assert by_name["treinamento.pdf"].active is True
    assert found[0].item_name == "treinamento.pdf"  # ativas primeiro


def test_revoked_access_and_reshare_creates_new_exception() -> None:
    revoke = rec("r13", "SharingRevoked", hours_ago=20, object_path="Arquivo Digital/treinamento.pdf", ItemType="File",
                 SourceRelativeUrl="Arquivo Digital/treinamento.pdf", TargetUserOrGroupName="Alertas@barboza.com.br")
    again = rec("r14", "SharingSet", hours_ago=10, object_path="Arquivo Digital/treinamento.pdf", ItemType="File",
                SourceRelativeUrl="Arquivo Digital/treinamento.pdf", TargetUserOrGroupName="alertas@barboza.com.br",
                EventData="<PermissionsGranted>Leitura</PermissionsGranted>")
    found = item_exceptions(_as_events([FILE_SHARED, revoke, again]))
    assert [(x.active, x.permission) for x in found] == [(True, "Leitura"), (False, "Colaboração")]


# ---------- Coleta ----------

async def test_collects_events_and_members(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE + "/SitePages/Home.aspx"])
    add_group(database, tid, "g-fiscal")
    gateway = FakeGateway(roles=ALL_ROLES | {GROUPS_ROLE, AUDIT_ROLE}, audit_records=ALL_RECORDS,
                          members={"g-fiscal": [member("u1", "Ana"), member("u2", "Bruno")]})
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert outcome.status == "success", outcome.error

    [query] = gateway.audit_queries
    assert query["record_types"] == ["SharePointSharingOperation", "SharePoint"]
    assert set(query["operations"]) == set(PERMISSION_OPERATIONS)
    events = _events(database, tid)
    assert set(events) == {"r1", "r2", "r3", "r4", "r5", "r6", "r7"}  # outro site e página ficam de fora
    assert events["r4"].user_upn == "admin@barboza.com.br"
    job = _job(database, outcome.job_run_id)
    assert job.job == JOB_PERMISSIONS
    assert job.details["new_events"] == 7 and job.details["outside_monitored_sites"] == 1
    assert job.details["members"] == 2 and job.details["members_joined"] == 0  # primeira coleta: baseline
    rows = _memberships(database, tid)
    assert all(r.baseline for r in rows) and {r.upn for r in rows} == {"u1@barboza.com.br", "u2@barboza.com.br"}

    with database.session() as s:
        run = s.scalar(select(AuditQueryRun).where(AuditQueryRun.tenant_id == tid))
        assert (run.kind, run.status, run.records_stored) == ("permissions", "succeeded", 7)


async def test_membership_changes_between_collections(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    add_group(database, tid, "g-fiscal")
    gateway = FakeGateway(roles=ALL_ROLES | {GROUPS_ROLE},
                          members={"g-fiscal": [member("u1", "Ana"), member("u2", "Bruno")]})
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    gateway.members["g-fiscal"] = [member("u1", "Ana Souza"), member("u3", "Carla")]
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    details = _job(database, outcome.job_run_id).details
    assert (details["members_joined"], details["members_left"]) == (1, 1)
    rows = {r.member_id: r for r in _memberships(database, tid)}
    assert rows["u2"].removed_at is not None
    assert rows["u3"].baseline is False and rows["u3"].removed_at is None
    assert rows["u1"].display_name == "Ana Souza" and rows["u1"].removed_at is None

    # Quem sai e volta ganha um período novo
    gateway.members["g-fiscal"] = [member("u1", "Ana Souza"), member("u2", "Bruno"), member("u3", "Carla")]
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    bruno = [r for r in _memberships(database, tid) if r.member_id == "u2"]
    assert len(bruno) == 2 and bruno[0].removed_at is not None and bruno[1].removed_at is None
    assert bruno[1].baseline is False


async def test_only_groups_permission_skips_events(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    add_group(database, tid, "g-fiscal")
    gateway = FakeGateway(roles=ALL_ROLES | {GROUPS_ROLE}, audit_records=ALL_RECORDS,
                          members={"g-fiscal": [member("u1", "Ana")]})
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert outcome.status == "success"
    assert gateway.audit_queries == []
    details = _job(database, outcome.job_run_id).details
    assert AUDIT_ROLE in details["events_skipped"] and details["members"] == 1


async def test_only_audit_permission_skips_groups(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    add_group(database, tid, "g-fiscal")
    gateway = FakeGateway(roles=ALL_ROLES | {AUDIT_ROLE}, audit_records=ALL_RECORDS)
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert outcome.status == "success"
    details = _job(database, outcome.job_run_id).details
    assert GROUPS_ROLE in details["groups_skipped"] and details["new_events"] == 7
    assert _memberships(database, tid) == []


async def test_without_permissions_collection_is_skipped(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    outcome = await collector(database, {TENANT_A: FakeGateway(roles=ALL_ROLES)}).collect_tenant(tid)
    assert outcome.status == "skipped"
    assert _job(database, outcome.job_run_id).error == MISSING_PERMISSIONS


async def test_deleted_group_is_flagged(database: Database) -> None:
    tid = add_tenant(database, TENANT_A, [SITE])
    add_group(database, tid, "g-velho", "Antigo")
    gateway = FakeGateway(roles=ALL_ROLES | {GROUPS_ROLE},
                          members={"g-velho": GroupNotFound("Grupo g-velho não encontrado no Entra", 404)})
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert outcome.status == "success"
    assert _job(database, outcome.job_run_id).details["missing_groups"] == ["Antigo"]
    with database.session() as s:
        assert s.scalar(select(SectorGroup.missing).where(SectorGroup.tenant_id == tid)) is True


async def test_permission_and_file_windows_are_independent(database: Database) -> None:
    """A busca do módulo 3 não continua a janela do módulo 2 (e vice-versa)."""
    from app.modules.audit.collector import AuditCollector

    tid = add_tenant(database, TENANT_A, [SITE])
    gateway = FakeGateway(roles=ALL_ROLES | {AUDIT_ROLE})
    await AuditCollector(database, FakeFactory({TENANT_A: gateway}), sleep=_no_sleep).collect_tenant(tid)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    files, perms_first, perms_second = gateway.audit_queries
    assert files["record_types"] == ["SharePointFileOperation"]
    assert NOW - perms_first["start"] > timedelta(days=170)  # primeira busca do módulo 3: período inicial
    assert NOW - perms_second["start"] < timedelta(days=2)  # depois continua a própria janela


async def test_events_are_isolated_per_tenant(database: Database) -> None:
    tid_a = add_tenant(database, TENANT_A, [SITE])
    tid_b = add_tenant(database, TENANT_B, [SITE])
    roles = ALL_ROLES | {AUDIT_ROLE}
    gateways = {TENANT_A: FakeGateway(roles=roles, audit_records=[FILE_SHARED]),
                TENANT_B: FakeGateway(roles=roles, audit_records=[FILE_SHARED, FOLDER_LINK])}
    await collector(database, gateways).collect_all()
    assert set(_events(database, tid_a)) == {"r4"}
    assert set(_events(database, tid_b)) == {"r4", "r5"}  # mesmo id em ambientes diferentes não conflita


def test_same_path_on_two_sites_does_not_mix() -> None:
    other = "https://barboza.sharepoint.com/sites/Outro"
    broken_a = rec("s1", "SharingInheritanceBroken", hours_ago=5, object_path="Docs/Pasta", ItemType="Folder",
                   SourceRelativeUrl="Docs/Pasta")
    broken_b = rec("s2", "SharingInheritanceBroken", hours_ago=4, object_path="Docs/Pasta", site=other,
                   ItemType="Folder", SourceRelativeUrl="Docs/Pasta")
    reset_b = rec("s3", "SharingInheritanceReset", hours_ago=3, object_path="docs/PASTA", site=other,
                  ItemType="Folder", SourceRelativeUrl="docs/PASTA")  # maiúsculas diferentes: mesmo item
    found = item_exceptions(_as_events([broken_a, broken_b, reset_b]))
    assert [(x.active, x.item_path) for x in found] == [(True, "Docs/Pasta"), (False, "Docs/Pasta")]

    lib_b = rec("s4", "SharingSet", object_path="Contbil", site=other, ItemType="DocumentLibrary",
                SourceRelativeUrl="Contábil", TargetUserOrGroupName="Rival")
    libs = library_access(_as_events([LIB_GRANTED, lib_b]))
    assert [(lib.site_url, [g.target for g in lib.grants]) for lib in libs] == [
        (SITE, ["Membros de Projetos"]), (other, ["Rival"])]


async def test_graph_error_in_one_group_keeps_members_and_continues(database: Database) -> None:
    from app.core.graph_client import GraphError

    tid = add_tenant(database, TENANT_A, [SITE])
    add_group(database, tid, "g-fiscal", "Fiscal")
    add_group(database, tid, "g-ti", "TI")
    gateway = FakeGateway(roles=ALL_ROLES | {GROUPS_ROLE, AUDIT_ROLE}, audit_records=[FILE_SHARED],
                          members={"g-fiscal": [member("u1", "Ana")], "g-ti": [member("u9", "Ivo")]})
    await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    gateway.members["g-ti"] = GraphError("Graph 503: indisponível", 503)
    outcome = await collector(database, {TENANT_A: gateway}).collect_tenant(tid)
    assert outcome.status == "success"
    details = _job(database, outcome.job_run_id).details
    assert list(details["groups_not_updated"]) == ["g-ti"] and details["members_left"] == 0
    assert details["records_received"] == 1  # a busca no log rodou mesmo assim
    ivo = [r for r in _memberships(database, tid) if r.member_id == "u9"]
    assert len(ivo) == 1 and ivo[0].removed_at is None



def test_renamed_library_is_one_library_with_current_name(database: Database) -> None:
    """Caso real: a biblioteca do endereço "Arquivo Digital" passou a se chamar "Departamento Pessoal"."""
    from app.modules.permissions import service
    from app.modules.permissions.libraries import renamed

    tid = add_tenant(database, TENANT_A, [SITE])
    old_name = rec("n1", "SharingInheritanceBroken", hours_ago=90, object_path="Arquivo Digital",
                   ItemType="DocumentLibrary", SourceRelativeUrl="Arquivo Digital")
    new_name = rec("n2", "SharingSet", hours_ago=80, object_path="Arquivo Digital", ItemType="DocumentLibrary",
                   SourceRelativeUrl="Departamento Pessoal", TargetUserOrGroupName="Membros de Departamento Pessoal",
                   EventData="<PermissionsGranted>Editar</PermissionsGranted>")
    folder = rec("n3", "SharingInheritanceBroken", hours_ago=5, object_path="Arquivo Digital/EMPRESAS",
                 ItemType="Folder", SourceRelativeUrl="Arquivo Digital/EMPRESAS")
    with database.session() as s:
        for e in _as_events([old_name, new_name, folder]):
            e.tenant_id = tid
            s.add(e)
        s.commit()
        [lib] = service.libraries(s, tid)
        assert (lib.library, lib.address, lib.inheritance) == ("Departamento Pessoal", "Arquivo Digital", "separada")
        assert [g.target for g in lib.grants] == ["Membros de Departamento Pessoal"]
        [x] = service.exceptions(s, tid, only_active=True)
        assert x.library == "Departamento Pessoal"
        assert service.exceptions(s, tid, only_active=True, library="Departamento Pessoal")
    assert renamed("Arquivo Digital", "Departamento Pessoal")
    assert not renamed("Contbil", "Contábil") and not renamed("Societrio", "Societário")


def test_link_group_is_not_a_separate_exception() -> None:
    from app.modules.permissions.state import target_label

    group = "SharingLinks.2e19b60a.OrganizationEdit.581ee2f2"
    link_group = rec("k1", "SharingSet", hours_ago=3, object_path="Docs/Empresas INATIVAS", ItemType="Folder",
                     SourceRelativeUrl="Docs/Empresas INATIVAS", TargetUserOrGroupName=group,
                     TargetUserOrGroupType="SharePointGroup")
    generic = rec("k2", "SharingLinkCreated", hours_ago=3, object_path="Docs/Empresas INATIVAS", ItemType="Folder",
                  SourceRelativeUrl="Docs/Empresas INATIVAS", UniqueSharingId="581ee2f2", Permission="Edit")
    company = rec("k3", "CompanyLinkCreated", hours_ago=3, object_path="Docs/Empresas INATIVAS", ItemType="Folder",
                  SourceRelativeUrl="Docs/Empresas INATIVAS", UniqueSharingId="581ee2f2")
    found = item_exceptions(_as_events([link_group, generic, company]))
    assert [(x.kind, x.label, x.permission) for x in found] == [("link", "Link para a organização", "Edit")]
    assert target_label(group) == "Link para a organização (edição)"
    assert target_label("alertas@barboza.com.br") == "alertas@barboza.com.br"
    assert library_access(_as_events([rec("k4", "SharingSet", object_path="Docs", ItemType="DocumentLibrary",
                                          SourceRelativeUrl="Docs", TargetUserOrGroupName=group)]))[0].grants == ()


def test_reparse_permission_events(database: Database) -> None:
    from app.modules.permissions.reparse import reparse_permission_events

    tid = add_tenant(database, TENANT_A, [SITE])
    with database.session() as s:
        [event] = _as_events([FOLDER_BROKEN])
        event.tenant_id, event.library, event.user_upn = tid, "Errado", "i:0#.f|membership|Admin@Barboza.com.br"
        s.add(event)
        s.commit()
        assert reparse_permission_events(s, tid) == 1
        s.commit()
        assert (event.library, event.user_upn) == ("Arquivo Digital", "admin@barboza.com.br")
        assert reparse_permission_events(s, tid) == 0
