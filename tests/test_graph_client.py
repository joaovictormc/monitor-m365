"""Cliente Graph: redirecionamento do CSV, 429/Retry-After, falhas transitórias, paginação e credenciais por cliente."""

from __future__ import annotations

import httpx
import pytest

from app.core.certificates import CertificateError, parse_certificate
from app.core.graph_client import (
    GraphAuthError,
    GraphError,
    Report,
    TenantGraphFactory,
    with_transient_retry,
)
from tests.conftest import CLIENT_ID, TENANT_A, TENANT_B
from tests.fakes import (
    FakeCredential,
    FakeGraphServer,
    add_report,
    json_response,
    make_self_signed_pem,
    redirect_to,
    report_key,
)


async def _no_sleep(_seconds: float) -> None:
    return None


def _factory(server: FakeGraphServer, roles: list[str] | None = None) -> TenantGraphFactory:
    return TenantGraphFactory(
        CLIENT_ID,
        credential_factory=lambda tid: FakeCredential(tid, roles),
        transport=server.transport,
        sleep=_no_sleep,
    )


async def test_report_follows_redirect_and_strips_authorization() -> None:
    server = FakeGraphServer()
    add_report(server, Report.EMAIL_ACTIVITY.value, "Report Refresh Date,User Principal Name\n2026-12-12,a@x.com\n")

    async with _factory(server).open(TENANT_A) as graph:
        text = await graph.get_report_csv(Report.EMAIL_ACTIVITY)

    assert text.startswith("Report Refresh Date")  # BOM removido
    graph_req, download_req = server.requests
    assert graph_req.url.host == "graph.microsoft.com"
    assert graph_req.headers["Authorization"].startswith("Bearer ")
    assert download_req.url.host == "reports.office.com"
    assert "Authorization" not in download_req.headers


async def test_429_respects_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    import kiota_http.middleware.retry_handler as retry_module

    monkeypatch.setattr(retry_module.asyncio, "sleep", fake_sleep)
    server = FakeGraphServer()
    key = report_key(Report.TEAMS_USER_ACTIVITY.value)
    server.add(
        key,
        json_response(429, {"error": {"code": "TooManyRequests", "message": "slow"}}, {"Retry-After": "7"}),
        redirect_to("teams"),
    )
    server.add("reports.office.com/data/download/teams", lambda _r: httpx.Response(200, content=b"ok"))

    async with _factory(server).open(TENANT_A) as graph:
        assert await graph.get_report_csv(Report.TEAMS_USER_ACTIVITY) == "ok"

    assert slept == [7.0]


async def test_transient_network_error_is_retried() -> None:
    server = FakeGraphServer()

    def boom(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("conexão recusada")

    server.add(report_key(Report.ONEDRIVE_ACTIVITY.value), boom, redirect_to("od"))
    server.add("reports.office.com/data/download/od", lambda _r: httpx.Response(200, content=b"csv"))

    async with _factory(server).open(TENANT_A) as graph:
        assert await graph.get_report_csv(Report.ONEDRIVE_ACTIVITY) == "csv"


async def test_forbidden_raises_auth_error_without_retry() -> None:
    server = FakeGraphServer()
    server.add(
        report_key(Report.SHAREPOINT_ACTIVITY.value),
        json_response(403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}}),
    )
    async with _factory(server).open(TENANT_A) as graph:
        with pytest.raises(GraphAuthError) as info:
            await graph.get_report_csv(Report.SHAREPOINT_ACTIVITY)
    assert info.value.status_code == 403
    assert len(server.requests) == 1


async def test_retry_gives_up_after_attempts() -> None:
    calls = 0

    async def always_fails() -> None:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("timeout")

    with pytest.raises(GraphError):
        await with_transient_retry(always_fails, attempts=3, sleep=_no_sleep)
    assert calls == 3


async def test_subscribed_skus_follows_next_link() -> None:
    server = FakeGraphServer()
    sku = {
        "skuId": "3b555118-da6a-4418-894f-7df1e2096870",
        "skuPartNumber": "O365_BUSINESS_ESSENTIALS",
        "consumedUnits": 28,
        "capabilityStatus": "Enabled",
        "appliesTo": "User",
        "prepaidUnits": {"enabled": 30, "suspended": 0, "warning": 0, "lockedOut": 0},
    }
    server.add(
        "graph.microsoft.com/v1.0/subscribedSkus",
        json_response(200, {"value": [sku], "@odata.nextLink": "https://graph.microsoft.com/v1.0/subscribedSkus?page=2"}),
    )
    server.add(
        "graph.microsoft.com/v1.0/subscribedSkus?page=2",
        json_response(200, {"value": [{**sku, "skuId": "f30db892-07e9-47e9-837c-80727f46fd3d",
                                       "skuPartNumber": "FLOW_FREE", "consumedUnits": 2,
                                       "prepaidUnits": {"enabled": 10000}}]}),
    )
    async with _factory(server).open(TENANT_A) as graph:
        skus = await graph.list_subscribed_skus()

    assert [s.sku_part_number for s in skus] == ["O365_BUSINESS_ESSENTIALS", "FLOW_FREE"]
    assert (skus[0].purchased, skus[0].assigned) == (30, 28)


async def test_list_users_selects_department_and_follows_next_link() -> None:
    server = FakeGraphServer()
    first = "graph.microsoft.com/v1.0/users?$select=id,userPrincipalName,displayName,mail,department,accountEnabled,assignedLicenses,userType,createdDateTime,lastPasswordChangeDateTime,externalUserState&$top=999"
    page2 = "https://graph.microsoft.com/v1.0/users?%24select=id,userPrincipalName,displayName,mail,department,accountEnabled,assignedLicenses,userType,createdDateTime,lastPasswordChangeDateTime,externalUserState&%24top=999&%24skiptoken=X2"
    server.add(first, json_response(200, {"value": [
        {"id": "u1", "userPrincipalName": "ana@barboza.com.br", "displayName": "Ana Souza", "department": "Fiscal",
         "accountEnabled": False, "userType": "Member", "createdDateTime": "2025-01-10T12:00:00Z",
         "lastPasswordChangeDateTime": "2025-02-01T08:30:00Z",
         "assignedLicenses": [{"skuId": "3b555118-da6a-4418-894f-7df1e2096870", "disabledPlans": []}]},
        {"id": "u2", "userPrincipalName": "bruno@barboza.com.br", "displayName": "Bruno Lima", "department": "  "},
    ], "@odata.nextLink": page2}))
    server.add(page2.removeprefix("https://").replace("%24", "$"), json_response(200, {"value": [
        {"id": "u3", "userPrincipalName": "carla@barboza.com.br", "department": "Pessoal"},
    ]}))
    async with _factory(server).open(TENANT_A) as graph:
        users = await graph.list_users()

    assert [(u.upn, u.department) for u in users] == [
        ("ana@barboza.com.br", "Fiscal"), ("bruno@barboza.com.br", None), ("carla@barboza.com.br", "Pessoal")]
    assert len(server.requests) == 2  # segunda página pela URL inteira do nextLink
    ana = users[0]
    assert (ana.account_enabled, ana.user_type, ana.license_count) == (False, "Member", 1)
    assert ana.created_at is not None and ana.created_at.year == 2025
    assert ana.password_changed_at is not None and ana.password_changed_at.month == 2
    assert users[2].license_count == 0 and users[2].account_enabled is None


async def test_granted_app_roles_reads_token_roles() -> None:
    server = FakeGraphServer()
    async with _factory(server, roles=["Reports.Read.All"]).open(TENANT_A) as graph:
        assert graph.granted_app_roles() == {"Reports.Read.All"}


def test_credentials_are_cached_per_tenant() -> None:
    factory = _factory(FakeGraphServer())
    cred_a = factory.credential_for(TENANT_A)
    assert factory.credential_for(TENANT_A) is cred_a
    cred_b = factory.credential_for(TENANT_B)
    assert cred_b is not cred_a
    assert (cred_a.tenant_id, cred_b.tenant_id) == (TENANT_A, TENANT_B)
    factory.forget(TENANT_A)
    assert factory.credential_for(TENANT_A) is not cred_a


def test_certificate_credential_uses_client_tenant_authority(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.core.graph_client as graph_module

    created: list[dict] = []
    monkeypatch.setattr(graph_module, "CertificateCredential", lambda **kw: created.append(kw) or object())
    pem, _ = make_self_signed_pem()
    material = parse_certificate(pem)
    factory = TenantGraphFactory(CLIENT_ID, material)
    factory.credential_for(TENANT_B)
    factory.credential_for(TENANT_B)

    assert created == [
        {"tenant_id": TENANT_B, "client_id": CLIENT_ID, "certificate_data": material.combined_pem}
    ]
    # Credencial real do azure-identity aceita o PEM gerado
    from azure.identity import CertificateCredential

    CertificateCredential(tenant_id=TENANT_B, client_id=CLIENT_ID, certificate_data=material.combined_pem)


def test_parse_certificate_pem_and_pfx() -> None:
    pem, pfx = make_self_signed_pem()
    from_pem = parse_certificate(pem)
    from_pfx = parse_certificate(pfx)
    assert from_pem.thumbprint_sha256 == from_pfx.thumbprint_sha256
    assert b"PRIVATE KEY" in from_pem.combined_pem and b"CERTIFICATE" in from_pem.combined_pem

    pem_enc, pfx_enc = make_self_signed_pem(password=b"s3nha")
    assert parse_certificate(pem_enc, "s3nha").thumbprint_sha1
    assert parse_certificate(pfx_enc, "s3nha").thumbprint_sha1
    with pytest.raises(CertificateError):
        parse_certificate(pfx_enc, "errada")
    with pytest.raises(CertificateError):
        parse_certificate(b"-----BEGIN CERTIFICATE-----\nlixo\n-----END CERTIFICATE-----\n")


# ---------- Módulo 2: pesquisa no log de auditoria ----------

AUDIT_BASE = "graph.microsoft.com/v1.0/security/auditLog/queries"


async def test_create_audit_query_sends_sharepoint_file_filters() -> None:
    import datetime as dt
    import json

    server = FakeGraphServer()
    server.add(AUDIT_BASE, json_response(201, {
        "@odata.type": "#microsoft.graph.security.auditLogQuery", "id": "q-1", "status": "notStarted"}))
    start = dt.datetime(2026, 11, 14, tzinfo=dt.UTC)
    end = dt.datetime(2026, 12, 14, tzinfo=dt.UTC)

    async with _factory(server).open(TENANT_A) as graph:
        state = await graph.create_audit_query("teste", start, end, ["FileAccessed", "FileDownloaded"])

    assert (state.query_id, state.status) == ("q-1", "notStarted")
    request = server.requests[0]
    assert request.method == "POST"
    body = json.loads(request.content)
    assert body["operationFilters"] == ["FileAccessed", "FileDownloaded"]
    assert [t.lower() for t in body["recordTypeFilters"]] == ["sharepointfileoperation"]
    assert body["filterStartDateTime"].startswith("2026-11-14")
    assert body["filterEndDateTime"].startswith("2026-12-14")


async def test_get_audit_query_reads_status() -> None:
    server = FakeGraphServer()
    server.add(f"{AUDIT_BASE}/q-1", json_response(200, {
        "id": "q-1", "status": "succeeded", "isRecordCountLimitExceeded": True}))
    async with _factory(server).open(TENANT_A) as graph:
        state = await graph.get_audit_query("q-1")
    assert state.status == "succeeded"
    assert state.record_limit_exceeded is True


async def test_list_audit_records_follows_next_link_and_keeps_audit_data() -> None:
    server = FakeGraphServer()
    next_link = f"https://{AUDIT_BASE}/q-1/records?$skiptoken=abc"
    server.add(f"{AUDIT_BASE}/q-1/records", json_response(200, {
        "value": [{
            "id": "r-1", "createdDateTime": "2026-12-13T10:15:00Z", "auditLogRecordType": "sharePointFileOperation",
            "operation": "FileAccessed", "userPrincipalName": "ana@barboza.com.br", "clientIp": "200.1.2.3",
            "objectId": "https://barboza.sharepoint.com/sites/Central/Fiscal/a.pdf",
            "auditData": {"@odata.type": "#microsoft.graph.security.defaultAuditData",
                          "SiteUrl": "https://barboza.sharepoint.com/sites/Central/",
                          "SourceFileName": "a.pdf", "Nested": {"k": [1, 2]}},
        }],
        "@odata.nextLink": next_link,
    }))
    server.add(f"{AUDIT_BASE}/q-1/records?$skiptoken=abc", json_response(200, {
        "value": [{"id": "r-2", "createdDateTime": "2026-12-13T11:00:00Z", "operation": "FileDownloaded",
                   "objectId": "https://barboza.sharepoint.com/sites/Central/Fiscal/b.pdf"}]}))

    async with _factory(server).open(TENANT_A) as graph:
        records = await graph.list_audit_records("q-1")

    assert [r.record_id for r in records] == ["r-1", "r-2"]
    first = records[0]
    assert first.operation == "FileAccessed" and first.client_ip == "200.1.2.3"
    assert first.created.tzinfo is not None and first.created.hour == 10
    assert first.data["SourceFileName"] == "a.pdf"
    assert first.data["Nested"] == {"k": [1, 2]}
    assert records[1].data == {}


async def test_audit_records_retry_on_429(monkeypatch: pytest.MonkeyPatch) -> None:
    import kiota_http.middleware.retry_handler as retry_module

    async def fake_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(retry_module.asyncio, "sleep", fake_sleep)
    server = FakeGraphServer()
    server.add(f"{AUDIT_BASE}/q-1/records",
               json_response(429, {"error": {"code": "TooManyRequests", "message": "slow"}}, {"Retry-After": "3"}),
               json_response(200, {"value": []}))
    async with _factory(server).open(TENANT_A) as graph:
        assert await graph.list_audit_records("q-1") == []
    assert len(server.requests) == 2


async def test_create_audit_query_with_permission_record_types() -> None:
    import datetime as dt
    import json

    server = FakeGraphServer()
    server.add(AUDIT_BASE, json_response(201, {
        "@odata.type": "#microsoft.graph.security.auditLogQuery", "id": "q-2", "status": "notStarted"}))
    start = dt.datetime(2026, 6, 14, tzinfo=dt.UTC)
    async with _factory(server).open(TENANT_A) as graph:
        await graph.create_audit_query("perm", start, start + dt.timedelta(days=1), ["SharingSet"],
                                       record_types=["SharePointSharingOperation", "SharePoint"])
    body = json.loads(server.requests[0].content)
    assert [t.lower() for t in body["recordTypeFilters"]] == ["sharepointsharingoperation", "sharepoint"]


async def test_list_groups_selects_fields_classifies_and_pages() -> None:
    server = FakeGraphServer()
    first = ("graph.microsoft.com/v1.0/groups?$select=id,displayName,description,groupTypes,securityEnabled,"
             "mailEnabled,mail&$top=999")
    page2 = "https://graph.microsoft.com/v1.0/groups?%24skiptoken=G2"
    server.add(first, json_response(200, {"value": [
        {"id": "g2", "displayName": "TI", "groupTypes": [], "securityEnabled": True, "mailEnabled": False},
        {"id": "g1", "displayName": "Fiscal", "groupTypes": ["Unified"], "securityEnabled": False,
         "mailEnabled": True, "description": "Setor fiscal"},
    ], "@odata.nextLink": page2}))
    server.add(page2.removeprefix("https://").replace("%24", "$"), json_response(200, {"value": [
        {"id": "g3", "displayName": "avisos", "groupTypes": [], "securityEnabled": False, "mailEnabled": True},
    ]}))
    async with _factory(server).open(TENANT_A) as graph:
        groups = await graph.list_groups()
    assert [(g.display_name, g.kind) for g in groups] == [("avisos", "distribution"), ("Fiscal", "m365"),
                                                          ("TI", "security")]
    assert groups[1].description == "Setor fiscal"
    assert len(server.requests) == 2


async def test_list_group_members_types_and_not_found() -> None:
    from app.core.graph_client import GroupNotFound

    server = FakeGraphServer()
    key = "graph.microsoft.com/v1.0/groups/g1/members?$select=id,displayName,userPrincipalName,mail&$top=999"
    server.add(key, json_response(200, {"value": [
        {"@odata.type": "#microsoft.graph.user", "id": "u1", "displayName": "Ana",
         "userPrincipalName": "ana@barboza.com.br"},
        {"@odata.type": "#microsoft.graph.group", "id": "g9", "displayName": "Subgrupo"},
        {"@odata.type": "#microsoft.graph.device", "id": "d1", "displayName": "PC-01"},
    ]}))
    async with _factory(server).open(TENANT_A) as graph:
        members = await graph.list_group_members("g1")
        assert [(m.member_id, m.member_type, m.upn) for m in members] == [
            ("u1", "user", "ana@barboza.com.br"), ("g9", "group", None), ("d1", "device", None)]
        with pytest.raises(GroupNotFound):
            await graph.list_group_members("apagado")  # rota inexistente: 404
