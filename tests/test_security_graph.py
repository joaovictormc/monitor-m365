"""Leituras de segurança sobre o msgraph-sdk real, com o servidor do Graph simulado (endereços, paginação, 404)."""

from __future__ import annotations

from app.core.security_graph import GLOBAL_ADMIN_TEMPLATE_ID
from tests.conftest import TENANT_A
from tests.fakes import FakeGraphServer, json_response
from tests.test_graph_client import _factory

V1 = "graph.microsoft.com/v1.0"


async def test_role_assignments_expand_principal_name_roles_and_skip_scoped() -> None:
    server = FakeGraphServer()
    server.add(f"{V1}/roleManagement/directory/roleDefinitions", json_response(200, {"value": [
        {"id": GLOBAL_ADMIN_TEMPLATE_ID, "templateId": GLOBAL_ADMIN_TEMPLATE_ID, "displayName": "Global Administrator"},
    ]}))
    server.add(f"{V1}/roleManagement/directory/roleAssignments?$expand=principal", json_response(200, {"value": [
        {"id": "a1", "principalId": "u1", "roleDefinitionId": GLOBAL_ADMIN_TEMPLATE_ID, "directoryScopeId": "/",
         "principal": {"@odata.type": "#microsoft.graph.user", "id": "u1", "displayName": "Ana",
                       "userPrincipalName": "ana@barboza.com.br"}},
        {"id": "a2", "principalId": "u2", "roleDefinitionId": "x", "directoryScopeId": "/administrativeUnits/1",
         "principal": {"@odata.type": "#microsoft.graph.user", "id": "u2", "displayName": "Bia"}},
    ]}))
    async with _factory(server).open(TENANT_A) as graph:
        found = await graph.security.list_role_assignments()
    assert [(a.role_name, a.principal_name, a.principal_upn, a.principal_type) for a in found] == [
        ("Global Administrator", "Ana", "ana@barboza.com.br", "user")]


async def test_security_defaults_and_inbox_rules_with_missing_mailbox() -> None:
    server = FakeGraphServer()
    server.add(f"{V1}/policies/identitySecurityDefaultsEnforcementPolicy",
               json_response(200, {"id": "00000000-0000-0000-0000-000000000005", "isEnabled": False}))
    server.add(f"{V1}/users/ana%40barboza.com.br/mailFolders/inbox/messageRules", json_response(200, {"value": [
        {"id": "r1", "displayName": "Fora", "isEnabled": True,
         "actions": {"forwardTo": [{"emailAddress": {"address": "X@Gmail.com"}}],
                     "redirectTo": [{"emailAddress": {"address": "y@outlook.com"}}]}},
        {"id": "r2", "displayName": "Mover", "isEnabled": False, "actions": {"moveToFolder": "abc"}},
    ]}))
    async with _factory(server).open(TENANT_A) as graph:
        assert await graph.security.security_defaults_enabled() is False
        rules = await graph.security.list_inbox_rules("ana@barboza.com.br")
        missing = await graph.security.list_inbox_rules("semcaixa@barboza.com.br")
    assert [(r.rule_name, r.enabled, r.targets) for r in rules] == [
        ("Fora", True, ("x@gmail.com", "y@outlook.com")), ("Mover", False, ())]
    assert missing is None


async def test_service_issues_follow_next_link_and_scores_use_top() -> None:
    server = FakeGraphServer()
    page2 = "https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/issues?%24skiptoken=P2"
    server.add(f"{V1}/admin/serviceAnnouncement/issues", json_response(200, {"value": [
        {"id": "EX1", "service": "Exchange Online", "title": "Atraso", "classification": "incident",
         "status": "serviceDegradation", "isResolved": False, "startDateTime": "2026-12-15T10:00:00Z",
         "lastModifiedDateTime": "2026-12-15T12:00:00Z", "impactDescription": "Lento"}],
        "@odata.nextLink": page2}))
    server.add(page2.removeprefix("https://").replace("%24", "$"), json_response(200, {"value": [
        {"id": "TM1", "service": "Microsoft Teams", "title": "Ok", "classification": "advisory",
         "status": "serviceRestored", "isResolved": True}]}))
    server.add(f"{V1}/security/secureScores?$top=90", json_response(200, {"value": [
        {"id": "s1", "createdDateTime": "2026-12-15T00:00:00Z", "currentScore": 30.0, "maxScore": 100.0,
         "averageComparativeScores": [{"basis": "AllTenants", "averageScore": 45.0}],
         "controlScores": [{"controlName": "MFA", "score": 0.0}]}]}))
    async with _factory(server).open(TENANT_A) as graph:
        issues = await graph.security.list_service_issues()
        scores = await graph.security.list_secure_scores()
    assert [(i.issue_id, i.status, i.is_resolved) for i in issues] == [("EX1", "serviceDegradation", False),
                                                                       ("TM1", "serviceRestored", True)]
    assert (scores[0].current, scores[0].average_all, scores[0].control_scores) == (30.0, 45.0, {"MFA": 0.0})
