"""Leituras de segurança no Graph v1.0 (aplicativo, certificado). Cada parte tem sua permissão e é opcional.

Conferido na documentação oficial (dez/2026):
- GET /roleManagement/directory/roleAssignments?$expand=principal e GET .../roleDefinitions:
  RoleManagement.Read.Directory.
- GET /policies/identitySecurityDefaultsEnforcementPolicy (objeto único, isEnabled): Policy.Read.All.
- GET /users/{upn}/mailFolders/inbox/messageRules (actions.forwardTo, forwardAsAttachmentTo, redirectTo):
  MailboxSettings.Read. O Graph não expõe o encaminhamento configurado na própria caixa (forwardingSmtpAddress):
  só as regras de caixa de entrada.
- GET /admin/serviceAnnouncement/healthOverviews e .../issues: ServiceHealth.Read.All; .../messages:
  ServiceMessage.Read.All. Paginados (100 por página).
- GET /security/secureScores e /security/secureScoreControlProfiles: SecurityEvents.Read.All.
Fora: userRegistrationDetails (registro de MFA) exige Entra ID P1/P2.
"""

from __future__ import annotations

import asyncio
import datetime
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from kiota_abstractions.base_request_configuration import RequestConfiguration
from msgraph import GraphServiceClient
from msgraph.generated.role_management.directory.role_assignments.role_assignments_request_builder import (
    RoleAssignmentsRequestBuilder,
)
from msgraph.generated.security.secure_scores.secure_scores_request_builder import SecureScoresRequestBuilder

ROLE_ROLE_MANAGEMENT = "RoleManagement.Read.Directory"
ROLE_POLICY_READ = "Policy.Read.All"
ROLE_MAILBOX_SETTINGS = "MailboxSettings.Read"
ROLE_SERVICE_HEALTH = "ServiceHealth.Read.All"
ROLE_SERVICE_MESSAGE = "ServiceMessage.Read.All"
ROLE_SECURITY_EVENTS = "SecurityEvents.Read.All"
ROLE_AUDIT_EXCHANGE = "AuditLogsQuery-Exchange.Read.All"
ROLE_AUDIT_ENTRA = "AuditLogsQuery-Entra.Read.All"

GLOBAL_ADMIN_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"  # referência de funções do Entra
DIRECTORY_SCOPE = "/"
SECURE_SCORE_HISTORY = 90  # dias de histórico da nota


@dataclass(frozen=True)
class RoleAssignment:
    role_id: str
    role_name: str
    principal_id: str
    principal_name: str
    principal_upn: str | None
    principal_type: str  # user | group | servicePrincipal | ...


@dataclass(frozen=True)
class InboxRule:
    rule_name: str
    enabled: bool
    targets: tuple[str, ...]  # forwardTo + forwardAsAttachmentTo + redirectTo


@dataclass(frozen=True)
class ServiceStatus:
    service: str
    status: str


@dataclass(frozen=True)
class ServiceIssue:
    issue_id: str
    service: str
    title: str
    classification: str
    status: str
    is_resolved: bool
    start: datetime.datetime | None
    last_modified: datetime.datetime | None
    impact: str


@dataclass(frozen=True)
class ServiceMessage:
    message_id: str
    title: str
    category: str
    severity: str
    services: tuple[str, ...]
    is_major_change: bool
    action_required_by: datetime.datetime | None
    start: datetime.datetime | None
    last_modified: datetime.datetime | None


@dataclass(frozen=True)
class SecureScorePoint:
    created: datetime.datetime
    current: float
    maximum: float
    average_all: float | None  # média comparativa "AllTenants", se vier
    control_scores: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class ControlProfile:
    control_name: str
    title: str
    max_score: float
    rank: int | None
    action_url: str | None
    user_impact: str | None
    implementation_cost: str | None
    service: str | None
    deprecated: bool


class SecurityGateway(Protocol):
    async def list_role_assignments(self) -> list[RoleAssignment]: ...

    async def security_defaults_enabled(self) -> bool | None: ...

    async def list_inbox_rules(self, upn: str) -> list[InboxRule] | None: ...

    async def list_service_health(self) -> list[ServiceStatus]: ...

    async def list_service_issues(self) -> list[ServiceIssue]: ...

    async def list_service_messages(self) -> list[ServiceMessage]: ...

    async def list_secure_scores(self) -> list[SecureScorePoint]: ...

    async def list_control_profiles(self) -> list[ControlProfile]: ...


Retry = Callable[..., Awaitable[Any]]


class MsSecurityGraph:
    """Implementação real sobre o msgraph-sdk, com a mesma política de nova tentativa do restante do app."""

    def __init__(self, client: GraphServiceClient, retry: Retry, sleep: Callable[[float], Awaitable[None]]
                 = asyncio.sleep) -> None:
        self._client = client
        self._retry = retry
        self._sleep = sleep

    async def _pages(self, request: Any, description: str, config: Any = None) -> list[Any]:
        items: list[Any] = []
        page = await self._retry(lambda: request.get(request_configuration=config) if config else request.get(),
                                 sleep=self._sleep, description=description)
        while page is not None:
            items.extend(page.value or [])
            next_link = getattr(page, "odata_next_link", None)
            if not next_link:
                break
            page = await self._retry(request.with_url(next_link).get, sleep=self._sleep, description=description)
        return items

    async def list_role_assignments(self) -> list[RoleAssignment]:
        directory = self._client.role_management.directory
        definitions = await self._pages(directory.role_definitions, "roleDefinitions")
        names = {str(d.id): str(d.display_name or d.id) for d in definitions if d.id}
        names.update({str(d.template_id): str(d.display_name or d.template_id) for d in definitions
                      if getattr(d, "template_id", None)})
        config = RequestConfiguration(query_parameters=RoleAssignmentsRequestBuilder
                                      .RoleAssignmentsRequestBuilderGetQueryParameters(expand=["principal"]))
        assignments = await self._pages(directory.role_assignments, "roleAssignments", config)
        result = []
        for item in assignments:
            if (item.directory_scope_id or DIRECTORY_SCOPE) != DIRECTORY_SCOPE or not item.principal_id:
                continue
            principal = item.principal
            odata = str(getattr(principal, "odata_type", "") or "").rsplit(".", 1)[-1] or "desconhecido"
            role_id = str(item.role_definition_id or "")
            result.append(RoleAssignment(
                role_id=role_id, role_name=names.get(role_id, role_id),
                principal_id=str(item.principal_id),
                principal_name=str(getattr(principal, "display_name", None) or item.principal_id),
                principal_upn=getattr(principal, "user_principal_name", None),
                principal_type=odata))
        return result

    async def security_defaults_enabled(self) -> bool | None:
        policy = await self._retry(self._client.policies.identity_security_defaults_enforcement_policy.get,
                                   sleep=self._sleep, description="identitySecurityDefaultsEnforcementPolicy")
        return None if policy is None else policy.is_enabled

    async def list_inbox_rules(self, upn: str) -> list[InboxRule] | None:
        """None quando a conta não tem caixa de e-mail (404)."""
        from app.core.graph_client import GraphError  # import tardio: evita ciclo com graph_client

        request = self._client.users.by_user_id(upn).mail_folders.by_mail_folder_id("inbox").message_rules
        try:
            rules = await self._pages(request, "messageRules")
        except GraphError as exc:
            if exc.status_code == 404:
                return None
            raise
        return [_to_inbox_rule(r) for r in rules]

    async def list_service_health(self) -> list[ServiceStatus]:
        items = await self._pages(self._client.admin.service_announcement.health_overviews, "healthOverviews")
        return [ServiceStatus(str(i.service or i.id), _enum(i.status)) for i in items]

    async def list_service_issues(self) -> list[ServiceIssue]:
        items = await self._pages(self._client.admin.service_announcement.issues, "serviceAnnouncement/issues")
        return [ServiceIssue(
            issue_id=str(i.id), service=str(i.service or ""), title=str(i.title or i.id),
            classification=_enum(i.classification), status=_enum(i.status), is_resolved=bool(i.is_resolved),
            start=_utc(i.start_date_time), last_modified=_utc(i.last_modified_date_time),
            impact=str(i.impact_description or "")) for i in items if i.id]

    async def list_service_messages(self) -> list[ServiceMessage]:
        items = await self._pages(self._client.admin.service_announcement.messages, "serviceAnnouncement/messages")
        return [ServiceMessage(
            message_id=str(m.id), title=str(m.title or m.id), category=_enum(m.category), severity=_enum(m.severity),
            services=tuple(str(s) for s in (m.services or [])), is_major_change=bool(m.is_major_change),
            action_required_by=_utc(m.action_required_by_date_time), start=_utc(m.start_date_time),
            last_modified=_utc(m.last_modified_date_time)) for m in items if m.id]

    async def list_secure_scores(self) -> list[SecureScorePoint]:
        config = RequestConfiguration(query_parameters=SecureScoresRequestBuilder
                                      .SecureScoresRequestBuilderGetQueryParameters(top=SECURE_SCORE_HISTORY))
        request = self._client.security.secure_scores
        page = await self._retry(lambda: request.get(request_configuration=config), sleep=self._sleep,
                                 description="secureScores")
        return [_to_score(s) for s in (page.value if page else None) or [] if s.created_date_time]

    async def list_control_profiles(self) -> list[ControlProfile]:
        items = await self._pages(self._client.security.secure_score_control_profiles, "secureScoreControlProfiles")
        return [ControlProfile(
            control_name=str(p.id), title=str(p.title or p.id), max_score=float(p.max_score or 0),
            rank=p.rank, action_url=p.action_url, user_impact=p.user_impact,
            implementation_cost=p.implementation_cost, service=p.service, deprecated=bool(p.deprecated))
            for p in items if p.id]


def _to_inbox_rule(rule: Any) -> InboxRule:
    actions = rule.actions
    targets: list[str] = []
    for attr in ("forward_to", "forward_as_attachment_to", "redirect_to"):
        for recipient in (getattr(actions, attr, None) or []) if actions is not None else []:
            address = getattr(getattr(recipient, "email_address", None), "address", None)
            if address:
                targets.append(str(address).lower())
    return InboxRule(str(rule.display_name or "(sem nome)"), bool(rule.is_enabled), tuple(dict.fromkeys(targets)))


def _to_score(item: Any) -> SecureScorePoint:
    average = next((a.average_score for a in (item.average_comparative_scores or [])
                    if str(a.basis or "").lower() == "alltenants"), None)
    controls = {str(c.control_name): float(c.score or 0) for c in (item.control_scores or []) if c.control_name}
    return SecureScorePoint(_utc(item.created_date_time) or datetime.datetime.now(datetime.UTC),
                            float(item.current_score or 0), float(item.max_score or 0),
                            float(average) if average is not None else None, controls)


def _enum(value: Any) -> str:
    raw = getattr(value, "value", value)
    return str(raw or "")


def _utc(value: datetime.datetime | None) -> datetime.datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=datetime.UTC)
