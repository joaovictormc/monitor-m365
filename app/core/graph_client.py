"""Acesso ao Microsoft Graph por cliente (msgraph-sdk + certificado).

- Token de aplicativo pedido por cliente: mesmo CLIENT_ID e certificado, autoridade = tenant_id do cliente.
- Uma CertificateCredential por cliente, mantida em memória: o cache de token fica separado por cliente.
- 429/503/504: tratados pelo RetryHandler do SDK (kiota), que respeita o cabeçalho Retry-After.
- Falhas transitórias que sobram (rede, 5xx, 429 após esgotar o SDK): nova tentativa com backoff aqui.
- Relatórios v1.0 respondem 302 para um CSV; o RedirectHandler do SDK segue o redirecionamento
  e remove o cabeçalho Authorization ao trocar de host.

Permissões de aplicativo: Reports.Read.All e LicenseAssignment.Read.All (módulo 1), User.Read.All (opcional,
setor), AuditLogsQuery-SharePoint.Read.All (módulos 2 e 3) e GroupMember.Read.All (módulo 3, grupos de setor).
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import json
import logging
import threading
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import Enum, StrEnum
from typing import Any, Protocol, TypeVar

import httpx
from azure.core.credentials import TokenCredential
from azure.identity import CertificateCredential
from kiota_abstractions.api_error import APIError
from kiota_abstractions.base_request_configuration import RequestConfiguration
from kiota_authentication_azure.azure_identity_authentication_provider import (
    AzureIdentityAuthenticationProvider,
)
from msgraph import GraphRequestAdapter, GraphServiceClient
from msgraph.generated.models.security.audit_log_query import AuditLogQuery
from msgraph.generated.models.security.audit_log_record_type import AuditLogRecordType
from msgraph.generated.groups.groups_request_builder import GroupsRequestBuilder
from msgraph.generated.groups.item.members.members_request_builder import MembersRequestBuilder
from msgraph.generated.users.users_request_builder import UsersRequestBuilder
from msgraph_core import GraphClientFactory

from app.core.certificates import CertificateMaterial
from app.core.security_graph import MsSecurityGraph, SecurityGateway

logger = logging.getLogger(__name__)

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
REPORT_PERIOD = "D30"
HTTP_TIMEOUT_SECONDS = 60.0
TRANSIENT_STATUS = frozenset({429, 500, 502, 503, 504})
DEFAULT_ATTEMPTS = 3
DEFAULT_BACKOFF_SECONDS = 2.0

# Permissões de aplicativo que esta fase exige (validadas no teste de conexão)
REQUIRED_APP_ROLES = frozenset({"Reports.Read.All", "LicenseAssignment.Read.All"})
# Opcional: só para o setor (department). GET /users exige no mínimo User.Read.All (aplicativo);
# User.ReadBasic.All não inclui department.
ROLE_USER_READ_ALL = "User.Read.All"
# department e os campos de conta não vêm por padrão em v1.0: exigem $select (documentação de user). Nenhum
# deles exige Entra ID P1 (só signInActivity exige, e não é usado). Página máxima de /users: 999.
USER_SELECT = ["id", "userPrincipalName", "displayName", "mail", "department", "accountEnabled",
               "assignedLicenses", "userType", "createdDateTime", "lastPasswordChangeDateTime",
               "externalUserState"]
USERS_PAGE_SIZE = 999
# Módulo 2: pesquisa no log de auditoria do Purview (POST /security/auditLog/queries).
# Permissão por serviço, só SharePoint (decisão da LAB); não usa AuditLogsQuery.Read.All.
ROLE_AUDIT_SHAREPOINT = "AuditLogsQuery-SharePoint.Read.All"
# Módulo 3: GET /groups e GET /groups/{id}/members. GroupMember.Read.All (aplicativo) consta nas duas páginas da
# documentação; dá leitura de grupos e membros sem acesso a arquivos.
ROLE_GROUP_MEMBER_READ = "GroupMember.Read.All"
GROUP_SELECT = ["id", "displayName", "description", "groupTypes", "securityEnabled", "mailEnabled", "mail"]
MEMBER_SELECT = ["id", "displayName", "userPrincipalName", "mail"]
GROUPS_PAGE_SIZE = 999

T = TypeVar("T")


class Report(StrEnum):
    """Relatórios de uso (Graph v1.0, /reports). Todos exigem Reports.Read.All."""

    OFFICE365_ACTIVE_USER = "getOffice365ActiveUserDetail"
    EMAIL_ACTIVITY = "getEmailActivityUserDetail"
    ONEDRIVE_ACTIVITY = "getOneDriveActivityUserDetail"
    SHAREPOINT_ACTIVITY = "getSharePointActivityUserDetail"
    TEAMS_USER_ACTIVITY = "getTeamsUserActivityUserDetail"
    # Saúde do ambiente (mesma permissão, mesmo formato: 302 para um CSV)
    MAILBOX_USAGE = "getMailboxUsageDetail"
    SHAREPOINT_SITE_USAGE = "getSharePointSiteUsageDetail"
    ONEDRIVE_USAGE = "getOneDriveUsageAccountDetail"
    EMAIL_APP_USAGE = "getEmailAppUsageUserDetail"


# Relatórios do módulo 1 (uso do plano)
USAGE_REPORTS = (Report.OFFICE365_ACTIVE_USER, Report.EMAIL_ACTIVITY, Report.ONEDRIVE_ACTIVITY,
                 Report.SHAREPOINT_ACTIVITY, Report.TEAMS_USER_ACTIVITY)
# Saúde do ambiente: armazenamento é uma foto do dia (D7 basta); apps de e-mail olham 30 dias
HEALTH_REPORT_PERIODS = {Report.MAILBOX_USAGE: "D7", Report.SHAREPOINT_SITE_USAGE: "D7",
                         Report.ONEDRIVE_USAGE: "D7", Report.EMAIL_APP_USAGE: "D30"}


class GraphError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GraphAuthError(GraphError):
    """Falha de autenticação/autorização: consentimento ausente, certificado ou permissão."""


@dataclass(frozen=True)
class SkuInfo:
    sku_id: str
    sku_part_number: str
    purchased: int
    assigned: int
    suspended: int
    warning: int
    capability_status: str | None
    applies_to: str | None


@dataclass(frozen=True)
class DirectoryUser:
    entra_id: str
    upn: str
    display_name: str | None
    mail: str | None
    department: str | None
    # Campos de conta (saúde do ambiente). None quando a Microsoft não devolve o valor.
    account_enabled: bool | None = None
    license_count: int = 0
    user_type: str | None = None  # Member | Guest
    created_at: datetime.datetime | None = None
    password_changed_at: datetime.datetime | None = None
    external_user_state: str | None = None  # PendingAcceptance | Accepted (convidados)


@dataclass(frozen=True)
class DirectoryGroup:
    group_id: str
    display_name: str
    description: str | None
    kind: str  # m365 | security | mail_security | distribution


@dataclass(frozen=True)
class GroupMember:
    member_id: str
    member_type: str  # user | group | device | other (só membros diretos)
    display_name: str | None
    upn: str | None
    mail: str | None


class GroupNotFound(GraphError):
    """Grupo apagado no Entra (404)."""


@dataclass(frozen=True)
class AuditQueryState:
    query_id: str
    status: str  # notStarted | running | succeeded | failed | cancelled
    record_limit_exceeded: bool = False


@dataclass(frozen=True)
class AuditRecord:
    record_id: str
    created: datetime.datetime
    operation: str
    user_upn: str | None
    client_ip: str | None
    object_id: str | None
    data: dict[str, Any]


class GraphGateway(Protocol):
    """Interface usada pelo coletor. Os testes usam implementações simuladas."""

    async def get_report_csv(self, report: Report, period: str = REPORT_PERIOD) -> str: ...

    async def list_subscribed_skus(self) -> list[SkuInfo]: ...

    async def list_users(self) -> list[DirectoryUser]: ...

    async def list_groups(self) -> list[DirectoryGroup]: ...

    async def list_group_members(self, group_id: str) -> list[GroupMember]: ...

    async def create_audit_query(self, display_name: str, start: datetime.datetime, end: datetime.datetime,
                                 operations: list[str], *, record_types: list[str] | None = None
                                 ) -> AuditQueryState: ...

    async def get_audit_query(self, query_id: str) -> AuditQueryState: ...

    async def list_audit_records(self, query_id: str) -> list[AuditRecord]: ...

    def granted_app_roles(self) -> set[str]: ...

    @property
    def security(self) -> SecurityGateway: ...


SleepFn = Callable[[float], Awaitable[None]]


async def with_transient_retry(
    operation: Callable[[], Awaitable[T]],
    *,
    attempts: int = DEFAULT_ATTEMPTS,
    backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
    sleep: SleepFn = asyncio.sleep,
    description: str = "graph",
) -> T:
    """Executa a operação com nova tentativa em falhas transitórias (rede, 5xx, 429)."""
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return await operation()
        except APIError as exc:
            status = exc.response_status_code
            if status in (401, 403):
                raise GraphAuthError(_api_error_message(exc), status) from exc
            if status not in TRANSIENT_STATUS:
                raise GraphError(_api_error_message(exc), status) from exc
            last_error = exc
            delay = _retry_after_seconds(exc) or backoff_seconds * 2 ** (attempt - 1)
        except httpx.TransportError as exc:
            last_error = exc
            delay = backoff_seconds * 2 ** (attempt - 1)
        if attempt < attempts:
            logger.warning("%s: falha transitória (tentativa %s/%s), nova tentativa em %.1fs: %s",
                           description, attempt, attempts, delay, last_error)
            await sleep(delay)
    status = getattr(last_error, "response_status_code", None)
    raise GraphError(f"{description}: falhou após {attempts} tentativas: {last_error}", status) from last_error


def _retry_after_seconds(exc: APIError) -> float | None:
    headers = {k.lower(): v for k, v in (exc.response_headers or {}).items()}
    value = headers.get("retry-after")
    if value is None:
        return None
    if isinstance(value, list | tuple):
        value = value[0] if value else None
    try:
        return max(0.0, float(str(value)))
    except ValueError:
        return None


def _api_error_message(exc: APIError) -> str:
    error = getattr(exc, "error", None)
    code = getattr(error, "code", None)
    message = getattr(error, "message", None) or exc.message or type(exc).__name__
    status = exc.response_status_code
    return f"Graph {status}: {code + ': ' if code else ''}{message}"


def decode_jwt_payload(token: str) -> dict[str, Any]:
    """Lê o payload de um JWT sem validar assinatura (uso: inspecionar nosso próprio token de app)."""
    try:
        payload = token.split(".")[1]
        padded = payload + "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(padded))
    except (IndexError, ValueError) as exc:
        raise GraphError("Token de acesso em formato inesperado") from exc


class MsGraphGateway:
    """Implementação real sobre o msgraph-sdk."""

    def __init__(self, client: GraphServiceClient, credential: TokenCredential, sleep: SleepFn = asyncio.sleep) -> None:
        self._client = client
        self._credential = credential
        self._sleep = sleep

    async def get_report_csv(self, report: Report, period: str = REPORT_PERIOD) -> str:
        builders: dict[Report, Callable[[str], Any]] = {
            Report.OFFICE365_ACTIVE_USER: self._client.reports.get_office365_active_user_detail_with_period,
            Report.EMAIL_ACTIVITY: self._client.reports.get_email_activity_user_detail_with_period,
            Report.ONEDRIVE_ACTIVITY: self._client.reports.get_one_drive_activity_user_detail_with_period,
            Report.SHAREPOINT_ACTIVITY: self._client.reports.get_share_point_activity_user_detail_with_period,
            Report.TEAMS_USER_ACTIVITY: self._client.reports.get_teams_user_activity_user_detail_with_period,
            Report.MAILBOX_USAGE: self._client.reports.get_mailbox_usage_detail_with_period,
            Report.SHAREPOINT_SITE_USAGE: self._client.reports.get_share_point_site_usage_detail_with_period,
            Report.ONEDRIVE_USAGE: self._client.reports.get_one_drive_usage_account_detail_with_period,
            Report.EMAIL_APP_USAGE: self._client.reports.get_email_app_usage_user_detail_with_period,
        }
        builder = builders[report](period)
        content: bytes | None = await with_transient_retry(
            builder.get, sleep=self._sleep, description=report.value
        )
        if not content:
            raise GraphError(f"{report.value}: resposta vazia")
        # O CSV da Microsoft vem em UTF-8 com BOM.
        return content.decode("utf-8-sig")

    async def list_subscribed_skus(self) -> list[SkuInfo]:
        """GET /subscribedSkus (LicenseAssignment.Read.All). Segue @odata.nextLink se houver."""
        skus: list[SkuInfo] = []
        request = self._client.subscribed_skus
        page = await with_transient_retry(request.get, sleep=self._sleep, description="subscribedSkus")
        while page is not None:
            skus.extend(_to_sku_info(item) for item in (page.value or []))
            next_link = page.odata_next_link
            if not next_link:
                break
            next_request = request.with_url(next_link)
            page = await with_transient_retry(next_request.get, sleep=self._sleep, description="subscribedSkus")
        return skus

    async def list_users(self) -> list[DirectoryUser]:
        """GET /users?$select=...department (User.Read.All). Segue @odata.nextLink."""
        config = RequestConfiguration(query_parameters=UsersRequestBuilder.UsersRequestBuilderGetQueryParameters(
            select=USER_SELECT, top=USERS_PAGE_SIZE))
        request = self._client.users
        users: list[DirectoryUser] = []
        page = await with_transient_retry(lambda: request.get(request_configuration=config),
                                          sleep=self._sleep, description="users")
        while page is not None:
            users.extend(_to_directory_user(item) for item in (page.value or []) if item.user_principal_name)
            next_link = page.odata_next_link
            if not next_link:
                break
            # O nextLink já traz $select e $top: usa a URL inteira, sem reaplicar parâmetros
            page = await with_transient_retry(request.with_url(next_link).get, sleep=self._sleep,
                                              description="users")
        return users

    async def list_groups(self) -> list[DirectoryGroup]:
        """GET /groups?$select=...&$top=999 (GroupMember.Read.All). Segue @odata.nextLink."""
        config = RequestConfiguration(query_parameters=GroupsRequestBuilder.GroupsRequestBuilderGetQueryParameters(
            select=GROUP_SELECT, top=GROUPS_PAGE_SIZE))
        request = self._client.groups
        groups: list[DirectoryGroup] = []
        page = await with_transient_retry(lambda: request.get(request_configuration=config),
                                          sleep=self._sleep, description="groups")
        while page is not None:
            groups.extend(_to_directory_group(item) for item in (page.value or []) if item.id)
            next_link = page.odata_next_link
            if not next_link:
                break
            page = await with_transient_retry(request.with_url(next_link).get, sleep=self._sleep,
                                              description="groups")
        return sorted(groups, key=lambda g: g.display_name.lower())

    async def list_group_members(self, group_id: str) -> list[GroupMember]:
        """GET /groups/{id}/members?$select=... (GroupMember.Read.All): só membros diretos. Sem conversão de tipo
        na URL (exigiria ConsistencyLevel e $count): o tipo vem de @odata.type de cada membro."""
        config = RequestConfiguration(query_parameters=MembersRequestBuilder.MembersRequestBuilderGetQueryParameters(
            select=MEMBER_SELECT, top=GROUPS_PAGE_SIZE))
        request = self._client.groups.by_group_id(group_id).members
        members: list[GroupMember] = []
        try:
            page = await with_transient_retry(lambda: request.get(request_configuration=config),
                                              sleep=self._sleep, description="groups/{id}/members")
            while page is not None:
                members.extend(_to_group_member(item) for item in (page.value or []) if item.id)
                next_link = page.odata_next_link
                if not next_link:
                    break
                page = await with_transient_retry(request.with_url(next_link).get, sleep=self._sleep,
                                                  description="groups/{id}/members")
        except GraphError as exc:
            if exc.status_code == 404:
                raise GroupNotFound(f"Grupo {group_id} não encontrado no Entra", 404) from exc
            raise
        return members

    async def create_audit_query(self, display_name: str, start: datetime.datetime, end: datetime.datetime,
                                 operations: list[str], *, record_types: list[str] | None = None
                                 ) -> AuditQueryState:
        """POST /security/auditLog/queries com os tipos de registro (padrão: operações de arquivo do SharePoint)
        e as operações pedidas, na janela informada."""
        body = AuditLogQuery(
            display_name=display_name,
            filter_start_date_time=start,
            filter_end_date_time=end,
            # Nome do membro do enum do SDK (o SDK segue os metadados oficiais da API)
            record_type_filters=[AuditLogRecordType[name] for name in (record_types or ["SharePointFileOperation"])],
            operation_filters=operations,
        )
        queries = self._client.security.audit_log.queries
        created = await with_transient_retry(lambda: queries.post(body), sleep=self._sleep,
                                             description="auditLog/queries")
        if created is None or not created.id:
            raise GraphError("auditLog/queries: resposta sem id da consulta")
        return _to_query_state(created)

    async def get_audit_query(self, query_id: str) -> AuditQueryState:
        request = self._client.security.audit_log.queries.by_audit_log_query_id(query_id)
        query = await with_transient_retry(request.get, sleep=self._sleep, description="auditLog/queries/{id}")
        if query is None:
            raise GraphError(f"auditLog/queries/{query_id}: consulta não encontrada")
        return _to_query_state(query)

    async def list_audit_records(self, query_id: str) -> list[AuditRecord]:
        """GET /security/auditLog/queries/{id}/records, seguindo @odata.nextLink."""
        request = self._client.security.audit_log.queries.by_audit_log_query_id(query_id).records
        records: list[AuditRecord] = []
        page = await with_transient_retry(request.get, sleep=self._sleep, description="auditLog/records")
        while page is not None:
            records.extend(_to_audit_record(item) for item in (page.value or []) if item.id)
            next_link = page.odata_next_link
            if not next_link:
                break
            page = await with_transient_retry(request.with_url(next_link).get, sleep=self._sleep,
                                              description="auditLog/records")
        return records

    @property
    def security(self) -> SecurityGateway:
        """Leituras de segurança (cada parte com sua permissão; ver app/core/security_graph.py)."""
        return MsSecurityGraph(self._client, with_transient_retry, self._sleep)

    def granted_app_roles(self) -> set[str]:
        """Permissões de aplicativo consentidas no cliente (claim roles do token)."""
        token = self._credential.get_token(GRAPH_SCOPE).token
        roles = decode_jwt_payload(token).get("roles") or []
        return set(roles)


def _to_sku_info(item: Any) -> SkuInfo:
    prepaid = item.prepaid_units
    return SkuInfo(
        sku_id=str(item.sku_id) if item.sku_id else "",
        sku_part_number=item.sku_part_number or "",
        purchased=(prepaid.enabled or 0) if prepaid else 0,
        assigned=item.consumed_units or 0,
        suspended=(prepaid.suspended or 0) if prepaid else 0,
        warning=(prepaid.warning or 0) if prepaid else 0,
        capability_status=item.capability_status,
        applies_to=item.applies_to,
    )


def _to_directory_user(item: Any) -> DirectoryUser:
    department = (item.department or "").strip() or None
    return DirectoryUser(entra_id=str(item.id or ""), upn=item.user_principal_name, display_name=item.display_name,
                         mail=item.mail, department=department, account_enabled=item.account_enabled,
                         license_count=len(item.assigned_licenses or []), user_type=item.user_type,
                         created_at=item.created_date_time, password_changed_at=item.last_password_change_date_time,
                         external_user_state=item.external_user_state)


def group_kind(group_types: list[str] | None, security_enabled: bool | None, mail_enabled: bool | None) -> str:
    """Tipo do grupo conforme a documentação (resources/groups-overview)."""
    if "Unified" in (group_types or []):
        return "m365"
    if security_enabled:
        return "mail_security" if mail_enabled else "security"
    return "distribution"


def _to_directory_group(item: Any) -> DirectoryGroup:
    return DirectoryGroup(group_id=str(item.id), display_name=item.display_name or str(item.id),
                          description=item.description,
                          kind=group_kind(item.group_types, item.security_enabled, item.mail_enabled))


MEMBER_TYPES = {"#microsoft.graph.user": "user", "#microsoft.graph.group": "group",
                "#microsoft.graph.device": "device"}


def _to_group_member(item: Any) -> GroupMember:
    return GroupMember(member_id=str(item.id), member_type=MEMBER_TYPES.get(item.odata_type or "", "other"),
                       display_name=getattr(item, "display_name", None),
                       upn=getattr(item, "user_principal_name", None), mail=getattr(item, "mail", None))


def _to_query_state(query: Any) -> AuditQueryState:
    status = query.status.value if isinstance(query.status, Enum) else str(query.status or "unknown")
    return AuditQueryState(str(query.id), status, bool(query.is_record_count_limit_exceeded))


def _to_audit_record(item: Any) -> AuditRecord:
    data = _plain(item.audit_data.additional_data) if item.audit_data is not None else {}
    created = item.created_date_time or datetime.datetime.now(datetime.UTC)
    return AuditRecord(
        record_id=str(item.id),
        created=created if created.tzinfo else created.replace(tzinfo=datetime.UTC),
        operation=str(item.operation or ""),
        user_upn=item.user_principal_name,
        client_ip=item.client_ip,
        object_id=item.object_id,
        data=data if isinstance(data, dict) else {},
    )


def _plain(value: Any) -> Any:
    """Converte o auditData (formato livre) em JSON simples para guardar no banco."""
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    inner = getattr(value, "value", None)  # nós "untyped" do kiota
    if inner is not None and inner is not value:
        return _plain(inner)
    return str(value)


CredentialFactory = Callable[[str], TokenCredential]


class TenantGraphFactory:
    """Cria gateways do Graph por cliente, com credencial (e cache de token) separada por cliente."""

    def __init__(
        self,
        client_id: str,
        certificate: CertificateMaterial | None = None,
        *,
        credential_factory: CredentialFactory | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: SleepFn = asyncio.sleep,
    ) -> None:
        if credential_factory is None and certificate is None:
            raise ValueError("Informe o certificado ou uma credential_factory")
        self._client_id = client_id
        self._certificate = certificate
        self._credential_factory = credential_factory or self._certificate_credential
        self._transport = transport
        self._sleep = sleep
        self._credentials: dict[str, TokenCredential] = {}
        self._lock = threading.Lock()

    def _certificate_credential(self, entra_tenant_id: str) -> TokenCredential:
        assert self._certificate is not None
        return CertificateCredential(
            tenant_id=entra_tenant_id,
            client_id=self._client_id,
            certificate_data=self._certificate.combined_pem,
        )

    def credential_for(self, entra_tenant_id: str) -> TokenCredential:
        with self._lock:
            credential = self._credentials.get(entra_tenant_id)
            if credential is None:
                credential = self._credential_factory(entra_tenant_id)
                self._credentials[entra_tenant_id] = credential
            return credential

    def forget(self, entra_tenant_id: str) -> None:
        """Descarta a credencial em cache (ex.: após novo consentimento)."""
        with self._lock:
            self._credentials.pop(entra_tenant_id, None)

    @asynccontextmanager
    async def open(self, entra_tenant_id: str) -> AsyncIterator[MsGraphGateway]:
        credential = self.credential_for(entra_tenant_id)
        async with graph_service_client(credential, [GRAPH_SCOPE], self._transport) as client:
            yield MsGraphGateway(client, credential, sleep=self._sleep)


@asynccontextmanager
async def graph_service_client(credential: TokenCredential, scopes: list[str],
                               transport: httpx.AsyncBaseTransport | None = None
                               ) -> AsyncIterator[GraphServiceClient]:
    """Cliente do SDK com o middleware padrão (429/Retry-After, redirecionamento). Usado pelo token de
    aplicativo (coletas) e pelo token delegado do técnico (alterações do módulo 3)."""
    http_client = httpx.AsyncClient(
        base_url=GRAPH_BASE_URL,
        timeout=HTTP_TIMEOUT_SECONDS,
        **({"transport": transport} if transport else {}),
    )
    http_client = GraphClientFactory.create_with_default_middleware(client=http_client)
    auth_provider = AzureIdentityAuthenticationProvider(credential, scopes=scopes)
    adapter = GraphRequestAdapter(auth_provider, client=http_client)
    try:
        yield GraphServiceClient(request_adapter=adapter)
    finally:
        await http_client.aclose()
