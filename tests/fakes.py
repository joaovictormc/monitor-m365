"""Duplos de teste: credencial falsa, certificado autoassinado e servidor Graph simulado."""

from __future__ import annotations

import base64
import datetime as dt
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx
from azure.core.credentials import AccessToken
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def make_jwt(payload: dict) -> str:
    def enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{enc({'alg': 'none', 'typ': 'JWT'})}.{enc(payload)}.sig"


class FakeCredential:
    """Credencial síncrona que devolve um JWT com as roles informadas."""

    def __init__(self, tenant_id: str, roles: list[str] | None = None) -> None:
        self.tenant_id = tenant_id
        self.roles = roles if roles is not None else ["Reports.Read.All", "LicenseAssignment.Read.All"]
        self.calls = 0

    def get_token(self, *scopes: str, **kwargs: object) -> AccessToken:
        self.calls += 1
        token = make_jwt({"tid": self.tenant_id, "roles": self.roles})
        return AccessToken(token, int(time.time()) + 3600)


def make_self_signed_pem(password: bytes | None = None) -> tuple[bytes, bytes]:
    """Retorna (pem_chave_mais_certificado, pfx)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "monitor-m365-test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    encryption = (
        serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    from cryptography.hazmat.primitives.serialization import pkcs12

    pfx = pkcs12.serialize_key_and_certificates(b"test", key, cert, None, encryption)
    return key_pem + cert.public_bytes(serialization.Encoding.PEM), pfx


Handler = Callable[[httpx.Request], httpx.Response]


@dataclass
class FakeGraphServer:
    """Roteia requisições por (host, caminho). Cada rota pode ter uma fila de respostas."""

    routes: dict[str, list[Handler]] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)

    def add(self, key: str, *handlers: Handler) -> None:
        self.routes.setdefault(key, []).extend(handlers)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        key = f"{request.url.host}{request.url.raw_path.decode()}"
        queue = self.routes.get(key)
        if not queue:
            return httpx.Response(404, json={"error": {"code": "NotFound", "message": key}})
        handler = queue.pop(0) if len(queue) > 1 else queue[0]
        return handler(request)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


def report_key(report: str, period: str = "D30") -> str:
    return f"graph.microsoft.com/v1.0/reports/{report}(period='{period}')"


def redirect_to(download_id: str) -> Handler:
    return lambda _req: httpx.Response(
        302,
        headers={"Location": f"https://reports.office.com/data/download/{download_id}", "Content-Type": "text/plain"},
    )


def csv_response(text: str) -> Handler:
    return lambda _req: httpx.Response(
        200, content=("﻿" + text).encode("utf-8"), headers={"Content-Type": "application/octet-stream"}
    )


def json_response(status: int, body: dict, headers: dict | None = None) -> Handler:
    return lambda _req: httpx.Response(status, json=body, headers=headers or {})


def add_report(server: FakeGraphServer, report: str, csv_text: str, download_id: str | None = None) -> None:
    download_id = download_id or f"{report}-id"
    server.add(report_key(report), redirect_to(download_id))
    server.add(f"reports.office.com/data/download/{download_id}", csv_response(csv_text))


# ---------- Gateway/fábrica do Graph em memória (para o coletor e o app) ----------

from contextlib import asynccontextmanager  # noqa: E402

from app.core.graph_client import (  # noqa: E402
    AuditQueryState,
    AuditRecord,
    DirectoryGroup,
    DirectoryUser,
    GroupMember,
    Report,
    SkuInfo,
)
from app.core.security_graph import (  # noqa: E402
    ControlProfile,
    InboxRule,
    RoleAssignment,
    SecureScorePoint,
    ServiceIssue,
    ServiceMessage,
    ServiceStatus,
)

DEFAULT_SKUS = [SkuInfo("3b555118-da6a-4418-894f-7df1e2096870", "O365_BUSINESS_ESSENTIALS", 30, 28, 0, 0,
                        "Enabled", "User"),
                SkuInfo("f30db892-07e9-47e9-837c-80727f46fd3d", "FLOW_FREE", 10000, 3, 0, 0, "Enabled", "User")]
ALL_ROLES = {"Reports.Read.All", "LicenseAssignment.Read.All"}
SECURITY_ROLES = {"RoleManagement.Read.Directory", "Policy.Read.All", "MailboxSettings.Read", "ServiceHealth.Read.All",
                  "ServiceMessage.Read.All", "SecurityEvents.Read.All", "AuditLogsQuery-Exchange.Read.All",
                  "AuditLogsQuery-Entra.Read.All"}


@dataclass
class FakeSecurityGraph:
    """Respostas simuladas das leituras de segurança. Um item Exception em `errors` faz a parte falhar."""

    assignments: list[RoleAssignment] = field(default_factory=list)
    defaults_enabled: bool | None = True
    inbox_rules: dict[str, list[InboxRule] | None] = field(default_factory=dict)
    health: list[ServiceStatus] = field(default_factory=list)
    issues: list[ServiceIssue] = field(default_factory=list)
    messages: list[ServiceMessage] = field(default_factory=list)
    scores: list[SecureScorePoint] = field(default_factory=list)
    profiles: list[ControlProfile] = field(default_factory=list)
    errors: dict[str, Exception] = field(default_factory=dict)
    rules_asked: list[str] = field(default_factory=list)

    def _check(self, part: str) -> None:
        if part in self.errors:
            raise self.errors[part]

    async def list_role_assignments(self) -> list[RoleAssignment]:
        self._check("admins")
        return list(self.assignments)

    async def security_defaults_enabled(self) -> bool | None:
        self._check("defaults")
        return self.defaults_enabled

    async def list_inbox_rules(self, upn: str) -> list[InboxRule] | None:
        self._check("forwarding")
        self.rules_asked.append(upn)
        return self.inbox_rules.get(upn, [])

    async def list_service_health(self) -> list[ServiceStatus]:
        self._check("service_health")
        return list(self.health)

    async def list_service_issues(self) -> list[ServiceIssue]:
        self._check("service_health")
        return list(self.issues)

    async def list_service_messages(self) -> list[ServiceMessage]:
        self._check("messages")
        return list(self.messages)

    async def list_secure_scores(self) -> list[SecureScorePoint]:
        self._check("secure_score")
        return list(self.scores)

    async def list_control_profiles(self) -> list[ControlProfile]:
        self._check("secure_score")
        return list(self.profiles)


class FakeGateway:
    def __init__(self, reports: dict[Report, str] | None = None, skus: list[SkuInfo] | None = None,
                 error: Exception | None = None, roles: set[str] | None = None,
                 directory: list[DirectoryUser] | None = None, directory_error: Exception | None = None,
                 audit_statuses: list[str] | None = None, audit_records: list[AuditRecord] | None = None,
                 audit_error: Exception | None = None, groups: list[DirectoryGroup] | None = None,
                 members: dict[str, list[GroupMember] | Exception] | None = None,
                 security: FakeSecurityGraph | None = None) -> None:
        self.reports = reports or {}
        self.security = security or FakeSecurityGraph()
        self.skus = DEFAULT_SKUS if skus is None else skus
        self.error = error
        self.roles = ALL_ROLES if roles is None else roles
        self.directory = directory or []
        self.directory_error = directory_error
        self.users_listed = 0
        # Situações devolvidas em sequência: a primeira no POST, as seguintes em cada GET da consulta
        self.audit_statuses = list(audit_statuses or ["succeeded"])
        self.audit_records = audit_records or []
        self.audit_error = audit_error
        self.audit_queries: list[dict] = []
        self.audit_polls = 0
        self.groups = groups or []
        self.members = members or {}
        self.groups_listed = 0

    async def get_report_csv(self, report: Report, period: str = "D30") -> str:
        if self.error:
            raise self.error
        return self.reports[report]

    async def list_subscribed_skus(self) -> list[SkuInfo]:
        if self.error:
            raise self.error
        return self.skus

    async def list_users(self) -> list[DirectoryUser]:
        self.users_listed += 1
        if self.directory_error:
            raise self.directory_error
        return list(self.directory)

    async def list_groups(self) -> list[DirectoryGroup]:
        self.groups_listed += 1
        return list(self.groups)

    async def list_group_members(self, group_id: str) -> list[GroupMember]:
        found = self.members.get(group_id, [])
        if isinstance(found, Exception):
            raise found
        return list(found)

    async def create_audit_query(self, display_name, start, end, operations, *, record_types=None) -> AuditQueryState:  # type: ignore[no-untyped-def]
        if self.audit_error:
            raise self.audit_error
        self.audit_queries.append({"name": display_name, "start": start, "end": end, "operations": list(operations),
                                   "record_types": list(record_types or [])})
        return AuditQueryState(f"q{len(self.audit_queries)}", self._next_status(), False)

    async def get_audit_query(self, query_id: str) -> AuditQueryState:
        self.audit_polls += 1
        return AuditQueryState(query_id, self._next_status(), False)

    async def list_audit_records(self, query_id: str) -> list[AuditRecord]:
        return list(self.audit_records)

    def _next_status(self) -> str:
        return self.audit_statuses.pop(0) if len(self.audit_statuses) > 1 else self.audit_statuses[0]

    def granted_app_roles(self) -> set[str]:
        return set(self.roles)


class FakeFactory:
    def __init__(self, gateways: dict[str, FakeGateway] | None = None) -> None:
        self.gateways = gateways or {}
        self.opened: list[str] = []
        self.forgotten: list[str] = []

    @asynccontextmanager
    async def open(self, entra_tenant_id: str):  # type: ignore[no-untyped-def]
        self.opened.append(entra_tenant_id)
        yield self.gateways[entra_tenant_id]

    def forget(self, entra_tenant_id: str) -> None:
        self.forgotten.append(entra_tenant_id)


class FakeOidc:
    """Substitui o msal: o parâmetro `code` do callback escolhe as claims do ID token."""

    def __init__(self) -> None:
        self.claims_by_code: dict[str, dict] = {}
        self.login_hints: list[str] = []

    def start(self) -> dict:
        return {"state": "fixed-state", "auth_uri": "https://login.microsoftonline.com/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/oauth2/v2.0/authorize"}

    def finish(self, flow: dict, query_params: dict[str, str]) -> dict:
        from app.core.auth import AccessDenied

        if query_params.get("state") != flow.get("state"):
            raise AccessDenied("state inválido")
        claims = self.claims_by_code.get(query_params.get("code", ""))
        if claims is None:
            raise AccessDenied("code inválido")
        return claims

    def start_delegated(self, login_hint: str) -> dict:
        self.login_hints.append(login_hint)
        return {"state": "delegated-state",
                "auth_uri": "https://login.microsoftonline.com/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/oauth2/v2.0/authorize?d=1"}

    def finish_delegated(self, flow: dict, query_params: dict[str, str]):
        from app.core.auth import AccessDenied
        from app.core.delegated import DelegatedToken

        if query_params.get("state") != flow.get("state"):
            raise AccessDenied("state inválido")
        code = query_params.get("code", "")
        claims = self.claims_by_code.get(code)
        if claims is None:
            raise AccessDenied("code inválido")
        return DelegatedToken(access_token=f"delegated-token-{code}", expires_at=int(time.time()) + 3600,
                              oid=claims["oid"], tid=claims["tid"], username=claims.get("preferred_username", ""))

    def logout_url(self) -> str:
        return "https://login.microsoftonline.com/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/oauth2/v2.0/logout"


class FakeDelegatedGateway:
    """Graph delegado simulado: itens por (site, biblioteca, caminho), acessos por item e falhas por método."""

    def __init__(self) -> None:
        from app.core.delegated_graph import ItemPermission, ItemRef

        self.items: dict[tuple[str, str, str], ItemRef] = {}
        self.permissions: dict[str, list[ItemPermission]] = {}
        self.fail: dict[str, Exception] = {}
        self.calls: list[tuple] = []
        self.tokens: list[str] = []
        self.item_cls, self.permission_cls = ItemRef, ItemPermission
        # Tela de pastas: bibliotecas por site, pastas por (biblioteca, caminho), subpastas por item
        self.drives: dict[str, list] = {}
        self.folders: dict[tuple[str, str], ItemRef] = {}
        self.subfolders: dict[str, list] = {}
        self.group_mails: dict[str, str | None] = {}

    def add_item(self, site: str, library: str, path: str, item_id: str, permissions: list) -> None:
        self.items[(site, library, path)] = self.item_cls("drive-1", item_id, path.rsplit("/", 1)[-1],
                                                          f"{site}/{path}", True)
        self.permissions[item_id] = list(permissions)

    def add_folder(self, drive_id: str, path: str, item_id: str, permissions: list | None = None,
                   subfolders: list[str] | None = None) -> None:
        from app.core.delegated_graph import FolderEntry

        name = path.rsplit("/", 1)[-1] if path else "raiz"
        self.folders[(drive_id, path)] = self.item_cls(drive_id, item_id, name, None, True)
        self.permissions[item_id] = list(permissions or [])
        self.subfolders[item_id] = [FolderEntry(f"{item_id}-{n}", n, 0) for n in subfolders or []]

    async def list_drives(self, site_url: str) -> list:
        self.calls.append(("list_drives", site_url))
        self._maybe_fail("list_drives")
        return list(self.drives.get(site_url, []))

    async def folder(self, drive_id: str, path: str):
        from app.core.delegated_graph import ItemNotFound, clean_folder_path

        self.calls.append(("folder", drive_id, path))
        item = self.folders.get((drive_id, clean_folder_path(path)))
        if item is None:
            raise ItemNotFound("Pasta ou arquivo não encontrado")
        return item

    async def list_subfolders(self, item) -> list:
        return list(self.subfolders.get(item.item_id, []))

    async def grant_access(self, item, recipient, role: str) -> list:
        self.calls.append(("grant_access", item.item_id, recipient, role))
        self._maybe_fail("grant_access")
        created = self.permission_cls(f"granted-{len(self.calls)}", "user",
                                      recipient.email or recipient.object_id or "?", (role,))
        self.permissions.setdefault(item.item_id, []).append(created)
        return [created]

    async def group_mail(self, group_id: str) -> str | None:
        self.calls.append(("group_mail", group_id))
        return self.group_mails.get(group_id)

    def _maybe_fail(self, name: str) -> None:
        if name in self.fail:
            raise self.fail[name]

    async def resolve_item(self, site_url: str, library: str, item_path: str):
        from app.core.delegated_graph import ItemNotFound

        self.calls.append(("resolve_item", site_url, library, item_path))
        self._maybe_fail("resolve_item")
        item = self.items.get((site_url, library, item_path))
        if item is None:
            raise ItemNotFound("Pasta ou arquivo não encontrado")
        return item

    async def list_permissions(self, item) -> list:
        self.calls.append(("list_permissions", item.item_id))
        self._maybe_fail("list_permissions")
        return list(self.permissions.get(item.item_id, []))

    async def delete_permission(self, item, permission_id: str) -> None:
        self.calls.append(("delete_permission", item.item_id, permission_id))
        self._maybe_fail("delete_permission")
        self.permissions[item.item_id] = [p for p in self.permissions[item.item_id]
                                          if p.permission_id != permission_id]

    async def add_member(self, group_id: str, user_id: str) -> None:
        self.calls.append(("add_member", group_id, user_id))
        self._maybe_fail("add_member")

    async def remove_member(self, group_id: str, member_id: str) -> None:
        self.calls.append(("remove_member", group_id, member_id))
        self._maybe_fail("remove_member")


class FakeDelegatedFactory:
    def __init__(self) -> None:
        self.gateway = FakeDelegatedGateway()

    @asynccontextmanager
    async def open(self, token):
        self.gateway.tokens.append(token.access_token)
        yield self.gateway


class FakeMailer:
    """Guarda as mensagens em vez de enviar. error simula falha do servidor SMTP."""

    def __init__(self, configured: bool = True, error: Exception | None = None) -> None:
        self._configured = configured
        self.error = error
        self.sent: list = []

    @property
    def configured(self) -> bool:
        return self._configured

    def send(self, mail) -> None:  # type: ignore[no-untyped-def]
        if self.error:
            raise self.error
        self.sent.append(mail)


class FakeAiBackend:
    """Guarda os pedidos e devolve uma análise pronta. error simula falha da IA.

    A resposta repete o primeiro código [conta-N] que encontrar no pedido, como a IA real faria.
    """

    def __init__(self, error: Exception | None = None, data: dict | None = None) -> None:
        self.error = error
        self.data = data
        self.calls: list[dict] = []

    async def complete(self, *, system, user, schema, max_tokens):  # type: ignore[no-untyped-def]
        import re

        from app.core.ai_advisor import AiResult

        self.calls.append({"system": system, "user": user, "schema": schema, "max_tokens": max_tokens})
        if self.error:
            raise self.error
        code = (re.search(r"\[conta-\d+\]", user) or re.search(r"\[cliente\]", user))
        who = code.group(0) if code else "a conta"
        if self.data is not None:
            data = self.data
        elif "items" in schema["properties"]:
            codes = list(dict.fromkeys(re.findall(r"\[conta-\d+\]", user)))
            data = {"overview": "Há contas sem uso.", "savings": f"Até {len(codes)} licenças podem ser liberadas.",
                    "items": [{"account": c, "action": "verificar", "reason": f"Confirme com o gestor sobre {c}."}
                              for c in codes]}
        elif "steps" in schema["properties"]:
            data = {"summary": f"Revise {who}.", "why_it_matters": "Risco de acesso indevido.",
                    "steps": [f"Abra o centro de administração e confira {who}.", "Confirme com o gestor."],
                    "caution": "Não apague nada antes de confirmar."}
        else:
            data = {"overview": f"Atenção a {who} nesta semana.", "priorities": [f"Resolver {who} primeiro."]}
        return AiResult(data, "claude-opus-5-5", 1200, 350)
