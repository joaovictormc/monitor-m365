"""Login Entra ID (OIDC, authorization code com msal) e regra de acesso ao dashboard.

Aplicativo de locatário único: a autoridade é o ambiente do cliente (TENANT_ID).
- Técnico da LAB: conta (membro ou convidado) do ambiente do cliente, no grupo LAB_STAFF_GROUP_ID.
- Gestor do cliente: conta do ambiente do cliente, no grupo MANAGER_GROUP_ID (Gestores-Dashboard).
- Demais (outro ambiente ou fora dos grupos): 403.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import quote

import msal
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.certificates import CertificateMaterial
from app.core.config import Settings
from app.core.delegated import DELEGATED_SCOPES, DelegatedToken, delegated_scope_names
from app.core.models import Tenant

logger = logging.getLogger(__name__)

LOGIN_HOST = "https://login.microsoftonline.com"
# Escopos OIDC básicos (msal adiciona openid/profile/offline_access). Nenhuma permissão do Graph.
LOGIN_SCOPES: list[str] = []


class Role(StrEnum):
    LAB_STAFF = "lab_staff"
    CLIENT_MANAGER = "client_manager"


class AccessDenied(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Principal:
    """Identidade validada guardada na sessão (cookie assinado)."""

    oid: str
    name: str
    username: str
    entra_tenant_id: str
    role: Role
    # Id interno do cliente desta instalação
    tenant_id: int | None
    # Grupo que deu o acesso no login (revalidado a cada requisição) e momento do login (duração absoluta)
    group_id: str | None = None
    auth_time: int = 0

    @property
    def is_lab_staff(self) -> bool:
        return self.role is Role.LAB_STAFF

    def to_session(self) -> dict[str, Any]:
        data = asdict(self)
        data["role"] = self.role.value
        return data

    @classmethod
    def from_session(cls, data: dict[str, Any]) -> Principal:
        return cls(
            oid=data["oid"], name=data["name"], username=data["username"],
            entra_tenant_id=data["entra_tenant_id"], role=Role(data["role"]), tenant_id=data.get("tenant_id"),
            group_id=data.get("group_id"), auth_time=int(data.get("auth_time") or 0),
        )


def _groups_from_claims(claims: dict[str, Any]) -> set[str]:
    overage = "groups" in (claims.get("_claim_names") or {}) or bool(claims.get("hasgroups"))
    if overage:
        # Excesso de grupos (>200 em JWT): a claim groups não vem no token.
        raise AccessDenied(
            "O token não trouxe a lista de grupos: a conta participa de mais de 200 grupos. "
            "Use uma conta com menos grupos ou fale com a LAB (ver README, seção groups claim)."
        )
    return {str(g).lower() for g in claims.get("groups") or []}


def authority(settings: Settings) -> str:
    return f"{LOGIN_HOST}/{settings.tenant_id}"


def resolve_principal(claims: dict[str, Any], settings: Settings, session: Session) -> Principal:
    """Aplica a regra de acesso às claims do ID token já validado pelo msal."""
    tid = str(claims.get("tid") or "").lower()
    oid = str(claims.get("oid") or "")
    if not tid or not oid:
        raise AccessDenied("Token sem tid/oid")
    if tid != settings.tenant_id:
        raise AccessDenied("Conta de outra organização")
    tenant = session.scalar(select(Tenant).where(Tenant.entra_tenant_id == tid))
    if tenant is None or not tenant.is_active:
        raise AccessDenied("Cliente não configurado nesta instalação")
    name = str(claims.get("name") or claims.get("preferred_username") or oid)
    username = str(claims.get("preferred_username") or claims.get("email") or oid)

    groups = _groups_from_claims(claims)
    now = int(time.time())
    # Técnico tem precedência: quem está nos dois grupos entra como técnico
    if settings.lab_staff_group_id in groups:
        return Principal(oid, name, username, tid, Role.LAB_STAFF, tenant.id, settings.lab_staff_group_id, now)
    if settings.manager_group_id in groups:
        return Principal(oid, name, username, tid, Role.CLIENT_MANAGER, tenant.id, settings.manager_group_id, now)
    # Diagnóstico no log do servidor (IDs de grupo não são segredo); a tela mostra só a causa provável
    logger.warning("Login sem grupo de acesso: usuario=%s grupos_no_token=%s esperados=[gestores=%s, tecnicos=%s]",
                   username, sorted(groups), settings.manager_group_id, settings.lab_staff_group_id)
    if not groups:
        raise AccessDenied(
            "O token de login não trouxe nenhum grupo. Confira no registro do app (Configuração de token) a "
            "declaração de grupos do tipo 'Grupos de segurança' e se a conta está em um grupo de segurança."
        )
    raise AccessDenied("Usuário fora dos grupos com acesso ao dashboard")


def role_group(settings: Settings, role: Role) -> str:
    return settings.lab_staff_group_id if role is Role.LAB_STAFF else settings.manager_group_id


def _check_issuer_and_audience(claims: dict[str, Any], settings: Settings) -> None:
    """Confere que o token foi emitido pelo ambiente do cliente e para este aplicativo."""
    expected_iss = f"{LOGIN_HOST}/{settings.tenant_id}/v2.0"
    if claims.get("iss") != expected_iss:
        logger.warning("ID token com emissor inesperado: iss=%s", claims.get("iss"))
        raise AccessDenied("ID token com emissor inválido")
    if claims.get("aud") != settings.client_id:
        raise AccessDenied("ID token emitido para outro aplicativo")


class OidcClient:
    """Envoltório fino do msal para o fluxo authorization code (com PKCE, state e nonce)."""

    def __init__(self, settings: Settings, certificate: CertificateMaterial | None,
                 app: msal.ConfidentialClientApplication | None = None, http_client: Any = None) -> None:
        if app is None and certificate is None:
            raise ValueError("Certificado obrigatório para o login")
        self._settings = settings
        self._certificate = certificate
        self._http_client = http_client
        self._app = app
        self._lock = threading.Lock()

    @property
    def app(self) -> msal.ConfidentialClientApplication:
        """Criado no primeiro login: o msal consulta a configuração OIDC do ambiente ao ser criado,
        e a subida do dashboard não deve depender do login da Microsoft estar no ar."""
        with self._lock:
            if self._app is None:
                assert self._certificate is not None
                self._app = msal.ConfidentialClientApplication(
                    client_id=self._settings.client_id,
                    authority=authority(self._settings),
                    client_credential={
                        "private_key": self._certificate.private_key_pem.decode(),
                        "public_certificate": self._certificate.certificate_pem.decode(),
                    },
                    http_client=self._http_client,
                )
            return self._app

    def start(self) -> dict[str, Any]:
        """Retorna o 'flow' (guardar na sessão) com auth_uri para redirecionar o usuário."""
        return self.app.initiate_auth_code_flow(
            scopes=LOGIN_SCOPES, redirect_uri=self._settings.redirect_uri, prompt="select_account"
        )

    def finish(self, flow: dict[str, Any], query_params: dict[str, str]) -> dict[str, Any]:
        """Troca o code pelo token; o msal valida state, nonce, audiência e expiração do ID token."""
        result = self._acquire(flow, query_params)
        # O app não usa o refresh token do login: a conta sai do cache do msal
        self._forget_account(result.get("id_token_claims") or {})
        if "error" in result:
            # Detalhe só no log: o texto pode vir da URL de retorno
            logger.warning("Login recusado: %s - %s", result.get("error"), result.get("error_description"))
            raise AccessDenied("Falha no login. Tente novamente.")
        claims = result.get("id_token_claims") or {}
        if not claims:
            raise AccessDenied("ID token ausente")
        _check_issuer_and_audience(claims, self._settings)
        return claims

    def start_delegated(self, login_hint: str) -> dict[str, Any]:
        """Login extra do técnico pedindo as permissões delegadas das alterações do módulo 3."""
        return self.app.initiate_auth_code_flow(
            scopes=DELEGATED_SCOPES, redirect_uri=self._settings.redirect_uri, login_hint=login_hint
        )

    def finish_delegated(self, flow: dict[str, Any], query_params: dict[str, str]) -> DelegatedToken:
        """Troca o code pelo token delegado. O refresh token não fica guardado (a conta sai do cache do msal)."""
        result = self._acquire(flow, query_params)
        claims = result.get("id_token_claims") or {}
        self._forget_account(claims)
        if "error" in result:
            logger.warning("Autorização delegada recusada: %s - %s", result.get("error"),
                           result.get("error_description"))
            raise AccessDenied("A Microsoft recusou a autorização. Confira o consentimento das permissões "
                               "delegadas no registro do app e tente novamente.")
        if not claims or not result.get("access_token"):
            raise AccessDenied("A Microsoft não devolveu o token da autorização")
        _check_issuer_and_audience(claims, self._settings)
        # A resposta traz os escopos com ou sem o prefixo do recurso: compara só o nome
        granted = {scope.rsplit("/", 1)[-1].lower() for scope in str(result.get("scope") or "").split()}
        missing = [name for name in delegated_scope_names() if name.lower() not in granted]
        if missing:
            raise AccessDenied("Permissões delegadas sem consentimento no registro do app: " + ", ".join(missing))
        expires_in = int(result.get("expires_in") or 0)
        return DelegatedToken(
            access_token=str(result["access_token"]), expires_at=int(time.time()) + expires_in,
            oid=str(claims.get("oid") or ""), tid=str(claims.get("tid") or "").lower(),
            username=str(claims.get("preferred_username") or claims.get("oid") or ""),
        )

    def _acquire(self, flow: dict[str, Any], query_params: dict[str, str]) -> dict[str, Any]:
        """Erros do msal (state divergente, falha de rede) viram recusa de login, não erro 500."""
        try:
            return self.app.acquire_token_by_auth_code_flow(flow, query_params)
        except Exception as exc:  # noqa: BLE001 - qualquer falha da troca do code é recusa de login
            logger.warning("Falha ao trocar o code: %s", type(exc).__name__)
            raise AccessDenied("Falha no login. Tente novamente.") from exc

    def _forget_account(self, claims: dict[str, Any]) -> None:
        home_id = f"{claims.get('oid')}.{claims.get('tid')}"
        try:
            for account in self.app.get_accounts():
                if account.get("home_account_id") == home_id:
                    self.app.remove_account(account)
        except Exception:  # noqa: BLE001 - limpeza de cache não deve derrubar a autorização
            logger.warning("Não foi possível limpar o cache do msal", exc_info=True)

    def logout_url(self) -> str:
        back = quote(f"{self._settings.app_base_url.rstrip('/')}/login?motivo=saiu", safe="")
        return f"{authority(self._settings)}/oauth2/v2.0/logout?post_logout_redirect_uri={back}"
