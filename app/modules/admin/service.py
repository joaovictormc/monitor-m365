"""Configurações do cliente da instalação (somente técnicos da LAB) e teste de conexão."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import urlparse

from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import Principal
from app.core.db import utcnow
from app.core.graph_client import (
    REQUIRED_APP_ROLES,
    ROLE_AUDIT_SHAREPOINT,
    ROLE_GROUP_MEMBER_READ,
    ROLE_USER_READ_ALL,
    GraphError,
)
from app.core.models import Tenant
from app.modules.security.collector import PART_PERMISSIONS
from app.modules.audit.paths import site_root
from app.modules.usage.collector import GraphFactory

logger = logging.getLogger(__name__)

MAX_SITES = 50
MAX_ALERT_EMAILS = 20
# Validação simples (sem dependência nova): um @, domínio com ponto, sem espaços nem quebras de linha
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$")


class TenantSettingsForm(BaseModel):
    """Campos editáveis na tela. Nome, tenant e grupos vêm do .env e não são editáveis aqui."""

    monitored_sites: list[str] = Field(default_factory=list, max_length=MAX_SITES)
    inactive_days: Annotated[int, Field(ge=1, le=180)] = 30

    @field_validator("monitored_sites")
    @classmethod
    def _sites(cls, sites: list[str]) -> list[str]:
        cleaned = [s.strip() for s in sites if s.strip()]
        for site in cleaned:
            if not _is_sharepoint_url(site):
                raise ValueError(f"Site inválido (esperado https://<org>.sharepoint.com/...): {site}")
        # Qualquer endereço do site (ex.: .../SitePages/Home.aspx) vira a raiz dele, sem repetir
        return list(dict.fromkeys(site_root(site) for site in cleaned))

    @classmethod
    def from_form(cls, form: dict[str, str]) -> TenantSettingsForm:
        return cls(
            monitored_sites=form.get("monitored_sites", "").splitlines(),
            inactive_days=form.get("inactive_days") or 30,  # type: ignore[arg-type]
        )


def _is_sharepoint_url(url: str) -> bool:
    """Só https://<org>.sharepoint.com/..., sem credenciais nem porta (evita SSRF nos módulos 2 e 3)."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return (parsed.scheme == "https" and host.endswith(".sharepoint.com") and host != ".sharepoint.com"
            and not parsed.username and not parsed.password and port is None)


class TenantFormError(ValueError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


def parse_form(form: dict[str, str]) -> TenantSettingsForm:
    try:
        return TenantSettingsForm.from_form(form)
    except ValidationError as exc:
        raise TenantFormError([f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()]) from exc


def update_settings(session: Session, principal: Principal, tenant: Tenant, data: TenantSettingsForm) -> Tenant:
    before = {"monitored_sites": list(tenant.monitored_sites or []), "inactive_days": tenant.inactive_days}
    after = {"monitored_sites": data.monitored_sites, "inactive_days": data.inactive_days}
    changes = {k: {"de": before[k], "para": after[k]} for k in after if before[k] != after[k]}
    if changes:
        tenant.monitored_sites = data.monitored_sites
        tenant.inactive_days = data.inactive_days
        audit.record(session, principal, "tenant.update", tenant_id=tenant.id, target=tenant.name, details=changes)
        session.commit()
    return tenant


def _emails(raw: str, label: str) -> list[str]:
    items = [e.strip().lower() for e in re.split(r"[\s,;]+", raw or "") if e.strip()]
    invalid = [e for e in items if len(e) > 254 or not EMAIL_RE.match(e)]
    if invalid:
        raise ValueError(f"{label}: e-mail inválido: {', '.join(invalid[:3])}")
    unique = list(dict.fromkeys(items))
    if len(unique) > MAX_ALERT_EMAILS:
        raise ValueError(f"{label}: no máximo {MAX_ALERT_EMAILS} endereços")
    return unique


class AlertSettingsForm(BaseModel):
    """Destinatários dos alertas por e-mail. Endereços separados por linha, vírgula ou ponto e vírgula."""

    enabled: bool = True
    emails_lab: list[str] = Field(default_factory=list)
    emails_client: list[str] = Field(default_factory=list)


def parse_alert_form(form: dict[str, str]) -> AlertSettingsForm:
    errors = []
    lab = client = []
    try:
        lab = _emails(form.get("alert_emails_lab", ""), "E-mails da LAB")
    except ValueError as exc:
        errors.append(str(exc))
    try:
        client = _emails(form.get("alert_emails_client", ""), "E-mails dos gestores")
    except ValueError as exc:
        errors.append(str(exc))
    if errors:
        raise TenantFormError(errors)
    return AlertSettingsForm(enabled=form.get("alerts_enabled") == "on", emails_lab=lab, emails_client=client)


def update_alert_settings(session: Session, principal: Principal, tenant: Tenant, data: AlertSettingsForm) -> Tenant:
    before = {"alerts_enabled": tenant.alerts_enabled, "alert_emails_lab": list(tenant.alert_emails_lab or []),
              "alert_emails_client": list(tenant.alert_emails_client or [])}
    after = {"alerts_enabled": data.enabled, "alert_emails_lab": data.emails_lab,
             "alert_emails_client": data.emails_client}
    changes = {k: {"de": before[k], "para": after[k]} for k in after if before[k] != after[k]}
    if changes:
        tenant.alerts_enabled = data.enabled
        tenant.alert_emails_lab = data.emails_lab
        tenant.alert_emails_client = data.emails_client
        audit.record(session, principal, "tenant.alerts_update", tenant_id=tenant.id, target=tenant.name,
                     details=changes)
        session.commit()
    return tenant


@dataclass(frozen=True)
class ConnectionTestResult:
    ok: bool
    message: str
    missing_roles: tuple[str, ...] = ()
    sku_count: int = 0


async def run_connection_test(graph_factory: GraphFactory, entra_tenant_id: str) -> ConnectionTestResult:
    """Pede token na autoridade do cliente, confere as permissões consentidas e lê /subscribedSkus."""
    try:
        async with graph_factory.open(entra_tenant_id) as graph:
            roles = graph.granted_app_roles()
            missing = tuple(sorted(REQUIRED_APP_ROLES - roles))
            if missing:
                return ConnectionTestResult(False, f"Consentimento incompleto. Faltam: {', '.join(missing)}", missing)
            skus = await graph.list_subscribed_skus()
            has_department = ROLE_USER_READ_ALL in roles
            has_audit = ROLE_AUDIT_SHAREPOINT in roles
            has_groups = ROLE_GROUP_MEMBER_READ in roles
            security_missing = sorted(set(PART_PERMISSIONS.values()) - roles)
    except GraphError as exc:
        return ConnectionTestResult(False, str(exc))
    except Exception as exc:  # noqa: BLE001 - erros do azure-identity (ex.: consentimento ausente)
        logger.warning("Teste de conexão falhou para %s: %s", entra_tenant_id, exc)
        return ConnectionTestResult(False, f"{type(exc).__name__}: {str(exc)[:500]}")
    message = f"Conexão OK: {len(skus)} assinatura(s) encontrada(s)."
    message += (" Setor dos usuários: ativo (User.Read.All)." if has_department else
                " Setor dos usuários: indisponível. Para ativar, conceda User.Read.All (aplicativo).")
    message += (f" Auditoria de arquivos: ativa ({ROLE_AUDIT_SHAREPOINT})." if has_audit else
                f" Auditoria de arquivos: indisponível. Para ativar, conceda {ROLE_AUDIT_SHAREPOINT} (aplicativo).")
    message += (f" Grupos de setor: ativo ({ROLE_GROUP_MEMBER_READ})." if has_groups else
                f" Grupos de setor: indisponível. Para ativar, conceda {ROLE_GROUP_MEMBER_READ} (aplicativo).")
    message += (" Segurança: todas as partes ativas." if not security_missing else
                f" Segurança: faltam {', '.join(security_missing)} (aplicativo); essas partes ficam de fora.")
    return ConnectionTestResult(True, message, (), len(skus))


def save_connection_test(session: Session, principal: Principal, tenant: Tenant, result: ConnectionTestResult) -> None:
    now = utcnow()
    tenant.last_connection_test_at = now
    tenant.last_connection_test_ok = result.ok
    tenant.last_connection_test_message = result.message
    if result.ok and tenant.consent_granted_at is None:
        # O consentimento é confirmado no primeiro teste bem-sucedido
        tenant.consent_granted_at = now
    audit.record(session, principal, "tenant.connection_test", tenant_id=tenant.id, target=tenant.name,
                 details={"ok": result.ok, "message": result.message})
    session.commit()
