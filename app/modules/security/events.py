"""Leitura dos registros de auditoria do Exchange e dos logins (Purview), sem guardar conteúdo de e-mail.

Tipos de registro e operações conferidos na documentação (auditLogRecordType e atividades auditadas):
- Exchange: ExchangeAdmin, ExchangeItem, ExchangeItemGroup. Regras de caixa (New-InboxRule, Set-InboxRule,
  UpdateInboxRules), permissão de caixa (Add-MailboxPermission) e exclusões definitivas (SoftDelete, HardDelete).
  MoveToDeletedItems fica de fora: é toda exclusão comum e encheria a consulta.
- Logins: AzureActiveDirectoryStsLogon, operações UserLoggedIn e UserLoginFailed. O sucesso vem da operação:
  para esses registros, ResultStatus=Succeeded indica só que a chamada HTTP funcionou.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core.graph_client import AuditRecord
from app.modules.audit.collector import normalize_upn
from app.modules.audit.search import SearchSpec

RULE_OPERATIONS = ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
PERMISSION_OPERATIONS = ("Add-MailboxPermission",)
DELETE_OPERATIONS = ("SoftDelete", "HardDelete")
EXCHANGE_OPERATIONS = (*RULE_OPERATIONS, *PERMISSION_OPERATIONS, *DELETE_OPERATIONS)
SIGN_IN_SUCCESS = "UserLoggedIn"
SIGN_IN_FAILED = "UserLoginFailed"

EXCHANGE_SEARCH = SearchSpec("exchange", ("ExchangeAdmin", "ExchangeItem", "ExchangeItemGroup"), EXCHANGE_OPERATIONS)
SIGN_IN_SEARCH = SearchSpec("signins", ("AzureActiveDirectoryStsLogon",), (SIGN_IN_SUCCESS, SIGN_IN_FAILED))

OPERATION_LABELS = {
    "New-InboxRule": "Criou regra de caixa",
    "Set-InboxRule": "Alterou regra de caixa",
    "UpdateInboxRules": "Alterou regras (Outlook)",
    "Add-MailboxPermission": "Deu acesso à caixa",
    "SoftDelete": "Excluiu da lixeira",
    "HardDelete": "Excluiu definitivamente",
}
FORWARD_PARAMETERS = ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo")
MAX_TARGET = 500


@dataclass(frozen=True)
class ParsedExchange:
    record_id: str
    occurred_at: Any
    operation: str
    user_upn: str | None
    target: str | None
    client_ip: str | None
    item_count: int
    audit_data: dict[str, Any] | None


@dataclass(frozen=True)
class ParsedSignIn:
    record_id: str
    occurred_at: Any
    user_upn: str | None
    success: bool
    client_ip: str | None
    error_code: str | None
    user_agent: str | None


def parse_exchange(record: AuditRecord) -> ParsedExchange | None:
    if record.operation not in EXCHANGE_OPERATIONS:
        return None
    data = record.data
    ip = record.client_ip or _str(data.get("ClientIP")) or _str(data.get("ClientIPAddress"))
    if record.operation in DELETE_OPERATIONS:
        # Exclusões: guarda só a quantidade e a pasta, nunca assunto ou remetente dos e-mails
        items = data.get("AffectedItems")
        count = len(items) if isinstance(items, list) and items else 1
        folder = data.get("Folder")
        path = _str(folder.get("Path")) if isinstance(folder, dict) else None
        return ParsedExchange(record.record_id, record.created, record.operation, normalize_upn(record.user_upn),
                              path, ip, count, None)
    return ParsedExchange(record.record_id, record.created, record.operation, normalize_upn(record.user_upn),
                          _target(record.operation, data, record.object_id), ip, 1, data)


def _target(operation: str, data: dict[str, Any], object_id: str | None) -> str | None:
    params = _parameters(data)
    if operation in PERMISSION_OPERATIONS:
        identity, user, rights = params.get("Identity"), params.get("User"), params.get("AccessRights")
        text = f"{identity or object_id or '?'} → {user or '?'}" + (f" ({rights})" if rights else "")
        return text[:MAX_TARGET]
    name = params.get("Name") or params.get("Identity") or object_id
    forwards = [f"{key}: {params[key]}" for key in FORWARD_PARAMETERS if params.get(key)]
    text = " · ".join(part for part in [name, *forwards] if part)
    return text[:MAX_TARGET] or None


def _parameters(data: dict[str, Any]) -> dict[str, str]:
    params = data.get("Parameters")
    if not isinstance(params, list):
        return {}
    return {str(p.get("Name")): str(p.get("Value")) for p in params
            if isinstance(p, dict) and p.get("Name") and p.get("Value") not in (None, "")}


def forwarding_targets(event_target: str | None) -> list[str]:
    """Endereços de encaminhamento citados no alvo de um evento de regra (para destacar na tela)."""
    if not event_target:
        return []
    found: list[str] = []
    for part in event_target.split(" · "):
        key, _, value = part.partition(": ")
        if key in FORWARD_PARAMETERS:
            found.extend(v.strip() for v in value.replace(";", ",").split(",") if v.strip())
    return found


def parse_sign_in(record: AuditRecord) -> ParsedSignIn | None:
    if record.operation not in (SIGN_IN_SUCCESS, SIGN_IN_FAILED):
        return None
    data = record.data
    extended = {str(p.get("Name")): p.get("Value") for p in (data.get("ExtendedProperties") or [])
                if isinstance(p, dict) and p.get("Name")}
    error = _str(data.get("LogonError")) or _str(data.get("ErrorNumber"))
    agent = _str(extended.get("UserAgent"))
    return ParsedSignIn(record.record_id, record.created, normalize_upn(record.user_upn or _str(data.get("UserId"))),
                        record.operation == SIGN_IN_SUCCESS, record.client_ip or _str(data.get("ClientIP")),
                        (error or None) and error[:40], agent[:500] if agent else None)


def _str(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)
