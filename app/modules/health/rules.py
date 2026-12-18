"""Regras de alerta da saúde do ambiente e sincronização com a tabela health_alerts.

Cada regra produz alertas com uma chave estável (ex.: "caixa:fulano@..."): o mesmo problema continua o
mesmo alerta entre coletas. Alerta que deixa de valer é resolvido; se voltar, é reaberto.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.units import format_bytes
from app.modules.health.models import (
    DirectoryAccount,
    HealthAlert,
    MailboxUsage,
    StorageUsage,
)
from app.modules.usage import service as usage

CRITICAL, WARNING, INFO = "critical", "warning", "info"
SEVERITY_ORDER = {CRITICAL: 0, WARNING: 1, INFO: 2}
SEVERITY_LABELS = {CRITICAL: "Crítico", WARNING: "Atenção", INFO: "Informativo"}

MAILBOX_WARNING_RATIO = 0.90
ONEDRIVE_WARNING_RATIO = 0.90
SHAREPOINT_WARNING_RATIO = 0.80
SHAREPOINT_CRITICAL_RATIO = 0.95
NEW_GUEST_DAYS = 7
MAX_NAMES_IN_DETAIL = 10
# Cota do SharePoint nos planos Business: "1 TB + 10GB per license purchased" (limites do SharePoint Online).
# A Microsoft calcula em GB binários (1 GB = 2^30 bytes). OneDrive e Exchange têm cotas próprias, fora dessa.
SHAREPOINT_BASE_BYTES = 1024 ** 4
SHAREPOINT_PER_LICENSE_BYTES = 10 * 1024 ** 3
# Planos que incluem SharePoint Online (contam para os +10 GB). Complementos como Power BI, Defender ou
# telefonia não contam. Se o cliente não tiver nenhum destes, usa todas as licenças pagas (estimativa).
SHAREPOINT_SKUS = frozenset({
    "O365_BUSINESS_ESSENTIALS", "O365_BUSINESS_PREMIUM", "SPB", "SMB_BUSINESS_ESSENTIALS",
    "SMB_BUSINESS_PREMIUM", "STANDARDPACK", "ENTERPRISEPACK", "ENTERPRISEPREMIUM",
    "ENTERPRISEPREMIUM_NOPSTNCONF", "SPE_E3", "SPE_E5", "SPE_F1", "DESKLESSPACK", "SHAREPOINTSTANDARD",
    "SHAREPOINTENTERPRISE",
})
MAX_KEY_LENGTH = 400  # health_alerts.key
# Categorias desta coleta. A segurança sincroniza as dela à parte (app/modules/security/rules.py).
HEALTH_CATEGORIES = frozenset({"armazenamento", "licencas", "contas"})


@dataclass(frozen=True)
class AlertSpec:
    key: str
    category: str  # armazenamento | licencas | contas
    severity: str
    title: str
    detail: str


def _pct(ratio: float) -> str:
    return f"{ratio * 100:.0f}%"


def latest_health_date(db: Session, tenant_id: int, model: type[MailboxUsage] | type[StorageUsage]) -> date | None:
    return db.scalar(select(func.max(model.report_date)).where(model.tenant_id == tenant_id))


def sharepoint_quota(purchased_licenses: int) -> int:
    return SHAREPOINT_BASE_BYTES + SHAREPOINT_PER_LICENSE_BYTES * max(purchased_licenses, 0)


def sharepoint_licenses(totals: usage.LicenseTotals) -> tuple[int, bool]:
    """Licenças compradas que dão os +10 GB. O segundo valor indica estimativa (nenhum plano conhecido)."""
    paid = usage.paid_skus(totals.skus)
    known = sum(s.purchased for s in paid if s.sku_part_number.upper() in SHAREPOINT_SKUS)
    return (known, False) if known else (totals.purchased, True)


def alert_key(prefix: str, value: str) -> str:
    """Chave estável e dentro do limite da coluna (endereços longos viram hash)."""
    key = f"{prefix}:{value.lower()}"
    if len(key) <= MAX_KEY_LENGTH:
        return key
    return f"{prefix}:sha256:{hashlib.sha256(value.lower().encode()).hexdigest()}"


# ---------- regras ----------

def mailbox_alerts(db: Session, tenant_id: int) -> list[AlertSpec]:
    report_date = latest_health_date(db, tenant_id, MailboxUsage)
    if report_date is None:
        return []
    specs = []
    for box in db.scalars(select(MailboxUsage).where(MailboxUsage.tenant_id == tenant_id,
                                                     MailboxUsage.report_date == report_date)):
        used, limit = box.storage_used, box.send_quota
        if not used or not limit:
            continue
        ratio = used / limit
        name = box.display_name or box.upn
        detail = f"Está usando {format_bytes(used)} dos {format_bytes(limit)} disponíveis ({_pct(ratio)})."
        if used >= limit:
            specs.append(AlertSpec(alert_key("caixa", box.upn), "armazenamento", CRITICAL,
                                   f"A caixa de e-mail de {name} está cheia",
                                   detail + " Sem espaço, a pessoa deixa de enviar (e pode deixar de receber) e-mails. Apague itens antigos ou peça à LAB para aumentar o espaço."))
        elif ratio >= MAILBOX_WARNING_RATIO or (box.warning_quota and used >= box.warning_quota):
            specs.append(AlertSpec(alert_key("caixa", box.upn), "armazenamento", WARNING,
                                   f"A caixa de e-mail de {name} está quase cheia",
                                   detail + " Quando encher, a pessoa não conseguirá mais enviar e-mails. Vale apagar itens antigos ou falar com a LAB."))
    return specs


def storage_alerts(db: Session, tenant_id: int, purchased_licenses: int,
                   estimated: bool = False) -> list[AlertSpec]:
    report_date = latest_health_date(db, tenant_id, StorageUsage)
    if report_date is None:
        return []
    rows = list(db.scalars(select(StorageUsage).where(StorageUsage.tenant_id == tenant_id,
                                                      StorageUsage.report_date == report_date)))
    specs = []
    if purchased_licenses > 0:
        used = sum(r.storage_used or 0 for r in rows if r.kind == "sharepoint")
        quota = sharepoint_quota(purchased_licenses)
        ratio = used / quota
        detail = (f"Os arquivos e sites da equipe ocupam {format_bytes(used)} dos {format_bytes(quota)} "
                  f"disponíveis ({_pct(ratio)}). O espaço total é de 1 TB mais 10 GB por licença contratada "
                  f"({purchased_licenses})" + (" (valor estimado)" if estimated else "") + ". "
                  "Apague arquivos que não são mais usados ou fale com a LAB sobre contratar mais espaço.")
        if ratio >= SHAREPOINT_CRITICAL_RATIO:
            specs.append(AlertSpec("sharepoint", "armazenamento", CRITICAL,
                                   "O espaço de arquivos da equipe (SharePoint) está quase esgotado", detail))
        elif ratio >= SHAREPOINT_WARNING_RATIO:
            specs.append(AlertSpec("sharepoint", "armazenamento", WARNING,
                                   "O espaço de arquivos da equipe (SharePoint) passou de 80%", detail))
    for row in rows:
        if row.kind != "onedrive" or not row.storage_used or not row.storage_allocated:
            continue
        ratio = row.storage_used / row.storage_allocated
        if ratio >= ONEDRIVE_WARNING_RATIO:
            owner = row.owner_name or row.owner_upn or row.site_url or "OneDrive"
            specs.append(AlertSpec(alert_key("onedrive", row.owner_upn or row.site_url or row.site_id or str(row.id)), "armazenamento", WARNING,
                                   f"O espaço pessoal de arquivos (OneDrive) de {owner} está quase cheio",
                                   f"Está usando {format_bytes(row.storage_used)} dos {format_bytes(row.storage_allocated)} "
                                   f"disponíveis ({_pct(ratio)}). Quando encher, a pessoa não consegue salvar "
                                   "novos arquivos."))
    return specs


def _names(names: list[str]) -> str:
    shown = ", ".join(sorted(names)[:MAX_NAMES_IN_DETAIL])
    rest = len(names) - MAX_NAMES_IN_DETAIL
    return shown + (f" e mais {rest}" if rest > 0 else "")


def license_alerts(db: Session, tenant_id: int, inactive_days: int,
                   totals: usage.LicenseTotals) -> list[AlertSpec]:
    specs = []
    free = totals.purchased - totals.assigned
    if free > 0:
        specs.append(AlertSpec("licencas:livres", "licencas", INFO,
                               f"{free} licença{'s' if free > 1 else ''} comprada{'s' if free > 1 else ''} "
                               f"sem uso", f"Vocês pagam por {totals.purchased} licenças, mas só {totals.assigned} estão "
                               "em uso. Dá para economizar reduzindo a quantidade na próxima renovação."))
    rows, _ = usage.user_rows(db, tenant_id, inactive_days)
    inactive = [r.name for r in rows if r.status == usage.STATUS_INACTIVE]
    if inactive:
        specs.append(AlertSpec("licencas:inativas", "licencas", INFO,
                               f"{len(inactive)} pessoa{'s' if len(inactive) > 1 else ''} paga{'s' if len(inactive) > 1 else ''} "
                               f"sem usar o Microsoft 365 há mais de {inactive_days} dias",
                               f"Não usaram nem receberam e-mails nesse período: {_names(inactive)}. Se não precisam mais da conta, a licença pode ser liberada para economizar."))
    blocked = db.scalars(select(DirectoryAccount).where(
        DirectoryAccount.tenant_id == tenant_id, DirectoryAccount.account_enabled.is_(False),
        DirectoryAccount.license_count > 0))
    for account in blocked:
        specs.append(AlertSpec(f"licenca-bloqueada:{account.entra_id}", "licencas", WARNING,
                               f"Pagando licença de uma conta bloqueada: {account.display_name or account.upn}",
                               f"{account.upn} não consegue mais entrar (conta bloqueada), mas a empresa continua "
                               f"pagando {account.license_count} licença(s) dela. Se a pessoa não vai voltar, "
                               "peça à LAB para liberar a licença."))
    return specs


def account_alerts(db: Session, tenant_id: int, now: datetime) -> list[AlertSpec]:
    since = now - timedelta(days=NEW_GUEST_DAYS)
    specs = []
    for guest in db.scalars(select(DirectoryAccount).where(
            DirectoryAccount.tenant_id == tenant_id, DirectoryAccount.user_type == "Guest",
            DirectoryAccount.created_at.is_not(None))):
        created = guest.created_at if guest.created_at.tzinfo else guest.created_at.replace(tzinfo=now.tzinfo)
        if created >= since:
            who = guest.mail or guest.upn
            specs.append(AlertSpec(f"convidado:{guest.entra_id}", "contas", INFO,
                                   f"Uma pessoa de fora da empresa ganhou acesso: {guest.display_name or who}",
                                   f"{who} foi convidado(a) em {created:%d/%m/%Y} para acessar arquivos ou equipes. Confirme se você conhece e esperava esse acesso; se não, avise a LAB."))
    return specs


def evaluate(db: Session, tenant_id: int, inactive_days: int, now: datetime) -> list[AlertSpec]:
    totals = usage.license_totals(db, tenant_id)
    licenses, estimated = sharepoint_licenses(totals)
    return [*mailbox_alerts(db, tenant_id), *storage_alerts(db, tenant_id, licenses, estimated),
            *license_alerts(db, tenant_id, inactive_days, totals), *account_alerts(db, tenant_id, now)]


# ---------- sincronização ----------

@dataclass(frozen=True)
class SyncResult:
    opened: int
    resolved: int
    open_total: int


def sync_alerts(db: Session, tenant_id: int, specs: list[AlertSpec], now: datetime,
                categories: frozenset[str] = HEALTH_CATEGORIES) -> SyncResult:
    """Abre, atualiza e resolve os alertas das categorias informadas; as demais ficam como estão."""
    existing = {a.key: a for a in db.scalars(select(HealthAlert).where(HealthAlert.tenant_id == tenant_id,
                                                                       HealthAlert.category.in_(categories)))}
    current = {s.key: s for s in specs}
    opened = resolved = 0
    for key, spec in current.items():
        alert = existing.get(key)
        if alert is None:
            alert = HealthAlert(tenant_id=tenant_id, key=key, first_seen_at=now)
            db.add(alert)
            opened += 1
        elif alert.resolved_at is not None or _escalated(alert.severity, spec.severity):
            # Reaberto, ou piorou (ex.: de "perto do limite" para "cheia"): volta a ser novo para o aviso imediato
            opened += alert.resolved_at is not None
            alert.first_seen_at = now if alert.resolved_at is not None else alert.first_seen_at
            alert.resolved_at = None
            alert.notified_at = None
        alert.category, alert.severity, alert.title, alert.detail = spec.category, spec.severity, spec.title, spec.detail
        alert.last_seen_at = now
    for key, alert in existing.items():
        if key not in current and alert.resolved_at is None:
            alert.resolved_at = now
            resolved += 1
    db.flush()
    return SyncResult(opened, resolved, len(current))


def _escalated(before: str, after: str) -> bool:
    return SEVERITY_ORDER.get(after, 9) < SEVERITY_ORDER.get(before, 9)


def open_alerts(db: Session, tenant_id: int) -> list[HealthAlert]:
    alerts = db.scalars(select(HealthAlert).where(HealthAlert.tenant_id == tenant_id,
                                                  HealthAlert.resolved_at.is_(None)))
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER.get(a.severity, 9), a.category, a.title.lower()))
