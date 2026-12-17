"""Análises da IA por cliente: pseudonimização, limite diário, reaproveitamento e registro.

Funções síncronas de banco; as chamadas à IA ficam em app.core.ai_advisor e são feitas pelas rotas.
Toda consulta filtra por tenant_id.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.ai_advisor import (
    MAX_LICENSE_ITEMS,
    AiResult,
    AlertInput,
    ExceptionInput,
    LicenseInput,
    PersonLine,
)
from app.core.auth import Principal
from app.core.db import utcnow
from app.core.models import Tenant
from app.core.pseudonym import Pseudonymizer
from app.modules.advisor.models import KIND_ALERT, AiAnalysis
from app.modules.permissions import service as permissions
from app.modules.permissions.state import ItemException, target_matches_group
from app.modules.usage import service as usage
from app.modules.health.models import HealthAlert
from app.modules.health.rules import SEVERITY_LABELS
from app.modules.usage.models import M365User

DAILY_WINDOW = timedelta(hours=24)
CATEGORY_LABELS = {"armazenamento": "Armazenamento", "licencas": "Licenças", "contas": "Contas",
                   "seguranca": "Segurança"}


def fingerprint(alert: HealthAlert) -> str:
    return hashlib.sha256(f"{alert.severity}|{alert.title}|{alert.detail or ''}".encode()).hexdigest()


def open_alert(db: Session, tenant_id: int, alert_id: int) -> HealthAlert | None:
    return db.scalar(select(HealthAlert).where(HealthAlert.id == alert_id, HealthAlert.tenant_id == tenant_id,
                                               HealthAlert.resolved_at.is_(None)))


def cached_analysis(db: Session, tenant_id: int, alert: HealthAlert) -> AiAnalysis | None:
    """A análise mais recente deste alerta, se o alerta não mudou desde então."""
    row = db.scalar(select(AiAnalysis).where(
        AiAnalysis.tenant_id == tenant_id, AiAnalysis.kind == KIND_ALERT, AiAnalysis.alert_id == alert.id,
    ).order_by(AiAnalysis.id.desc()).limit(1))
    return row if row is not None and row.fingerprint == fingerprint(alert) else None


def used_in_last_day(db: Session, tenant_id: int, now: datetime | None = None) -> int:
    since = (now or utcnow()) - DAILY_WINDOW
    return db.scalar(select(func.count()).select_from(AiAnalysis).where(
        AiAnalysis.tenant_id == tenant_id, AiAnalysis.created_at >= since)) or 0


def pseudonymizer(db: Session, tenant: Tenant) -> Pseudonymizer:
    """Nomes das pessoas do ambiente e o nome do cliente viram códigos antes do envio à IA."""
    names = db.scalars(select(M365User.display_name).where(M365User.tenant_id == tenant.id,
                                                          M365User.display_name.is_not(None)))
    return Pseudonymizer(names=[n for n in names if n], client_terms=[tenant.name])


def alert_input(alert: HealthAlert) -> AlertInput:
    return AlertInput(severity_label=SEVERITY_LABELS.get(alert.severity, alert.severity),
                      category_label=CATEGORY_LABELS.get(alert.category, alert.category),
                      title=alert.title, detail=alert.detail or "",
                      since=alert.first_seen_at.strftime("%d/%m/%Y"))


def digest_of(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def cached_by_fingerprint(db: Session, tenant_id: int, kind: str, fp: str) -> AiAnalysis | None:
    return db.scalar(select(AiAnalysis).where(
        AiAnalysis.tenant_id == tenant_id, AiAnalysis.kind == kind, AiAnalysis.fingerprint == fp,
    ).order_by(AiAnalysis.id.desc()).limit(1))


def record(db: Session, tenant_id: int, kind: str, content: dict, result: AiResult, requested_by: str,
           *, alert: HealthAlert | None = None, fp: str | None = None) -> AiAnalysis:
    row = AiAnalysis(tenant_id=tenant_id, kind=kind, alert_id=alert.id if alert else None,
                     fingerprint=fp or (fingerprint(alert) if alert else None), content=content, model=result.model,
                     input_tokens=result.input_tokens, output_tokens=result.output_tokens,
                     requested_by=requested_by)
    db.add(row)
    return row


def record_with_audit(db: Session, principal: Principal, tenant_id: int, alert: HealthAlert, content: dict,
                      result: AiResult) -> AiAnalysis:
    row = record(db, tenant_id, KIND_ALERT, content, result, principal.username, alert=alert)
    # O conteúdo e os dados do alerta não vão para o audit_log: só o que foi pedido e o consumo
    audit.record(db, principal, "ai.analyze_alert", tenant_id=tenant_id, target=f"alert:{alert.id}",
                 details={"model": result.model, "tokens_in": result.input_tokens,
                          "tokens_out": result.output_tokens})
    db.commit()
    return row


def record_audited(db: Session, principal: Principal, tenant_id: int, kind: str, fp: str, content: dict,
                   result: AiResult, action: str, target: str) -> AiAnalysis:
    """Guarda a análise e registra no audit_log só o que foi pedido e o consumo, nunca o conteúdo."""
    row = record(db, tenant_id, kind, content, result, principal.username, fp=fp)
    audit.record(db, principal, action, tenant_id=tenant_id, target=target,
                 details={"model": result.model, "tokens_in": result.input_tokens,
                          "tokens_out": result.output_tokens})
    db.commit()
    return row


# ---------- exceções de permissão ----------

def find_exception(db: Session, tenant_id: int, event_id: int) -> ItemException | None:
    """A exceção aberta pelo evento, só se o evento é do cliente (a lista vem só dos eventos dele)."""
    return next((x for x in permissions.exceptions(db, tenant_id, only_active=False) if x.event_id == event_id), None)


def exception_input(db: Session, tenant_id: int, item: ItemException) -> ExceptionInput:
    groups = [g.display_name for g in permissions.sector_groups_of(db, tenant_id)]
    return ExceptionInput(
        kind_label=item.label, item_type_label=permissions.ITEM_TYPE_LABELS.get(item.item_type or "", "Item"),
        library=item.library or "", depth=max(len((item.item_path or "").split("/")) - 1, 0),
        target=item.target or "", permission=item.permission or "", since=item.since.strftime("%d/%m/%Y"),
        by=item.by or "", active=item.active,
        target_is_sector_group=bool(item.target) and any(target_matches_group(item.target, g) for g in groups))


def exception_fingerprint(item: ExceptionInput) -> str:
    return digest_of("|".join(str(v) for v in (item.kind_label, item.item_type_label, item.library, item.depth,
                                                 item.target, item.permission, item.since, item.by, item.active,
                                                 item.target_is_sector_group)))


# ---------- licenças e contas sem atividade ----------

def license_input(db: Session, tenant_id: int, inactive_days: int) -> LicenseInput | None:
    """None quando ainda não há coleta de uso. Só as contas sem atividade vão, as mais paradas primeiro."""
    rows, report_date = usage.user_rows(db, tenant_id, inactive_days)
    if report_date is None:
        return None
    idle = [r for r in rows if r.status != usage.STATUS_ACTIVE]
    idle.sort(key=lambda r: (r.last_any is not None, r.last_any or report_date))
    shown = idle[:MAX_LICENSE_ITEMS]
    totals = usage.license_totals(db, tenant_id)
    skus = tuple((s.sku_part_number, s.purchased, s.assigned) for s in usage.paid_skus(totals.skus))
    people = tuple(PersonLine(r.email, r.department or "", r.status,
                              None if r.last_any is None else (report_date - r.last_any).days, r.received)
                   for r in shown)
    return LicenseInput(report_date.strftime("%d/%m/%Y"), len(rows), len(rows) - len(idle), inactive_days, skus,
                        people, omitted=len(idle) - len(shown))


def license_fingerprint(data: LicenseInput) -> str:
    return digest_of(repr(data))
