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
from app.core.ai_advisor import AiResult, AlertInput
from app.core.auth import Principal
from app.core.db import utcnow
from app.core.models import Tenant
from app.core.pseudonym import Pseudonymizer
from app.modules.advisor.models import KIND_ALERT, AiAnalysis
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


def record(db: Session, tenant_id: int, kind: str, content: dict, result: AiResult, requested_by: str,
           *, alert: HealthAlert | None = None) -> AiAnalysis:
    row = AiAnalysis(tenant_id=tenant_id, kind=kind, alert_id=alert.id if alert else None,
                     fingerprint=fingerprint(alert) if alert else None, content=content, model=result.model,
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

