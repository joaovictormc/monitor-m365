"""Resumo do ambiente para a Visão geral: alertas, armazenamento, segurança e arquivos, numa linha de indicadores."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.modules.audit.models import FileEvent
from app.modules.health import service as health
from app.modules.health.rules import CRITICAL, WARNING
from app.modules.security import service as security

MAILBOX_NEAR_LIMIT = 0.9
RECENT_DAYS = 7


@dataclass(frozen=True)
class EnvironmentSummary:
    alerts_critical: int
    alerts_warning: int
    alerts_total: int
    sharepoint: health.StorageSummary | None
    mailboxes_near_limit: int | None
    security: security.SecurityHighlights
    file_events_7d: int


def summary(db: Session, tenant_id: int, now: datetime | None = None) -> EnvironmentSummary:
    now = now or datetime.now(UTC)
    page = health.page(db, tenant_id, now)
    files = db.scalar(select(func.count(FileEvent.id)).where(
        FileEvent.tenant_id == tenant_id, FileEvent.occurred_at >= now - timedelta(days=RECENT_DAYS))) or 0
    return EnvironmentSummary(
        alerts_critical=sum(1 for a in page.alerts if a.severity == CRITICAL),
        alerts_warning=sum(1 for a in page.alerts if a.severity == WARNING),
        alerts_total=len(page.alerts),
        sharepoint=page.sharepoint,
        mailboxes_near_limit=sum(1 for m in page.mailboxes if (m.ratio or 0) >= MAILBOX_NEAR_LIMIT)
        if page.mailboxes else None,
        security=security.highlights(db, tenant_id, now),
        file_events_7d=files,
    )
