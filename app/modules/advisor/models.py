"""Análises da IA guardadas por cliente: reaproveitadas enquanto o alerta não muda e contadas por dia."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, utcnow

KIND_ALERT = "alert"
KIND_DIGEST = "digest"


class AiAnalysis(Base):
    __tablename__ = "ai_analyses"
    __table_args__ = (Index("ix_ai_analyses_tenant_alert", "tenant_id", "kind", "alert_id"),
                      Index("ix_ai_analyses_tenant_created", "tenant_id", "created_at"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)  # alert | digest
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("health_alerts.id", ondelete="SET NULL"), nullable=True)
    # Muda quando o alerta muda (gravidade, título ou detalhe): análise antiga deixa de valer
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    model: Mapped[str] = mapped_column(String(100), nullable=False)
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requested_by: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
