"""Segurança do ambiente. Toda tabela tem tenant_id.

security_snapshots guarda uma foto por coleta (listas em JSON: são só exibidas e avaliadas, nunca filtradas no
banco). secure_scores guarda a evolução da nota. Eventos do Exchange e logins vêm do log de auditoria.
"""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, utcnow


class SecuritySnapshot(Base):
    __tablename__ = "security_snapshots"
    __table_args__ = (Index("ix_security_snapshots_tenant", "tenant_id", "collected_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    # parte -> "ok" | "sem permissão X" | "erro: ..."
    parts: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    security_defaults: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    admins: Mapped[list | None] = mapped_column(JSON, nullable=True)
    forwarding: Mapped[list | None] = mapped_column(JSON, nullable=True)
    service_health: Mapped[list | None] = mapped_column(JSON, nullable=True)
    service_issues: Mapped[list | None] = mapped_column(JSON, nullable=True)
    service_messages: Mapped[list | None] = mapped_column(JSON, nullable=True)
    score_actions: Mapped[list | None] = mapped_column(JSON, nullable=True)


class SecureScore(Base):
    __tablename__ = "secure_scores"
    __table_args__ = (UniqueConstraint("tenant_id", "score_date", name="uq_secure_score"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    score_date: Mapped[date] = mapped_column(Date, nullable=False)
    current: Mapped[float] = mapped_column(Float, nullable=False)
    maximum: Mapped[float] = mapped_column(Float, nullable=False)
    average_all: Mapped[float | None] = mapped_column(Float, nullable=True)


class ExchangeEvent(Base):
    """Regras de caixa, permissões de caixa e exclusões definitivas, do log de auditoria."""

    __tablename__ = "exchange_events"
    __table_args__ = (UniqueConstraint("tenant_id", "record_id", name="uq_exchange_event"),
                      Index("ix_exchange_events_tenant_time", "tenant_id", "occurred_at"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    record_id: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    operation: Mapped[str] = mapped_column(String(80), nullable=False)
    user_upn: Mapped[str | None] = mapped_column(String(320), nullable=True)
    target: Mapped[str | None] = mapped_column(String(500), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    item_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    audit_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)


class SignInEvent(Base):
    """Login (sucesso ou falha) pelo log de auditoria do Purview: não usa os logs de login do Entra (P1)."""

    __tablename__ = "sign_in_events"
    __table_args__ = (UniqueConstraint("tenant_id", "record_id", name="uq_sign_in_event"),
                      Index("ix_sign_in_events_tenant_time", "tenant_id", "occurred_at"),
                      Index("ix_sign_in_events_tenant_user", "tenant_id", "user_upn"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    record_id: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    user_upn: Mapped[str | None] = mapped_column(String(320), nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(40), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(500), nullable=True)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)
