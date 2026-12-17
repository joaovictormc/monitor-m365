"""Modelos centrais (compartilhados por todos os módulos): clientes, execuções de jobs e trilha de auditoria."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, TimestampMixin, utcnow


class Tenant(TimestampMixin, Base):
    """Cliente da LAB (um ambiente Microsoft 365)."""

    __tablename__ = "tenants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    # tenant_id do Entra ID do cliente (GUID)
    entra_tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, unique=True)
    # URLs dos sites SharePoint monitorados (usado pelos módulos 2 e 3)
    monitored_sites: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    # Object ID do grupo Gestores-Dashboard no ambiente do cliente
    manager_group_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    inactive_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    consent_granted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_connection_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_connection_test_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_connection_test_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Marcado pela última coleta: relatórios com nomes ocultos (hash em vez de UPN)
    reports_names_concealed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Alertas por e-mail (resumo semanal e críticos no dia): destinatários da LAB e do cliente
    alerts_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    alert_emails_lab: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    alert_emails_client: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class JobRun(Base):
    """Uma execução de job para um cliente (ex.: coleta de uso)."""

    __tablename__ = "job_runs"
    __table_args__ = (Index("ix_job_runs_tenant_job_started", "tenant_id", "job", "started_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    job: Mapped[str] = mapped_column(String(50), nullable=False)
    trigger: Mapped[str] = mapped_column(String(20), nullable=False)  # scheduled | manual
    triggered_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="running")  # running|success|error
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class AuditLog(Base):
    """Trilha de auditoria de ações no dashboard (cadastro de clientes, coletas manuais, módulo 3)."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_tenant_created", "tenant_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Nulo quando a ação não pertence a um cliente específico
    tenant_id: Mapped[int | None] = mapped_column(ForeignKey("tenants.id", ondelete="SET NULL"), nullable=True)
    actor: Mapped[str] = mapped_column(String(320), nullable=False)
    actor_tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target: Mapped[str | None] = mapped_column(String(500), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
