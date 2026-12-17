"""Modelos do módulo 2 (auditoria de arquivos). Toda tabela carrega tenant_id."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, utcnow


class FileEvent(Base):
    """Um registro do log de auditoria do Purview sobre um arquivo (abriu, baixou ou editou)."""

    __tablename__ = "file_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "record_id", name="uq_file_events_tenant_record"),
        Index("ix_file_events_tenant_time", "tenant_id", "occurred_at"),
        Index("ix_file_events_tenant_object", "tenant_id", "object_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    # Id do registro de auditoria (único por ambiente): recoletar a mesma janela não duplica
    record_id: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    user_upn: Mapped[str | None] = mapped_column(String(320), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Caminho completo do arquivo (objectId do registro)
    object_id: Mapped[str] = mapped_column(Text, nullable=False)
    site_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    library: Mapped[str | None] = mapped_column(String(300), nullable=True)
    folder_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_name: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # Da estrutura Empresas/{Empresa}/{Ano}/...
    company: Mapped[str | None] = mapped_column(String(300), nullable=True)
    year: Mapped[str | None] = mapped_column(String(4), nullable=True)
    audit_data: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditQueryRun(Base):
    """Consulta criada na API de auditoria do Graph para uma janela de tempo."""

    __tablename__ = "audit_query_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)
    graph_query_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # running | succeeded | failed | timeout | superseded (registro antigo, não conta para a janela)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    # Tipo (files = módulo 2, permissions = módulo 3), sites e ações da consulta: só continua a janela uma
    # consulta feita do mesmo jeito
    kind: Mapped[str | None] = mapped_column(String(20), nullable=True)
    monitored_sites: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    operations: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    records_received: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_stored: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    record_limit_exceeded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
