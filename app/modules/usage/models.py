"""Modelos do módulo 1 (uso do plano). Toda tabela carrega tenant_id."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, utcnow


class M365User(Base):
    """Usuário do ambiente do cliente, como aparece nos relatórios de uso."""

    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "upn", name="uq_users_tenant_upn"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    # Object ID do Entra (vem da coluna "User Id" do relatório do Teams, quando presente)
    entra_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    upn: Mapped[str] = mapped_column(String(320), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    # Setor (department): preenchido na coleta quando o app tem User.Read.All; senão fica nulo
    department: Mapped[str | None] = mapped_column(String(200), nullable=True)
    is_deleted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    assigned_products: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_report_date: Mapped[date | None] = mapped_column(Date, nullable=True)


class UsageSnapshot(Base):
    """Última atividade e métricas de um usuário em um serviço, para uma data de referência do relatório."""

    __tablename__ = "usage_snapshots"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_id", "report_date", "service", name="uq_usage_snapshot"),
        Index("ix_usage_snapshots_tenant_date", "tenant_id", "report_date"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    report_date: Mapped[date] = mapped_column(Date, nullable=False)  # Report Refresh Date
    service: Mapped[str] = mapped_column(String(20), nullable=False)  # email|onedrive|sharepoint|teams
    last_activity_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)


class LicenseSnapshot(Base):
    """Licenças de um SKU do cliente em uma data."""

    __tablename__ = "license_snapshots"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sku_id", "snapshot_date", name="uq_license_snapshot"),
        Index("ix_license_snapshots_tenant_date", "tenant_id", "snapshot_date"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    sku_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sku_part_number: Mapped[str] = mapped_column(String(100), nullable=False)
    purchased: Mapped[int] = mapped_column(Integer, nullable=False)  # prepaidUnits.enabled
    assigned: Mapped[int] = mapped_column(Integer, nullable=False)  # consumedUnits
    suspended: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warning: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    capability_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    applies_to: Mapped[str | None] = mapped_column(String(30), nullable=True)
    snapshot_date: Mapped[date] = mapped_column(Date, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)
