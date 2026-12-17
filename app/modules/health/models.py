"""Saúde do ambiente: armazenamento, apps de e-mail, contas do diretório e alertas. Toda tabela tem tenant_id."""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, utcnow


class MailboxUsage(Base):
    """Uso de cada caixa de e-mail na data do relatório (getMailboxUsageDetail). Bytes."""

    __tablename__ = "mailbox_usage"
    __table_args__ = (UniqueConstraint("tenant_id", "report_date", "upn", name="uq_mailbox_usage"),
                      Index("ix_mailbox_usage_tenant_date", "tenant_id", "report_date"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    report_date: Mapped[date] = mapped_column(Date, nullable=False)
    upn: Mapped[str] = mapped_column(String(320), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    last_activity_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    item_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    storage_used: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    warning_quota: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    send_quota: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    send_receive_quota: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    has_archive: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)


class StorageUsage(Base):
    """Uso de cada site do SharePoint ou OneDrive na data do relatório. Bytes."""

    __tablename__ = "storage_usage"
    # A Microsoft pode devolver "Site URL" vazio nos relatórios: o site é identificado pelo Site Id
    __table_args__ = (Index("ix_storage_usage_tenant_date", "tenant_id", "report_date"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    report_date: Mapped[date] = mapped_column(Date, nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)  # sharepoint | onedrive
    site_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Do relatório ou, quando vem vazio, do log de auditoria (SiteUrl do mesmo Site Id)
    site_url: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    owner_name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    owner_upn: Mapped[str | None] = mapped_column(String(320), nullable=True)
    last_activity_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    file_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    active_file_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    storage_used: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    storage_allocated: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    template: Mapped[str | None] = mapped_column(String(100), nullable=True)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)


class EmailAppUsage(Base):
    """Apps usados por cada conta para acessar o e-mail nos últimos 30 dias (getEmailAppUsageUserDetail)."""

    __tablename__ = "email_app_usage"
    __table_args__ = (UniqueConstraint("tenant_id", "report_date", "upn", name="uq_email_app_usage"),
                      Index("ix_email_app_usage_tenant_date", "tenant_id", "report_date"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    report_date: Mapped[date] = mapped_column(Date, nullable=False)
    upn: Mapped[str] = mapped_column(String(320), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    last_activity_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    apps: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)


class DirectoryAccount(Base):
    """Foto atual das contas do Entra (membros e convidados). Contas que somem do diretório são apagadas."""

    __tablename__ = "directory_accounts"
    __table_args__ = (UniqueConstraint("tenant_id", "entra_id", name="uq_directory_account"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    entra_id: Mapped[str] = mapped_column(String(36), nullable=False)
    upn: Mapped[str] = mapped_column(String(320), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    mail: Mapped[str | None] = mapped_column(String(320), nullable=True)
    account_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    user_type: Mapped[str | None] = mapped_column(String(20), nullable=True)
    license_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    external_user_state: Mapped[str | None] = mapped_column(String(40), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class HealthAlert(Base):
    """Alerta da saúde do ambiente. A chave identifica o mesmo problema entre coletas (ex.: caixa de fulano).

    Aberto enquanto a regra continuar valendo; resolvido quando some; reaberto se voltar.
    notified_at marca o envio imediato dos críticos (uma vez por abertura).
    """

    __tablename__ = "health_alerts"
    __table_args__ = (UniqueConstraint("tenant_id", "key", name="uq_health_alert"),
                      Index("ix_health_alerts_tenant_open", "tenant_id", "resolved_at"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    key: Mapped[str] = mapped_column(String(400), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)  # armazenamento | licencas | contas
    severity: Mapped[str] = mapped_column(String(20), nullable=False)  # critical | warning | info
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
