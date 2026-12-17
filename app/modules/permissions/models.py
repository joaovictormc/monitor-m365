"""Modelos do módulo 3 (gestão de permissões, só leitura nesta versão). Toda tabela carrega tenant_id."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, utcnow


class SectorGroup(Base):
    """Grupo do Entra escolhido pela LAB como grupo de setor (tela Configurações)."""

    __tablename__ = "sector_groups"
    __table_args__ = (UniqueConstraint("tenant_id", "entra_group_id", name="uq_sector_groups_tenant_group"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    entra_group_id: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    # m365 | security | mail_security | distribution
    group_kind: Mapped[str] = mapped_column(String(20), nullable=False)
    # Grupo apagado no Entra (404 na última coleta)
    missing: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class GroupMembership(Base):
    """Período em que um membro esteve (diretamente) num grupo de setor, visto pelas coletas.

    Uma linha por período: quem sai e volta ganha uma linha nova. first_seen_at da primeira coleta de um grupo
    não é a data real de entrada (baseline=True).
    """

    __tablename__ = "group_memberships"
    __table_args__ = (
        Index("ix_group_memberships_tenant_group", "tenant_id", "entra_group_id"),
        Index("ix_group_memberships_tenant_member", "tenant_id", "member_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    entra_group_id: Mapped[str] = mapped_column(String(64), nullable=False)
    member_id: Mapped[str] = mapped_column(String(64), nullable=False)
    member_type: Mapped[str] = mapped_column(String(20), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    upn: Mapped[str | None] = mapped_column(String(320), nullable=True)
    baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PermissionEvent(Base):
    """Registro do log de auditoria sobre compartilhamento ou permissão num site monitorado."""

    __tablename__ = "permission_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "record_id", name="uq_permission_events_tenant_record"),
        Index("ix_permission_events_tenant_time", "tenant_id", "occurred_at"),
        Index("ix_permission_events_tenant_item", "tenant_id", "item_path"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    record_id: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    user_upn: Mapped[str | None] = mapped_column(String(320), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    object_id: Mapped[str] = mapped_column(Text, nullable=False)
    site_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # File | Folder | DocumentLibrary | Web | Site
    item_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # Caminho relativo ao site (Biblioteca/pasta/arquivo); vazio para o site
    item_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    library: Mapped[str | None] = mapped_column(String(300), nullable=True)
    item_name: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # Quem recebeu ou perdeu o acesso (pessoa, grupo do SharePoint ou grupo do Entra)
    target_name: Mapped[str | None] = mapped_column(String(320), nullable=True)
    target_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    permission: Mapped[str | None] = mapped_column(String(200), nullable=True)
    sharepoint_group: Mapped[str | None] = mapped_column(String(300), nullable=True)
    sharing_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    audit_data: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    job_run_id: Mapped[int | None] = mapped_column(ForeignKey("job_runs.id", ondelete="SET NULL"), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
