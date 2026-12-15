"""Configuração da aplicação, lida do ambiente (.env).

Cada instalação atende um único cliente (aplicativo de locatário único no Entra do cliente).
Nenhum segredo do Graph fica aqui: a autenticação de aplicativo usa certificado
(arquivo local em desenvolvimento, Azure Key Vault em produção).
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from uuid import UUID

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class CertSource(StrEnum):
    FILE = "file"
    KEYVAULT = "keyvault"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Uma instalação por cliente: aplicativo de locatário único registrado no Entra do próprio cliente
    tenant_id: str = Field(..., alias="TENANT_ID")
    tenant_name: str = Field(..., alias="TENANT_NAME", min_length=2, max_length=200)
    client_id: str = Field(..., alias="CLIENT_ID")
    # Grupos de segurança no ambiente do cliente
    manager_group_id: str = Field(..., alias="MANAGER_GROUP_ID")
    lab_staff_group_id: str = Field(..., alias="LAB_STAFF_GROUP_ID")

    # URL pública do dashboard (usada para montar os redirect URIs)
    app_base_url: str = Field("https://localhost", alias="APP_BASE_URL")

    database_url: str = Field(..., alias="DATABASE_URL")

    # Assina o cookie de sessão (não é credencial do Graph)
    session_secret: str = Field(..., alias="SESSION_SECRET", min_length=32)
    session_max_age_seconds: int = Field(8 * 3600, alias="SESSION_MAX_AGE_SECONDS")
    cookie_secure: bool = Field(True, alias="COOKIE_SECURE")

    # Origem do certificado
    cert_source: CertSource = Field(CertSource.FILE, alias="CERT_SOURCE")
    cert_path: str | None = Field(None, alias="CERT_PATH")
    cert_password: str | None = Field(None, alias="CERT_PASSWORD")
    keyvault_url: str | None = Field(None, alias="KEYVAULT_URL")
    keyvault_cert_name: str | None = Field(None, alias="KEYVAULT_CERT_NAME")

    # Coleta agendada
    scheduler_enabled: bool = Field(True, alias="SCHEDULER_ENABLED")
    collection_hour: int = Field(3, alias="COLLECTION_HOUR", ge=0, le=23)
    collection_minute: int = Field(0, alias="COLLECTION_MINUTE", ge=0, le=59)
    timezone: str = Field("America/Sao_Paulo", alias="TIMEZONE")
    # Módulo 2: quantos dias a primeira coleta de auditoria busca (o log guarda 180 no Audit Standard)
    audit_first_window_days: int = Field(180, alias="AUDIT_FIRST_WINDOW_DAYS", ge=1, le=180)

    default_inactive_days: int = Field(30, alias="DEFAULT_INACTIVE_DAYS", ge=1, le=180)

    @field_validator("tenant_id", "client_id", "manager_group_id", "lab_staff_group_id")
    @classmethod
    def _guid(cls, value: str) -> str:
        return str(UUID(value.strip())).lower()

    @model_validator(mode="after")
    def _check_cert_source(self) -> "Settings":
        if self.manager_group_id == self.lab_staff_group_id:
            raise ValueError("MANAGER_GROUP_ID e LAB_STAFF_GROUP_ID devem ser grupos diferentes")
        if self.cert_source is CertSource.FILE and not self.cert_path:
            raise ValueError("CERT_SOURCE=file exige CERT_PATH")
        if self.cert_source is CertSource.KEYVAULT and not (self.keyvault_url and self.keyvault_cert_name):
            raise ValueError("CERT_SOURCE=keyvault exige KEYVAULT_URL e KEYVAULT_CERT_NAME")
        return self

    @property
    def redirect_uri(self) -> str:
        return f"{self.app_base_url.rstrip('/')}/auth/callback"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
