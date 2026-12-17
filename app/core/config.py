"""Configuração da aplicação, lida do ambiente (.env).

Cada instalação atende um único cliente (aplicativo de locatário único no Entra do cliente).
Nenhum segredo do Graph fica aqui: a autenticação de aplicativo usa certificado
(arquivo local em desenvolvimento, Azure Key Vault em produção).
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Literal
from uuid import UUID

from pydantic import Field, SecretStr, field_validator, model_validator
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
    # Encerra a sessão depois de tantos minutos sem uso (0 desliga). A duração máxima acima continua valendo.
    session_idle_minutes: int = Field(30, alias="SESSION_IDLE_MINUTES", ge=0, le=480)
    cookie_secure: bool = Field(True, alias="COOKIE_SECURE")
    # "Sair" encerra também a sessão da conta na Microsoft (exige cadastrar {APP_BASE_URL}/login como URL de logout
    # no registro do app). Desligado: só encerra a sessão do painel e volta à tela de entrada.
    microsoft_signout: bool = Field(False, alias="MICROSOFT_SIGNOUT")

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

    # Alertas por e-mail: SMTP de uma caixa da LAB (nenhuma permissão no Microsoft 365 do cliente).
    # Sem SMTP_HOST os alertas ficam só no painel. A senha pode vir de arquivo (segredo do Docker).
    smtp_host: str | None = Field(None, alias="SMTP_HOST")
    smtp_port: int = Field(587, alias="SMTP_PORT", ge=1, le=65535)
    smtp_security: Literal["starttls", "ssl", "none"] = Field("starttls", alias="SMTP_SECURITY")
    smtp_username: str | None = Field(None, alias="SMTP_USERNAME")
    smtp_password: SecretStr | None = Field(None, alias="SMTP_PASSWORD")
    smtp_password_file: str | None = Field(None, alias="SMTP_PASSWORD_FILE")
    smtp_from: str | None = Field(None, alias="SMTP_FROM")
    # Resumo semanal dos alertas (dia e hora no fuso TIMEZONE)
    alerts_digest_weekday: Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"] = Field(
        "mon", alias="ALERTS_DIGEST_WEEKDAY")
    alerts_digest_hour: int = Field(8, alias="ALERTS_DIGEST_HOUR", ge=0, le=23)

    # IA que explica alertas e propõe soluções (opcional). A chave é do próprio cliente; os dados vão
    # pseudonimizados (e-mails, nomes e endereços viram códigos). Sem chave, o painel não mostra o botão.
    anthropic_api_key: SecretStr | None = Field(None, alias="ANTHROPIC_API_KEY")
    anthropic_api_key_file: str | None = Field(None, alias="ANTHROPIC_API_KEY_FILE")
    ai_model: str = Field("claude-opus-5-5", alias="AI_MODEL", min_length=3, max_length=100)
    # Análises por dia (alertas e resumo semanal); limita o gasto se alguém clicar sem parar
    ai_daily_limit: int = Field(30, alias="AI_DAILY_LIMIT", ge=1, le=1000)
    # Parecer da IA dentro do resumo semanal por e-mail
    ai_digest_enabled: bool = Field(True, alias="AI_DIGEST_ENABLED")

    @field_validator("smtp_host", "smtp_username", "smtp_password", "smtp_password_file", "smtp_from",
                     "anthropic_api_key", "anthropic_api_key_file", mode="before")
    @classmethod
    def _blank_is_none(cls, value: object) -> object:
        # Linhas vazias do .env (SMTP_PASSWORD=) contam como "não informado"
        return None if isinstance(value, str) and not value.strip() else value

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
        if self.smtp_host and not self.smtp_from:
            raise ValueError("SMTP_HOST exige SMTP_FROM (remetente dos alertas)")
        if self.smtp_password and self.smtp_password_file:
            raise ValueError("Use SMTP_PASSWORD ou SMTP_PASSWORD_FILE, não os dois")
        if self.anthropic_api_key and self.anthropic_api_key_file:
            raise ValueError("Use ANTHROPIC_API_KEY ou ANTHROPIC_API_KEY_FILE, não os dois")
        if (self.smtp_security == "none" and self.smtp_username
                and (self.smtp_host or "").lower() not in ("localhost", "127.0.0.1", "::1")):
            raise ValueError("SMTP_SECURITY=none enviaria a senha sem criptografia: use starttls ou ssl")
        return self

    @property
    def smtp_configured(self) -> bool:
        return bool(self.smtp_host)

    @property
    def ai_configured(self) -> bool:
        return bool(self.anthropic_api_key or self.anthropic_api_key_file)

    @property
    def redirect_uri(self) -> str:
        return f"{self.app_base_url.rstrip('/')}/auth/callback"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
