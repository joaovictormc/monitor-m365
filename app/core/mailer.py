"""Envio de e-mail dos alertas por SMTP (caixa da LAB, configurada no .env).

Não usa o Microsoft 365 do cliente: nenhuma permissão de envio é pedida ao Graph. A senha nunca vai para o
log; os cabeçalhos são montados por email.message, que recusa quebras de linha (evita injeção de cabeçalho).
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from pathlib import Path
from typing import Protocol

from app.core.config import Settings

logger = logging.getLogger(__name__)

SMTP_TIMEOUT_SECONDS = 30
SENDER_NAME = "Monitor M365 · LAB Tecnologia e Inovação"


class MailError(RuntimeError):
    """Falha ao enviar: mensagem curta, sem a senha nem dados do servidor além do host."""


@dataclass(frozen=True)
class Attachment:
    filename: str
    content: bytes
    maintype: str = "application"
    subtype: str = "octet-stream"


@dataclass(frozen=True)
class OutgoingMail:
    to: tuple[str, ...]
    subject: str
    text: str
    html: str
    attachments: tuple[Attachment, ...] = ()


class Mailer(Protocol):
    @property
    def configured(self) -> bool: ...

    def send(self, mail: OutgoingMail) -> None: ...


class SmtpMailer:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    @property
    def configured(self) -> bool:
        return self._settings.smtp_configured

    def send(self, mail: OutgoingMail) -> None:
        s = self._settings
        if not s.smtp_configured:
            raise MailError("SMTP não configurado (SMTP_HOST vazio)")
        if not mail.to:
            raise MailError("Nenhum destinatário")
        try:
            message = build_message(mail, s.smtp_from or "")
            with self._connect() as smtp:
                if s.smtp_username:
                    smtp.login(s.smtp_username, self._password())
                smtp.send_message(message)
        except (smtplib.SMTPException, OSError, ValueError) as exc:  # ValueError: cabeçalho ou senha inválidos
            logger.warning("Envio de alerta falhou via %s:%s: %s", s.smtp_host, s.smtp_port, type(exc).__name__)
            raise MailError(f"Falha no envio pelo SMTP {s.smtp_host}: {type(exc).__name__}: {str(exc)[:200]}") from exc

    def _connect(self) -> smtplib.SMTP:
        s = self._settings
        context = ssl.create_default_context()
        if s.smtp_security == "ssl":
            return smtplib.SMTP_SSL(s.smtp_host or "", s.smtp_port, timeout=SMTP_TIMEOUT_SECONDS, context=context)
        smtp = smtplib.SMTP(s.smtp_host or "", s.smtp_port, timeout=SMTP_TIMEOUT_SECONDS)
        if s.smtp_security == "starttls":
            try:
                smtp.starttls(context=context)
            except Exception:
                smtp.close()  # falha no TLS: não deixa a conexão aberta
                raise
        return smtp

    def _password(self) -> str:
        s = self._settings
        if s.smtp_password_file:
            return Path(s.smtp_password_file).read_text(encoding="utf-8").strip()
        return s.smtp_password.get_secret_value() if s.smtp_password else ""


def build_message(mail: OutgoingMail, sender: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = formataddr((SENDER_NAME, sender))
    message["To"] = ", ".join(mail.to)
    message["Subject"] = mail.subject
    message["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2] or None)
    message.set_content(mail.text)
    message.add_alternative(mail.html, subtype="html")
    for item in mail.attachments:
        message.add_attachment(item.content, maintype=item.maintype, subtype=item.subtype, filename=item.filename)
    return message
