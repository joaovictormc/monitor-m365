"""Envio dos alertas por e-mail: críticos no dia em que abrem e resumo semanal de todos os abertos.

Cada envio (ou tentativa) fica em job_runs (job "alerts_email"). Sem SMTP, sem destinatários ou com os
alertas desligados no cliente, o envio é registrado como "skipped" e os alertas continuam no painel.
"""

from __future__ import annotations

import asyncio
import html
import logging
from dataclasses import dataclass
from datetime import datetime
from collections.abc import Callable
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import select

from app.core.ai_advisor import AiAdvisor, AiError, AlertInput, Overview
from app.core.config import Settings
from app.core.db import Database, utcnow
from app.core.exports import Report
from app.core.mailer import Attachment, Mailer, MailError, OutgoingMail
from app.core.models import JobRun, Tenant
from app.core.pseudonym import Pseudonymizer
from app.modules.advisor import service as advisor_service
from app.modules.advisor.models import KIND_DIGEST as AI_KIND_DIGEST
from app.modules.health.models import HealthAlert
from app.modules.health.rules import CRITICAL, SEVERITY_LABELS, open_alerts
from app.modules.usage import service as usage

logger = logging.getLogger(__name__)

JOB_ALERTS_EMAIL = "alerts_email"
XLSX_SUBTYPE = "vnd.openxmlformats-officedocument.spreadsheetml.sheet"
KIND_DIGEST, KIND_CRITICAL = "resumo", "critico"
SEVERITY_COLORS = {"critical": ("#c8102e", "#fce9eb"), "warning": ("#9a5800", "#fdf1dc"),
                   "info": ("#24527a", "#e7eff7")}


@dataclass(frozen=True)
class SendOutcome:
    status: str  # success | skipped | error
    message: str
    recipients: int = 0
    alerts: int = 0


@dataclass(frozen=True)
class _AlertView:
    severity: str
    title: str
    detail: str
    since: datetime


def recipients(tenant: Tenant) -> tuple[str, ...]:
    emails = [*(tenant.alert_emails_lab or []), *(tenant.alert_emails_client or [])]
    return tuple(dict.fromkeys(e.strip().lower() for e in emails if e and e.strip()))


@dataclass(frozen=True)
class _AiDigest:
    """O que a IA precisa para o parecer semanal e como refazer o e-mail com o resultado."""

    alerts: list[AlertInput]
    mask: Pseudonymizer
    rebuild: Callable[[Overview], OutgoingMail]


class AlertNotifier:
    def __init__(self, settings: Settings, database: Database, mailer: Mailer,
                 advisor: AiAdvisor | None = None) -> None:
        self._settings = settings
        self._db = database
        self._mailer = mailer
        self._advisor = advisor

    async def send_new_critical(self, tenant_id: int) -> SendOutcome:
        """Críticos ainda não avisados. Marcados como avisados só depois do envio bem-sucedido."""
        return await self._send(tenant_id, KIND_CRITICAL, trigger="scheduled", triggered_by=None)

    async def send_digest(self, tenant_id: int, *, trigger: str = "scheduled",
                          triggered_by: str | None = None) -> SendOutcome:
        return await self._send(tenant_id, KIND_DIGEST, trigger=trigger, triggered_by=triggered_by)

    async def digest_all(self) -> list[SendOutcome]:
        """Um cliente com erro não impede o resumo dos outros."""
        tenant_ids = await asyncio.to_thread(self._active_tenant_ids)
        outcomes = []
        for tid in tenant_ids:
            try:
                outcomes.append(await self.send_digest(tid))
            except Exception:  # noqa: BLE001 - registra e segue para o próximo cliente
                logger.exception("Resumo de alertas falhou para o cliente %s", tid)
                outcomes.append(SendOutcome("error", "Falha inesperada ao montar o resumo"))
        return outcomes

    # ---------- interno ----------

    async def _send(self, tenant_id: int, kind: str, *, trigger: str, triggered_by: str | None) -> SendOutcome:
        prepared = await asyncio.to_thread(self._prepare, tenant_id, kind)
        if isinstance(prepared, SendOutcome):
            if prepared.status != "nothing" and not (
                    prepared.status == "skipped" and trigger == "scheduled"
                    and await asyncio.to_thread(self._same_as_last, tenant_id, prepared)):
                await asyncio.to_thread(self._record, tenant_id, kind, trigger, triggered_by, prepared)
            return prepared
        mail, alert_ids, ai_digest = prepared
        if ai_digest is not None:
            mail = await self._with_ai_overview(tenant_id, mail, ai_digest)
        try:
            await asyncio.to_thread(self._mailer.send, mail)
        except (MailError, ValueError) as exc:
            outcome = SendOutcome("error", str(exc)[:500], len(mail.to), len(alert_ids))
        else:
            outcome = SendOutcome("success", "Enviado", len(mail.to), len(alert_ids))
            if kind == KIND_CRITICAL:
                await asyncio.to_thread(self._mark_notified, alert_ids)
        await asyncio.to_thread(self._record, tenant_id, kind, trigger, triggered_by, outcome)
        return outcome

    async def _with_ai_overview(self, tenant_id: int, mail: OutgoingMail, digest: _AiDigest) -> OutgoingMail:
        """Parecer da IA no resumo. Qualquer falha dela deixa o resumo sair como sempre, sem o parecer."""
        assert self._advisor is not None
        try:
            overview, result = await self._advisor.weekly_overview(digest.alerts, digest.mask)
        except AiError as exc:
            logger.warning("Parecer da IA não gerado para o cliente %s: %s", tenant_id, exc)
            return mail
        except Exception:  # noqa: BLE001 - o resumo não pode deixar de sair por causa da IA
            logger.exception("Parecer da IA falhou para o cliente %s", tenant_id)
            return mail
        await asyncio.to_thread(self._record_ai, tenant_id, overview, result)
        return digest.rebuild(overview)

    def _record_ai(self, tenant_id: int, overview: Overview, result: Any) -> None:
        with self._db.session() as db:
            advisor_service.record(db, tenant_id, AI_KIND_DIGEST,
                                   {"overview": overview.overview, "priorities": list(overview.priorities)},
                                   result, "sistema")
            db.commit()

    def _prepare(self, tenant_id: int, kind: str) -> SendOutcome | tuple[OutgoingMail, list[int], _AiDigest | None]:
        with self._db.session() as db:
            tenant = db.get(Tenant, tenant_id)
            if tenant is None or not tenant.is_active:
                return SendOutcome("nothing", "Cliente inexistente ou inativo")
            alerts = open_alerts(db, tenant_id)
            if kind == KIND_CRITICAL:
                alerts = [a for a in alerts if a.severity == CRITICAL and a.notified_at is None]
                if not alerts:
                    return SendOutcome("nothing", "Nenhum alerta crítico novo")
            to = recipients(tenant)
            if not tenant.alerts_enabled:
                return SendOutcome("skipped", "Alertas por e-mail desligados em Configurações", 0, len(alerts))
            if not to:
                return SendOutcome("skipped", "Nenhum destinatário em Configurações", 0, len(alerts))
            if not self._mailer.configured:
                return SendOutcome("skipped", "SMTP não configurado no servidor (SMTP_HOST)", len(to), len(alerts))
            views = [_AlertView(a.severity, a.title, a.detail or "", a.first_seen_at) for a in alerts]
            attachments = (users_attachment(db, tenant, self._settings.timezone),) if kind == KIND_DIGEST else ()
            files = tuple(a for a in attachments if a is not None)

            def build(ai: Overview | None = None) -> OutgoingMail:
                return compose(tenant.name, views, kind, to, self._settings.app_base_url, self._settings.timezone,
                               files, ai)

            ai_digest = None
            if kind == KIND_DIGEST and alerts and self._advisor is not None and self._advisor.digest_enabled:
                ai_digest = _AiDigest([advisor_service.alert_input(a) for a in alerts],
                                      advisor_service.pseudonymizer(db, tenant), build)
            return build(), [a.id for a in alerts], ai_digest

    def _same_as_last(self, tenant_id: int, outcome: SendOutcome) -> bool:
        """Envio automático pulado pelo mesmo motivo do anterior: não gera outro registro igual."""
        with self._db.session() as db:
            last = db.scalars(select(JobRun).where(JobRun.tenant_id == tenant_id, JobRun.job == JOB_ALERTS_EMAIL)
                              .order_by(JobRun.id.desc()).limit(1)).first()
            return bool(last and last.status == outcome.status
                        and (last.details or {}).get("mensagem") == outcome.message)

    def _mark_notified(self, alert_ids: list[int]) -> None:
        with self._db.session() as db:
            for alert in db.scalars(select(HealthAlert).where(HealthAlert.id.in_(alert_ids))):
                alert.notified_at = utcnow()
            db.commit()

    def _record(self, tenant_id: int, kind: str, trigger: str, triggered_by: str | None,
                outcome: SendOutcome) -> None:
        details: dict[str, Any] = {"tipo": kind, "destinatarios": outcome.recipients, "alertas": outcome.alerts,
                                   "mensagem": outcome.message}
        with self._db.session() as db:
            db.add(JobRun(tenant_id=tenant_id, job=JOB_ALERTS_EMAIL, trigger=trigger, triggered_by=triggered_by,
                          status=outcome.status, error=outcome.message if outcome.status == "error" else None,
                          details=details, finished_at=utcnow()))
            db.commit()

    def _active_tenant_ids(self) -> list[int]:
        with self._db.session() as db:
            return list(db.scalars(select(Tenant.id).where(Tenant.is_active.is_(True)).order_by(Tenant.id)))


# ---------- composição ----------

def users_attachment(db: Any, tenant: Tenant, timezone: str) -> Attachment | None:
    """Planilha de Usuários (a mesma da tela, sem filtros) para o resumo semanal. None sem dados de uso."""
    rows, report_date = usage.user_rows(db, tenant.id, tenant.inactive_days)
    if not rows:
        return None
    rows = usage.filter_and_sort(rows, sort="name")
    report = Report("Usuários", tenant.name,
                    [("Data de referência", report_date.strftime("%d/%m/%Y") if report_date else "")],
                    "resumo semanal")
    today = datetime.now(ZoneInfo(timezone))
    return Attachment(f"usuarios-{today:%Y%m%d}.xlsx", usage.export_xlsx(rows, report), "application", XLSX_SUBTYPE)


def compose(tenant_name: str, alerts: list[_AlertView], kind: str, to: tuple[str, ...], base_url: str,
            timezone: str, attachments: tuple[Attachment, ...] = (), ai: Overview | None = None) -> OutgoingMail:
    zone = ZoneInfo(timezone)
    link = f"{base_url.rstrip('/')}/health"
    name = " ".join(tenant_name.split())  # sem quebras de linha no assunto
    if kind == KIND_CRITICAL:
        subject = f"[Crítico] {name}: {' '.join(alerts[0].title.split())}" if len(alerts) == 1 else \
            f"[Crítico] {name}: {len(alerts)} alertas críticos"
        heading = "Alerta crítico no Microsoft 365"
    else:
        subject = f"Resumo semanal do Microsoft 365: {name}"
        heading = "Resumo semanal do Microsoft 365"

    def since(a: _AlertView) -> str:
        moment = a.since if a.since.tzinfo else a.since.replace(tzinfo=ZoneInfo("UTC"))
        return moment.astimezone(zone).strftime("%d/%m/%Y")

    if alerts:
        lines = [f"- [{SEVERITY_LABELS[a.severity]}] {a.title}\n  {a.detail} (desde {since(a)})" for a in alerts]
        body_text = "\n".join(lines)
    else:
        body_text = "Nenhum alerta aberto. O ambiente está em ordem."
    note = "Em anexo: planilha de uso dos usuários (a mesma da tela Usuários)." if attachments else ""
    note_text = f"\n\n{note}" if note else ""
    ai_text = ""
    if ai is not None:
        items = "\n".join(f"{i}. {p}" for i, p in enumerate(ai.priorities, 1))
        ai_text = (f"\n\nParecer da IA (sugestão: confira antes de agir)\n{ai.overview}"
                   f"{chr(10) + items if items else ''}")
    text = f"{heading}\n{name}\n\n{body_text}{ai_text}{note_text}\n\nVeja no painel: {link}\n\nLAB Tecnologia e Inovação · Monitor M365\n"

    e = html.escape
    note_html = f'<tr><td style="padding:8px 20px 0;color:#3f3f3f">{e(note)}</td></tr>' if note else ""
    ai_html = ""
    if ai is not None:
        items_html = "".join(f'<li style="margin:4px 0">{e(p)}</li>' for p in ai.priorities)
        ai_html = (
            '<tr><td style="padding:12px 20px 4px"><div style="border-left:3px solid #e8263d;background:#f4f4f3;'
            'padding:12px 14px"><div style="font-size:12px;font-weight:700;letter-spacing:.04em;color:#6b6b6b">'
            'PARECER DA IA</div>'
            f'<p style="margin:6px 0;color:#212121">{e(ai.overview)}</p>'
            f'{"<ol style=margin:6px 0;padding-left:20px;color:#212121>" + items_html + "</ol>" if items_html else ""}'
            '<div style="font-size:12px;color:#6b6b6b">Sugestão gerada por IA: confira antes de agir.</div>'
            '</div></td></tr>')
    rows = "".join(
        f'<tr><td style="padding:10px 12px;border-bottom:1px solid #e3e3e1;vertical-align:top;white-space:nowrap">'
        f'<span style="display:inline-block;padding:2px 8px;border-radius:3px;font-size:12px;font-weight:700;'
        f'color:{SEVERITY_COLORS[a.severity][0]};background:{SEVERITY_COLORS[a.severity][1]}">'
        f'{e(SEVERITY_LABELS[a.severity])}</span></td>'
        f'<td style="padding:10px 12px;border-bottom:1px solid #e3e3e1"><strong style="color:#070707">{e(a.title)}</strong>'
        f'<br><span style="color:#3f3f3f">{e(a.detail)}</span>'
        f'<br><span style="color:#6b6b6b;font-size:12px">desde {since(a)}</span></td></tr>'
        for a in alerts
    ) or ('<tr><td style="padding:12px;color:#166b40">Nenhum alerta aberto. O ambiente está em ordem.</td></tr>')
    body_html = f"""<!DOCTYPE html><html lang="pt-BR"><body style="margin:0;background:#f4f4f3;font-family:Montserrat,Segoe UI,Arial,sans-serif;font-size:14px;color:#212121">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f3;padding:24px 0"><tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;background:#fefefe;border:1px solid #e3e3e1">
<tr><td style="background:#070707;padding:16px 20px;color:#fefefe;font-weight:700;letter-spacing:.02em">
LAB <span style="color:#e8263d">·</span> Monitor M365</td></tr>
<tr><td style="height:3px;background:#e8263d"></td></tr>
<tr><td style="padding:20px 20px 8px"><div style="font-size:20px;font-weight:700;color:#070707">{e(heading)}</div>
<div style="color:#6b6b6b;margin-top:4px">{e(name)}</div></td></tr>
<tr><td style="padding:8px 20px 4px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{rows}</table></td></tr>
{ai_html}{note_html}
<tr><td style="padding:16px 20px 24px"><a href="{e(link)}" style="display:inline-block;background:#070707;color:#fefefe;text-decoration:none;font-weight:700;padding:10px 16px">Abrir o painel</a></td></tr>
<tr><td style="padding:12px 20px;border-top:1px solid #e3e3e1;color:#6b6b6b;font-size:12px">LAB Tecnologia e Inovação · os relatórios da Microsoft chegam com 1 a 2 dias de atraso.</td></tr>
</table></td></tr></table></body></html>"""
    return OutgoingMail(to=to, subject=subject, text=text, html=body_html, attachments=attachments)
