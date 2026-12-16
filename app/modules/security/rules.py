"""Alertas de segurança (categoria "seguranca"), no mesmo quadro de alertas da saúde e nos mesmos e-mails."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security_graph import GLOBAL_ADMIN_TEMPLATE_ID
from app.modules.health.rules import CRITICAL, INFO, WARNING, AlertSpec, alert_key, sync_alerts
from app.modules.security.events import DELETE_OPERATIONS, PERMISSION_OPERATIONS
from app.modules.security.models import ExchangeEvent, SecuritySnapshot, SignInEvent

CATEGORY = "seguranca"
SECURITY_CATEGORIES = frozenset({CATEGORY})
MIN_GLOBAL_ADMINS = 2
MAX_GLOBAL_ADMINS = 4
RECENT_DAYS = 7
FAILED_SIGN_INS_PER_DAY = 10
DELETED_ITEMS_PER_DAY = 200
ACTION_REQUIRED_DAYS = 30


def latest_snapshot(db: Session, tenant_id: int) -> SecuritySnapshot | None:
    return db.scalars(select(SecuritySnapshot).where(SecuritySnapshot.tenant_id == tenant_id)
                      .order_by(SecuritySnapshot.collected_at.desc(), SecuritySnapshot.id.desc()).limit(1)).first()


def global_admins(snapshot: SecuritySnapshot) -> list[dict]:
    return [a for a in snapshot.admins or [] if a.get("role_id") == GLOBAL_ADMIN_TEMPLATE_ID]


def snapshot_alerts(snapshot: SecuritySnapshot | None, now: datetime) -> list[AlertSpec]:
    if snapshot is None:
        return []
    specs: list[AlertSpec] = []
    if snapshot.security_defaults is False:
        specs.append(AlertSpec(alert_key("seg-defaults", "off"), CATEGORY, CRITICAL,
                               "Padrões de segurança desligados",
                               "O MFA não é exigido pelo ambiente. Sem Entra ID P1, os padrões de segurança são a "
                               "principal proteção: ligue em Entra > Propriedades > Gerenciar padrões de segurança."))
    if snapshot.admins is not None:
        count = len({a.get("principal_id") for a in global_admins(snapshot)})
        if 0 < count < MIN_GLOBAL_ADMINS or count > MAX_GLOBAL_ADMINS:
            specs.append(AlertSpec(alert_key("seg-admins", "global"), CATEGORY, WARNING,
                                   f"{count} administrador(es) global(is)",
                                   f"O recomendado é de {MIN_GLOBAL_ADMINS} a {MAX_GLOBAL_ADMINS}: menos deixa o "
                                   "ambiente sem acesso de reserva; mais aumenta o risco de invasão."))
    for rule in snapshot.forwarding or []:
        if rule.get("enabled") and rule.get("external"):
            specs.append(AlertSpec(alert_key("seg-fwd", f"{rule['user']}|{rule['rule']}"), CATEGORY, CRITICAL,
                                   f"Encaminhamento para fora: {rule['user']}",
                                   f"A regra \"{rule['rule']}\" envia e-mails para {', '.join(rule['external'])}. "
                                   "Confirme com o usuário; é o sinal mais comum de conta invadida."))
    for issue in snapshot.service_issues or []:
        if not issue.get("is_resolved"):
            specs.append(AlertSpec(alert_key("seg-issue", issue["issue_id"]), CATEGORY, INFO,
                                   f"Problema na Microsoft ({issue['service']}): {issue['title']}",
                                   issue.get("impact") or "Acompanhe em Segurança > Saúde dos serviços."))
    limit = now + timedelta(days=ACTION_REQUIRED_DAYS)
    for message in snapshot.service_messages or []:
        due = message.get("action_required_by")
        if due and now.isoformat() <= due <= limit.isoformat():
            specs.append(AlertSpec(alert_key("seg-msg", message["message_id"]), CATEGORY, INFO,
                                   f"Ação exigida pela Microsoft até {due[:10]}", message["title"]))
    return specs


def event_alerts(db: Session, tenant_id: int, now: datetime) -> list[AlertSpec]:
    since = now - timedelta(days=RECENT_DAYS)
    specs: list[AlertSpec] = []
    grants = db.scalars(select(ExchangeEvent).where(
        ExchangeEvent.tenant_id == tenant_id, ExchangeEvent.occurred_at >= since,
        ExchangeEvent.operation.in_(PERMISSION_OPERATIONS)))
    for event in grants:
        specs.append(AlertSpec(alert_key("seg-perm", event.record_id), CATEGORY, WARNING,
                               f"Acesso a caixa de e-mail concedido por {event.user_upn or '?'}",
                               f"{event.target or ''} em {event.occurred_at:%d/%m/%Y %H:%M} (UTC)."))
    deletes = db.execute(select(ExchangeEvent.user_upn, func.date(ExchangeEvent.occurred_at),
                                func.sum(ExchangeEvent.item_count))
                         .where(ExchangeEvent.tenant_id == tenant_id, ExchangeEvent.occurred_at >= since,
                                ExchangeEvent.operation.in_(DELETE_OPERATIONS))
                         .group_by(ExchangeEvent.user_upn, func.date(ExchangeEvent.occurred_at)))
    for upn, day, total in deletes:
        if (total or 0) >= DELETED_ITEMS_PER_DAY:
            specs.append(AlertSpec(alert_key("seg-del", f"{upn}|{day}"), CATEGORY, WARNING,
                                   f"Exclusão em massa de e-mails: {upn or '?'}",
                                   f"{total} itens excluídos definitivamente em {day}."))
    failures: Counter[tuple[str, str]] = Counter()
    for upn, occurred in db.execute(select(SignInEvent.user_upn, SignInEvent.occurred_at).where(
            SignInEvent.tenant_id == tenant_id, SignInEvent.occurred_at >= since, SignInEvent.success.is_(False))):
        failures[(upn or "?", f"{occurred:%Y-%m-%d}")] += 1
    for (upn, day), total in sorted(failures.items()):
        if total >= FAILED_SIGN_INS_PER_DAY:
            specs.append(AlertSpec(alert_key("seg-fail", f"{upn}|{day}"), CATEGORY, WARNING,
                                   f"Muitas falhas de login: {upn}",
                                   f"{total} tentativas com falha em {day}. Pode ser senha esquecida ou tentativa "
                                   "de invasão."))
    return specs


def sync_security_alerts(db: Session, tenant_id: int, now: datetime) -> tuple[int, int, int]:
    specs = [*snapshot_alerts(latest_snapshot(db, tenant_id), now), *event_alerts(db, tenant_id, now)]
    result = sync_alerts(db, tenant_id, specs, now, categories=SECURITY_CATEGORIES)
    return result.opened, result.resolved, result.open_total
