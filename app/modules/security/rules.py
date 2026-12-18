"""Alertas de segurança (categoria "seguranca"), no mesmo quadro de alertas da saúde e nos mesmos e-mails."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.plain import friendly_service, original_text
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


def _br_date(iso: str) -> str:
    y, m, d = iso[:10].split("-")
    return f"{d}/{m}/{y}"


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
                               "Proteção extra de login está desligada",
                               "Hoje basta a senha para entrar nas contas, sem uma segunda confirmação (como um "
                               "código no celular). Se a senha vazar, qualquer pessoa consegue entrar. Peça à LAB "
                               "para ligar a proteção \"padrões de segurança\" (é gratuita)."))
    if snapshot.admins is not None:
        count = len({a.get("principal_id") for a in global_admins(snapshot)})
        if 0 < count < MIN_GLOBAL_ADMINS or count > MAX_GLOBAL_ADMINS:
            specs.append(AlertSpec(alert_key("seg-admins", "global"), CATEGORY, WARNING,
                                   f"{count} pessoa{'s' if count != 1 else ''} com controle total do Microsoft 365",
                                   f"O ideal é ter de {MIN_GLOBAL_ADMINS} a {MAX_GLOBAL_ADMINS}. Com menos, se essa "
                                   "conta for perdida ninguém consegue administrar; com mais, aumenta o risco de "
                                   "uma conta com poder total ser invadida. Peça à LAB para revisar a lista."))
    for rule in snapshot.forwarding or []:
        if rule.get("enabled") and rule.get("external"):
            specs.append(AlertSpec(alert_key("seg-fwd", f"{rule['user']}|{rule['rule']}"), CATEGORY, CRITICAL,
                                   f"E-mails de {rule['user']} estão sendo copiados para fora da empresa",
                                   f"Uma regra da caixa (\"{rule['rule']}\") envia cópia dos e-mails para "
                                   f"{', '.join(rule['external'])}. Se a pessoa não criou essa regra, a conta pode "
                                   "ter sido invadida. Confirme com ela; se não reconhecer, avise a LAB na hora."))
    for issue in snapshot.service_issues or []:
        if not issue.get("is_resolved"):
            specs.append(AlertSpec(alert_key("seg-issue", issue["issue_id"]), CATEGORY, INFO,
                                   f"A Microsoft está com um problema em: {friendly_service(issue['service'])}",
                                   " ".join(filter(None, (
                                       "É uma instabilidade do lado da Microsoft, não da sua empresa; em geral ela "
                                       "mesma resolve. Se algo estiver lento ou fora do ar, aguarde.",
                                       original_text(issue.get("title")), original_text(issue.get("impact")))))))
    limit = now + timedelta(days=ACTION_REQUIRED_DAYS)
    for message in snapshot.service_messages or []:
        due = message.get("action_required_by")
        if due and now.isoformat() <= due <= limit.isoformat():
            specs.append(AlertSpec(alert_key("seg-msg", message["message_id"]), CATEGORY, INFO,
                                   f"A Microsoft pede uma providência até {_br_date(due)}",
                                   "Há um aviso da Microsoft que exige uma ação da empresa até essa data; se for "
                                   "ignorado, algum recurso pode parar de funcionar. Peça à LAB para avaliar. "
                                   + original_text(message.get("title"))))
    return specs


def event_alerts(db: Session, tenant_id: int, now: datetime) -> list[AlertSpec]:
    since = now - timedelta(days=RECENT_DAYS)
    specs: list[AlertSpec] = []
    grants = db.scalars(select(ExchangeEvent).where(
        ExchangeEvent.tenant_id == tenant_id, ExchangeEvent.occurred_at >= since,
        ExchangeEvent.operation.in_(PERMISSION_OPERATIONS)))
    for event in grants:
        specs.append(AlertSpec(alert_key("seg-perm", event.record_id), CATEGORY, WARNING,
                               f"Alguém ganhou acesso à caixa de e-mail de outra pessoa (feito por {event.user_upn or '?'})",
                               f"Detalhes: {event.target or 'não informado'}, em {event.occurred_at:%d/%m/%Y} às "
                               f"{event.occurred_at:%H:%M} (horário UTC). Confirme se essa liberação foi "
                               "combinada; se não foi, avise a LAB."))
    deletes = db.execute(select(ExchangeEvent.user_upn, func.date(ExchangeEvent.occurred_at),
                                func.sum(ExchangeEvent.item_count))
                         .where(ExchangeEvent.tenant_id == tenant_id, ExchangeEvent.occurred_at >= since,
                                ExchangeEvent.operation.in_(DELETE_OPERATIONS))
                         .group_by(ExchangeEvent.user_upn, func.date(ExchangeEvent.occurred_at)))
    for upn, day, total in deletes:
        if (total or 0) >= DELETED_ITEMS_PER_DAY:
            specs.append(AlertSpec(alert_key("seg-del", f"{upn}|{day}"), CATEGORY, WARNING,
                                   f"Muitos e-mails apagados de uma vez: {upn or '?'}",
                                   f"{total} e-mails foram apagados definitivamente em {day}. Pode ser uma limpeza "
                                   "normal, mas também sinal de invasão. Confirme com a pessoa."))
    failures: Counter[tuple[str, str]] = Counter()
    for upn, occurred in db.execute(select(SignInEvent.user_upn, SignInEvent.occurred_at).where(
            SignInEvent.tenant_id == tenant_id, SignInEvent.occurred_at >= since, SignInEvent.success.is_(False))):
        failures[(upn or "?", f"{occurred:%Y-%m-%d}")] += 1
    for (upn, day), total in sorted(failures.items()):
        if total >= FAILED_SIGN_INS_PER_DAY:
            specs.append(AlertSpec(alert_key("seg-fail", f"{upn}|{day}"), CATEGORY, WARNING,
                                   f"Muitas tentativas erradas de entrar na conta: {upn}",
                                   f"Foram {total} tentativas de login que não deram certo em {day}. Pode ser só "
                                   "senha esquecida, mas também alguém tentando adivinhar a senha. Confirme com a "
                                   "pessoa; se ela não tentou entrar, avise a LAB."))
    return specs


def sync_security_alerts(db: Session, tenant_id: int, now: datetime) -> tuple[int, int, int]:
    specs = [*snapshot_alerts(latest_snapshot(db, tenant_id), now), *event_alerts(db, tenant_id, now)]
    result = sync_alerts(db, tenant_id, specs, now, categories=SECURITY_CATEGORIES)
    return result.opened, result.resolved, result.open_total
