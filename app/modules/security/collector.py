"""Coleta de segurança. Cada parte depende de uma permissão própria e é opcional: sem a permissão, a parte fica
marcada como "sem permissão" e o restante segue. Erro em uma parte não derruba as outras.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.db import Database
from app.core.graph_client import GraphAuthError, GraphGateway
from app.core.jobs import GraphFactory, TenantCollector, TenantRef
from app.core.security_graph import (
    ROLE_AUDIT_ENTRA,
    ROLE_AUDIT_EXCHANGE,
    ROLE_MAILBOX_SETTINGS,
    ROLE_POLICY_READ,
    ROLE_ROLE_MANAGEMENT,
    ROLE_SECURITY_EVENTS,
    ROLE_SERVICE_HEALTH,
    ROLE_SERVICE_MESSAGE,
    ControlProfile,
    SecureScorePoint,
    ServiceIssue,
    ServiceMessage,
)
from app.modules.audit.search import POLL_START_SECONDS, QUERY_TIMEOUT, AuditSearch, SearchResult
from app.modules.health.models import MailboxUsage
from app.modules.security.events import EXCHANGE_SEARCH, SIGN_IN_SEARCH, parse_exchange, parse_sign_in
from app.modules.security.models import ExchangeEvent, SecureScore, SecuritySnapshot, SignInEvent
from app.modules.security.rules import sync_security_alerts
from app.modules.usage.models import M365User

logger = logging.getLogger(__name__)

JOB_SECURITY = "security_collection"
FIRST_WINDOW = timedelta(days=30)  # eventos do Exchange e logins: volume alto, começa por 30 dias
RECENT_DAYS = 30  # comunicados e incidentes resolvidos mantidos na foto
MAX_SERVICE_ITEMS = 50
MAX_SCORE_ACTIONS = 10
PROPAGATION_HINT = ("se a permissão foi concedida há pouco, a Microsoft pode levar até 1 hora para liberá-la; "
                    "colete de novo mais tarde")

PART_PERMISSIONS = {
    "admins": ROLE_ROLE_MANAGEMENT, "defaults": ROLE_POLICY_READ, "forwarding": ROLE_MAILBOX_SETTINGS,
    "service_health": ROLE_SERVICE_HEALTH, "messages": ROLE_SERVICE_MESSAGE, "secure_score": ROLE_SECURITY_EVENTS,
    "exchange": ROLE_AUDIT_EXCHANGE, "signins": ROLE_AUDIT_ENTRA,
}
OK = "ok"


@dataclass
class SecurityFetch:
    parts: dict[str, str] = field(default_factory=dict)
    values: dict[str, Any] = field(default_factory=dict)
    scores: list[SecureScorePoint] = field(default_factory=list)
    searches: dict[str, SearchResult] = field(default_factory=dict)


class SecurityCollector(TenantCollector):
    JOB = JOB_SECURITY
    LABEL = "Coleta de segurança"

    def __init__(self, database: Database, graph_factory: GraphFactory, *, sleep: Any = asyncio.sleep,
                 poll_start: float = POLL_START_SECONDS, timeout: timedelta = QUERY_TIMEOUT,
                 first_window: timedelta = FIRST_WINDOW) -> None:
        super().__init__(database, graph_factory)
        self._search = AuditSearch(database, sleep=sleep, poll_start=poll_start, timeout=timeout,
                                   first_window=first_window)

    async def _run(self, tenant: TenantRef, job_run_id: int) -> dict[str, Any]:
        mailboxes, domains = await asyncio.to_thread(self._mailboxes_and_domains, tenant.id)
        fetched = SecurityFetch()
        async with self._graph.open(tenant.entra_tenant_id) as graph:
            roles = await asyncio.to_thread(graph.granted_app_roles)
            security = graph.security
            steps: list[tuple[str, Callable[[], Awaitable[Any]]]] = [
                ("admins", security.list_role_assignments),
                ("defaults", security.security_defaults_enabled),
                ("forwarding", lambda: self._forwarding(graph, mailboxes, domains)),
                ("service_health", lambda: self._service_health(graph)),
                ("messages", security.list_service_messages),
                ("secure_score", lambda: self._secure_score(graph)),
                ("exchange", lambda: self._search.run(graph, tenant, job_run_id, EXCHANGE_SEARCH)),
                ("signins", lambda: self._search.run(graph, tenant, job_run_id, SIGN_IN_SEARCH)),
            ]
            for part, step in steps:
                await self._step(fetched, roles, part, step)
        attempted = [v for v in fetched.parts.values() if not v.startswith("sem permissão")]
        if attempted and all(v.startswith("erro") for v in attempted):
            raise RuntimeError("Todas as partes da coleta de segurança falharam: "
                               + "; ".join(f"{k}: {v}" for k, v in fetched.parts.items()))
        return await asyncio.to_thread(self._persist, tenant.id, job_run_id, fetched)

    async def _step(self, fetched: SecurityFetch, roles: set[str], part: str,
                    step: Callable[[], Awaitable[Any]]) -> None:
        permission = PART_PERMISSIONS[part]
        if permission not in roles:
            fetched.parts[part] = f"sem permissão {permission}"
            return
        try:
            result = await step()
        except GraphAuthError as exc:
            # A permissão está no token, mas o serviço ainda recusa: logo após o consentimento,
            # a Microsoft leva alguns minutos para liberar o acesso nos serviços.
            logger.warning("Segurança/%s recusada com a permissão no token: %s", part, exc)
            fetched.parts[part] = f"erro: {str(exc)[:300]} ({PROPAGATION_HINT})"
            return
        except Exception as exc:  # parte isolada: registra e segue com as demais
            logger.warning("Segurança/%s falhou: %s", part, exc)
            fetched.parts[part] = f"erro: {str(exc)[:300]}"
            return
        fetched.parts[part] = OK
        if part == "secure_score":
            fetched.scores, fetched.values[part] = result
        elif isinstance(result, SearchResult):
            fetched.searches[part] = result
        else:
            fetched.values[part] = result

    # ---------- partes ----------

    @staticmethod
    async def _forwarding(graph: GraphGateway, mailboxes: list[str], domains: set[str]) -> list[dict]:
        found: list[dict] = []
        for upn in mailboxes:
            rules = await graph.security.list_inbox_rules(upn)
            for rule in rules or []:
                if not rule.targets:
                    continue
                external = [t for t in rule.targets if t.rsplit("@", 1)[-1] not in domains]
                found.append({"user": upn, "rule": rule.rule_name, "enabled": rule.enabled,
                              "targets": list(rule.targets), "external": external})
        return found

    @staticmethod
    async def _service_health(graph: GraphGateway) -> dict[str, list[dict]]:
        statuses = await graph.security.list_service_health()
        issues = await graph.security.list_service_issues()
        since = datetime.now(UTC) - timedelta(days=RECENT_DAYS)
        kept = sorted((i for i in issues if not i.is_resolved or (i.last_modified and i.last_modified >= since)),
                      key=lambda i: (i.is_resolved, -(i.last_modified or since).timestamp()))[:MAX_SERVICE_ITEMS]
        return {"health": [asdict(s) for s in statuses], "issues": [_issue(i) for i in kept]}

    @staticmethod
    async def _secure_score(graph: GraphGateway) -> tuple[list[SecureScorePoint], list[dict]]:
        scores = await graph.security.list_secure_scores()
        profiles = await graph.security.list_control_profiles()
        latest = max(scores, key=lambda s: s.created, default=None)
        return scores, _score_actions(latest, profiles)

    # ---------- banco ----------

    def _mailboxes_and_domains(self, tenant_id: int) -> tuple[list[str], set[str]]:
        """Caixas a verificar (último relatório de caixas; senão, os usuários) e domínios do próprio ambiente."""
        with self._db.session() as session:
            day = session.scalar(select(MailboxUsage.report_date).where(MailboxUsage.tenant_id == tenant_id)
                                 .order_by(MailboxUsage.report_date.desc()).limit(1))
            mailboxes = list(session.scalars(select(MailboxUsage.upn).where(
                MailboxUsage.tenant_id == tenant_id, MailboxUsage.report_date == day))) if day else []
            users = session.execute(select(M365User.upn, M365User.email).where(
                M365User.tenant_id == tenant_id, M365User.is_deleted.is_(False))).all()
        if not mailboxes:
            mailboxes = [u.upn for u in users]
        domains = {addr.rsplit("@", 1)[-1].lower() for u in users for addr in (u.upn, u.email) if addr and "@" in addr}
        domains |= {m.rsplit("@", 1)[-1].lower() for m in mailboxes if "@" in m}
        # Só e-mails de verdade: relatório com nomes ocultos traz hash no lugar do UPN
        return sorted({m.lower() for m in mailboxes if "@" in m}), domains

    def _persist(self, tenant_id: int, job_run_id: int, fetched: SecurityFetch) -> dict[str, Any]:
        now = datetime.now(UTC)
        values = fetched.values
        with self._db.session() as session:
            health = values.get("service_health") or {}
            session.add(SecuritySnapshot(
                tenant_id=tenant_id, job_run_id=job_run_id, collected_at=now, parts=fetched.parts,
                security_defaults=values.get("defaults"),
                admins=[asdict(a) for a in values["admins"]] if "admins" in values else None,
                forwarding=values.get("forwarding"),
                service_health=health.get("health") if health else None,
                service_issues=health.get("issues") if health else None,
                service_messages=_messages(values["messages"]) if "messages" in values else None,
                score_actions=values.get("secure_score"),
            ))
            _store_scores(session, tenant_id, fetched.scores)
            exchange = _store_exchange(session, tenant_id, job_run_id, fetched.searches.get("exchange"))
            sign_ins = _store_sign_ins(session, tenant_id, job_run_id, fetched.searches.get("signins"))
            session.flush()
            opened, resolved, open_total = sync_security_alerts(session, tenant_id, now)
            session.commit()
        return {"parts": fetched.parts, "exchange_events": exchange, "sign_ins": sign_ins,
                "record_limit_exceeded": [k for k, r in fetched.searches.items() if r.state.record_limit_exceeded],
                "alerts_open": open_total, "alerts_new": opened, "alerts_resolved": resolved}


def _issue(issue: ServiceIssue) -> dict:
    data = asdict(issue)
    data["start"] = issue.start.isoformat() if issue.start else None
    data["last_modified"] = issue.last_modified.isoformat() if issue.last_modified else None
    return data


def _messages(messages: list[ServiceMessage]) -> list[dict]:
    now = datetime.now(UTC)
    since = now - timedelta(days=RECENT_DAYS)
    kept = [m for m in messages if (m.last_modified and m.last_modified >= since)
            or (m.action_required_by and m.action_required_by >= now)]
    kept.sort(key=lambda m: m.last_modified or since, reverse=True)
    return [{"message_id": m.message_id, "title": m.title, "category": m.category, "severity": m.severity,
             "services": list(m.services), "is_major_change": m.is_major_change,
             "action_required_by": m.action_required_by.isoformat() if m.action_required_by else None,
             "last_modified": m.last_modified.isoformat() if m.last_modified else None}
            for m in kept[:MAX_SERVICE_ITEMS]]


def _score_actions(latest: SecureScorePoint | None, profiles: list[ControlProfile]) -> list[dict]:
    """Ações do Secure Score que mais somam pontos e ainda não foram concluídas."""
    if latest is None:
        return []
    pending = []
    for profile in profiles:
        if profile.deprecated or profile.max_score <= 0:
            continue
        achieved = latest.control_scores.get(profile.control_name, 0.0)
        gap = round(profile.max_score - achieved, 2)
        if gap > 0:
            pending.append({"title": profile.title, "gap": gap, "max_score": profile.max_score,
                            "achieved": achieved, "user_impact": profile.user_impact,
                            "implementation_cost": profile.implementation_cost, "service": profile.service,
                            "action_url": profile.action_url if (profile.action_url or "").startswith("https://")
                            else None, "rank": profile.rank})
    pending.sort(key=lambda p: (-p["gap"], p["rank"] or 9999))
    return pending[:MAX_SCORE_ACTIONS]


def _store_scores(session: Session, tenant_id: int, scores: list[SecureScorePoint]) -> None:
    by_day = {}
    for point in sorted(scores, key=lambda s: s.created):
        by_day[point.created.date()] = point
    if not by_day:
        return
    session.execute(delete(SecureScore).where(SecureScore.tenant_id == tenant_id,
                                              SecureScore.score_date.in_(list(by_day))))
    session.add_all(SecureScore(tenant_id=tenant_id, score_date=day, current=p.current, maximum=p.maximum,
                                average_all=p.average_all) for day, p in by_day.items())


def _existing(session: Session, model: Any, tenant_id: int, ids: list[str]) -> set[str]:
    found: set[str] = set()
    unique = sorted(set(ids))
    for i in range(0, len(unique), 500):
        found.update(session.scalars(select(model.record_id).where(
            model.tenant_id == tenant_id, model.record_id.in_(unique[i:i + 500]))))
    return found


def _store_exchange(session: Session, tenant_id: int, job_run_id: int, found: SearchResult | None) -> int:
    if found is None:
        return 0
    existing = _existing(session, ExchangeEvent, tenant_id, [r.record_id for r in found.records])
    stored = 0
    for record in found.records:
        parsed = parse_exchange(record)
        if parsed is None or parsed.record_id in existing:
            continue
        session.add(ExchangeEvent(tenant_id=tenant_id, job_run_id=job_run_id, **asdict(parsed)))
        existing.add(parsed.record_id)
        stored += 1
    AuditSearch.mark_succeeded(session, found, stored)
    return stored


def _store_sign_ins(session: Session, tenant_id: int, job_run_id: int, found: SearchResult | None) -> int:
    if found is None:
        return 0
    existing = _existing(session, SignInEvent, tenant_id, [r.record_id for r in found.records])
    stored = 0
    for record in found.records:
        parsed = parse_sign_in(record)
        if parsed is None or parsed.record_id in existing:
            continue
        session.add(SignInEvent(tenant_id=tenant_id, job_run_id=job_run_id, **asdict(parsed)))
        existing.add(parsed.record_id)
        stored += 1
    AuditSearch.mark_succeeded(session, found, stored)
    return stored

