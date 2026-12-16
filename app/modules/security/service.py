"""Consultas da tela Segurança. Toda função recebe tenant_id explícito e filtra por ele."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import jobs
from app.core.models import JobRun
from app.modules.security.collector import JOB_SECURITY, PART_PERMISSIONS
from app.modules.security.events import OPERATION_LABELS, forwarding_targets
from app.modules.security.models import ExchangeEvent, SecureScore, SecuritySnapshot, SignInEvent
from app.modules.security.rules import (
    MAX_GLOBAL_ADMINS,
    MIN_GLOBAL_ADMINS,
    global_admins,
    latest_snapshot,
)

EVENT_DAYS = 30
MAX_EXCHANGE_ROWS = 100
MAX_FAILURE_ROWS = 50
SCORE_POINTS = 90
PART_LABELS = {
    "admins": "Administradores", "defaults": "Padrões de segurança", "forwarding": "Encaminhamento de e-mail",
    "service_health": "Saúde dos serviços", "messages": "Comunicados da Microsoft", "secure_score": "Secure Score",
    "exchange": "Eventos do Exchange", "signins": "Logins",
}
SERVICE_STATUS_LABELS = {
    "serviceOperational": "normal", "investigating": "em investigação", "restoringService": "restaurando",
    "verifyingService": "em verificação", "serviceRestored": "restaurado", "serviceDegradation": "degradado",
    "serviceInterruption": "fora do ar", "extendedRecovery": "recuperação prolongada", "resolved": "resolvido",
    "postIncidentReviewPublished": "resolvido (relatório publicado)", "falsePositive": "alarme falso",
    "investigationSuspended": "investigação suspensa", "mitigated": "contornado", "confirmed": "confirmado",
    "reported": "reportado", "mitigatedExternal": "contornado", "resolvedExternal": "resolvido",
}
IMPACT_LABELS = {"low": "Baixo", "moderate": "Moderado", "high": "Alto"}
HEALTHY_STATUSES = frozenset({"serviceOperational", "serviceRestored", "resolved", "postIncidentReviewPublished",
                              "falsePositive", "mitigated", "mitigatedExternal", "resolvedExternal"})


@dataclass(frozen=True)
class PartStatus:
    key: str
    label: str
    status: str
    permission: str

    @property
    def ok(self) -> bool:
        return self.status == "ok"


@dataclass(frozen=True)
class AdminRow:
    name: str
    upn: str | None
    kind: str
    roles: list[str]
    is_global: bool


@dataclass(frozen=True)
class SignInSummary:
    upn: str
    successes: int
    failures: int
    last_success: datetime | None
    ips: int


@dataclass(frozen=True)
class ScoreView:
    current: float
    maximum: float
    average_all: float | None
    history: list[SecureScore]

    @property
    def ratio(self) -> float:
        return self.current / self.maximum if self.maximum else 0.0


@dataclass
class SecurityPage:
    snapshot: SecuritySnapshot | None
    parts: list[PartStatus]
    admins: list[AdminRow] = field(default_factory=list)
    global_admins: int | None = None
    forwarding: list[dict] = field(default_factory=list)
    services_down: list[dict] = field(default_factory=list)
    issues: list[dict] = field(default_factory=list)
    messages: list[dict] = field(default_factory=list)
    score: ScoreView | None = None
    score_actions: list[dict] = field(default_factory=list)
    exchange: list[ExchangeEvent] = field(default_factory=list)
    sign_ins: list[SignInSummary] = field(default_factory=list)
    failures: list[SignInEvent] = field(default_factory=list)
    last_job: JobRun | None = None

    @property
    def external_forwarding(self) -> list[dict]:
        return [f for f in self.forwarding if f.get("external")]


def parts(snapshot: SecuritySnapshot | None) -> list[PartStatus]:
    stored = snapshot.parts if snapshot else {}
    return [PartStatus(key, PART_LABELS[key], stored.get(key, "sem coleta"), permission)
            for key, permission in PART_PERMISSIONS.items()]


def admin_rows(snapshot: SecuritySnapshot) -> list[AdminRow]:
    grouped: dict[str, dict] = {}
    global_ids = {a.get("principal_id") for a in global_admins(snapshot)}
    for item in snapshot.admins or []:
        row = grouped.setdefault(item["principal_id"], {"name": item["principal_name"], "upn": item.get("principal_upn"),
                                                        "kind": item.get("principal_type", ""), "roles": set()})
        row["roles"].add(item["role_name"])
    rows = [AdminRow(r["name"], r["upn"], r["kind"], sorted(r["roles"]), pid in global_ids)
            for pid, r in grouped.items()]
    return sorted(rows, key=lambda r: (not r.is_global, r.name.lower()))


def score_view(db: Session, tenant_id: int) -> ScoreView | None:
    history = list(db.scalars(select(SecureScore).where(SecureScore.tenant_id == tenant_id)
                              .order_by(SecureScore.score_date.desc()).limit(SCORE_POINTS)))
    if not history:
        return None
    latest = history[0]
    return ScoreView(latest.current, latest.maximum, latest.average_all, list(reversed(history)))


def sign_in_summary(db: Session, tenant_id: int, since: datetime) -> list[SignInSummary]:
    stats: dict[str, dict] = defaultdict(lambda: {"ok": 0, "fail": 0, "last": None, "ips": set()})
    rows = db.execute(select(SignInEvent.user_upn, SignInEvent.success, SignInEvent.occurred_at, SignInEvent.client_ip)
                      .where(SignInEvent.tenant_id == tenant_id, SignInEvent.occurred_at >= since))
    for upn, success, occurred, ip in rows:
        item = stats[upn or "?"]
        item["ok" if success else "fail"] += 1
        if success and (item["last"] is None or occurred > item["last"]):
            item["last"] = occurred
        if ip:
            item["ips"].add(ip)
    result = [SignInSummary(upn, s["ok"], s["fail"], s["last"], len(s["ips"])) for upn, s in stats.items()]
    return sorted(result, key=lambda r: (-r.failures, r.upn))


def page(db: Session, tenant_id: int, now: datetime | None = None) -> SecurityPage:
    now = now or datetime.now(UTC)
    since = now - timedelta(days=EVENT_DAYS)
    snapshot = latest_snapshot(db, tenant_id)
    data = SecurityPage(snapshot, parts(snapshot), last_job=latest_job(db, tenant_id))
    if snapshot is not None:
        if snapshot.admins is not None:
            data.admins = admin_rows(snapshot)
            data.global_admins = sum(1 for a in data.admins if a.is_global)
        data.forwarding = sorted(snapshot.forwarding or [], key=lambda f: (not f.get("external"), f["user"]))
        data.services_down = [s for s in snapshot.service_health or [] if s.get("status") not in HEALTHY_STATUSES]
        data.issues = snapshot.service_issues or []
        data.messages = snapshot.service_messages or []
        data.score_actions = snapshot.score_actions or []
    data.score = score_view(db, tenant_id)
    data.exchange = list(db.scalars(select(ExchangeEvent).where(
        ExchangeEvent.tenant_id == tenant_id, ExchangeEvent.occurred_at >= since)
        .order_by(ExchangeEvent.occurred_at.desc()).limit(MAX_EXCHANGE_ROWS)))
    data.sign_ins = sign_in_summary(db, tenant_id, since)
    data.failures = list(db.scalars(select(SignInEvent).where(
        SignInEvent.tenant_id == tenant_id, SignInEvent.occurred_at >= since, SignInEvent.success.is_(False))
        .order_by(SignInEvent.occurred_at.desc()).limit(MAX_FAILURE_ROWS)))
    return data


@dataclass(frozen=True)
class SecurityHighlights:
    """Resumo para a Visão geral."""

    collected: bool
    security_defaults: bool | None
    global_admins: int | None
    external_forwarding: int | None
    services_down: int | None
    score: ScoreView | None
    failures_7d: int | None


def highlights(db: Session, tenant_id: int, now: datetime | None = None) -> SecurityHighlights:
    now = now or datetime.now(UTC)
    snapshot = latest_snapshot(db, tenant_id)
    if snapshot is None:
        return SecurityHighlights(False, None, None, None, None, score_view(db, tenant_id), None)
    stored = snapshot.parts or {}
    admins = len({a.get("principal_id") for a in global_admins(snapshot)}) if snapshot.admins is not None else None
    external = sum(1 for f in snapshot.forwarding or [] if f.get("external") and f.get("enabled")) \
        if snapshot.forwarding is not None else None
    down = sum(1 for s in snapshot.service_health or [] if s.get("status") not in HEALTHY_STATUSES) \
        if snapshot.service_health is not None else None
    failures = None
    if stored.get("signins") == "ok":
        failures = len(db.scalars(select(SignInEvent.id).where(
            SignInEvent.tenant_id == tenant_id, SignInEvent.success.is_(False),
            SignInEvent.occurred_at >= now - timedelta(days=7))).all())
    return SecurityHighlights(True, snapshot.security_defaults, admins, external, down, score_view(db, tenant_id),
                              failures)


def latest_job(db: Session, tenant_id: int) -> JobRun | None:
    return jobs.latest_job(db, tenant_id, JOB_SECURITY)


__all__ = ["MAX_GLOBAL_ADMINS", "MIN_GLOBAL_ADMINS", "OPERATION_LABELS", "forwarding_targets", "highlights", "page"]
