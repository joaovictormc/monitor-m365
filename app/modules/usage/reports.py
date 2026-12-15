"""Parse dos CSVs de relatórios de uso do Graph v1.0.

Colunas conferidas na documentação oficial (learn.microsoft.com/graph/api/reportroot-get*userdetail).
Observações da documentação:
- Office365ActiveUserDetail traz a última atividade de todos os serviços, mas não tem "Report Period".
- OneDrive e SharePoint não têm "Display Name".
- Teams tem "User Id" (object ID do Entra) e "Is Licensed".
- E-mail cobre 28 dias, os demais 30.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from app.core.graph_client import Report

SERVICES = ("email", "onedrive", "sharepoint", "teams")

REPORT_REFRESH_DATE = "Report Refresh Date"
UPN = "User Principal Name"

# Colunas de métricas guardadas em usage_snapshots.metrics (por serviço)
_SERVICE_REPORTS: dict[str, tuple[Report, tuple[str, ...]]] = {
    "email": (
        Report.EMAIL_ACTIVITY,
        ("Send Count", "Receive Count", "Read Count", "Meeting Created Count", "Meeting Interacted Count"),
    ),
    "onedrive": (
        Report.ONEDRIVE_ACTIVITY,
        ("Viewed Or Edited File Count", "Synced File Count", "Shared Internally File Count",
         "Shared Externally File Count"),
    ),
    "sharepoint": (
        Report.SHAREPOINT_ACTIVITY,
        ("Viewed Or Edited File Count", "Synced File Count", "Shared Internally File Count",
         "Shared Externally File Count", "Visited Page Count"),
    ),
    "teams": (
        Report.TEAMS_USER_ACTIVITY,
        ("Team Chat Message Count", "Private Chat Message Count", "Call Count", "Meeting Count",
         "Meetings Organized Count", "Meetings Attended Count", "Audio Duration In Seconds",
         "Video Duration In Seconds", "Screen Share Duration In Seconds", "Has Other Action", "Is Licensed"),
    ),
}

# Office365ActiveUserDetail: coluna de última atividade por serviço
_OFFICE365_LAST_ACTIVITY = {
    "email": "Exchange Last Activity Date",
    "onedrive": "OneDrive Last Activity Date",
    "sharepoint": "SharePoint Last Activity Date",
    "teams": "Teams Last Activity Date",
}

REQUIRED_COLUMNS: dict[Report, tuple[str, ...]] = {
    Report.OFFICE365_ACTIVE_USER: (REPORT_REFRESH_DATE, UPN, "Display Name", "Is Deleted", "Assigned Products",
                                   *_OFFICE365_LAST_ACTIVITY.values()),
    **{report: (REPORT_REFRESH_DATE, UPN, "Last Activity Date") for report, _ in _SERVICE_REPORTS.values()},
}

# Nomes ocultos: a Microsoft troca o UPN por um identificador hexadecimal (sem "@").
_CONCEALED_RE = re.compile(r"^[0-9A-Fa-f]{16,}$")


class ReportFormatError(ValueError):
    pass


@dataclass
class ServiceActivity:
    last_activity_date: date | None
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass
class UserUsage:
    upn: str
    display_name: str | None = None
    entra_id: str | None = None
    is_deleted: bool = False
    assigned_products: str | None = None
    services: dict[str, ServiceActivity] = field(default_factory=dict)


@dataclass
class ParsedUsage:
    report_date: date
    users: dict[str, UserUsage]
    names_concealed: bool


def parse_date(value: str | None) -> date | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError as exc:
        raise ReportFormatError(f"Data inválida no relatório: {value!r}") from exc


def _parse_bool(value: str | None) -> bool:
    return (value or "").strip().lower() == "true"


def _parse_metric(value: str | None) -> Any:
    value = (value or "").strip()
    if value.lower() in ("true", "false"):
        return value.lower() == "true"
    try:
        return int(value)
    except ValueError:
        return value or None


def read_csv(report: Report, text: str) -> list[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    header = set(reader.fieldnames or [])
    missing = [c for c in REQUIRED_COLUMNS[report] if c not in header]
    if missing:
        raise ReportFormatError(f"{report.value}: colunas ausentes no CSV: {', '.join(missing)}")
    return list(reader)


def is_concealed_upn(upn: str) -> bool:
    return "@" not in upn and bool(_CONCEALED_RE.match(upn))


def combine_reports(csv_by_report: dict[Report, str]) -> ParsedUsage:
    """Junta os 5 relatórios por UPN.

    A última atividade de cada serviço vem do relatório do serviço; se o usuário não estiver nele,
    usa a coluna correspondente do Office365ActiveUserDetail.
    """
    users: dict[str, UserUsage] = {}
    report_dates: set[date] = set()

    def user(upn: str) -> UserUsage:
        key = upn.lower()
        if key not in users:
            users[key] = UserUsage(upn=upn)
        return users[key]

    for row in read_csv(Report.OFFICE365_ACTIVE_USER, csv_by_report[Report.OFFICE365_ACTIVE_USER]):
        if not row[UPN].strip():
            continue
        report_dates.add(parse_date(row[REPORT_REFRESH_DATE]))  # type: ignore[arg-type]
        u = user(row[UPN].strip())
        u.display_name = row.get("Display Name") or u.display_name
        u.is_deleted = _parse_bool(row.get("Is Deleted"))
        u.assigned_products = row.get("Assigned Products") or None
        for service, column in _OFFICE365_LAST_ACTIVITY.items():
            u.services[service] = ServiceActivity(parse_date(row.get(column)))

    for service, (report, metric_columns) in _SERVICE_REPORTS.items():
        for row in read_csv(report, csv_by_report[report]):
            if not row[UPN].strip():
                continue
            report_dates.add(parse_date(row[REPORT_REFRESH_DATE]))  # type: ignore[arg-type]
            u = user(row[UPN].strip())
            if row.get("Display Name") and not u.display_name:
                u.display_name = row["Display Name"]
            if service == "teams" and row.get("User Id"):
                u.entra_id = row["User Id"].strip() or None
            u.is_deleted = u.is_deleted or _parse_bool(row.get("Is Deleted"))
            u.services[service] = ServiceActivity(
                last_activity_date=parse_date(row.get("Last Activity Date")),
                metrics={col: _parse_metric(row.get(col)) for col in metric_columns if col in row},
            )

    report_dates.discard(None)  # type: ignore[arg-type]
    # Sem linhas não há "Report Refresh Date": usa a data de hoje (UTC) só para registrar a coleta vazia.
    report_date = max(report_dates) if report_dates else datetime.now(UTC).date()
    concealed = bool(users) and all(is_concealed_upn(u.upn) for u in users.values())
    return ParsedUsage(report_date=report_date, users=users, names_concealed=concealed)
