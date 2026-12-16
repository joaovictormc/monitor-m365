"""Parse dos CSVs da saúde do ambiente (Graph v1.0, Reports.Read.All).

Colunas conferidas na documentação oficial (learn.microsoft.com/graph/api/reportroot-*):
- getMailboxUsageDetail: Storage Used, Issue Warning Quota, Prohibit Send Quota e Prohibit Send/Receive
  Quota em bytes. A lista de colunas da página cita também "Has Archive", que o exemplo não traz: é opcional.
- getSharePointSiteUsageDetail e getOneDriveUsageAccountDetail: Storage Used e Storage Allocated em bytes.
- getEmailAppUsageUserDetail: uma coluna por app (Outlook For Web, POP3 App, IMAP4 App...).
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from datetime import date

from app.core.graph_client import Report
from app.modules.usage.reports import REPORT_REFRESH_DATE, ReportFormatError, parse_date

UPN = "User Principal Name"
EMAIL_APP_COLUMNS = ("Mail For Mac", "Outlook For Mac", "Outlook For Windows", "Outlook For Mobile",
                     "Other For Mobile", "Outlook For Web", "POP3 App", "IMAP4 App", "SMTP App")

REQUIRED_COLUMNS: dict[Report, tuple[str, ...]] = {
    Report.MAILBOX_USAGE: (REPORT_REFRESH_DATE, UPN, "Display Name", "Is Deleted", "Last Activity Date",
                           "Item Count", "Storage Used (Byte)", "Issue Warning Quota (Byte)",
                           "Prohibit Send Quota (Byte)", "Prohibit Send/Receive Quota (Byte)"),
    Report.SHAREPOINT_SITE_USAGE: (REPORT_REFRESH_DATE, "Site URL", "Owner Display Name", "Is Deleted",
                                   "Last Activity Date", "File Count", "Active File Count", "Storage Used (Byte)",
                                   "Storage Allocated (Byte)", "Root Web Template", "Owner Principal Name"),
    Report.ONEDRIVE_USAGE: (REPORT_REFRESH_DATE, "Site URL", "Owner Display Name", "Is Deleted",
                            "Last Activity Date", "File Count", "Active File Count", "Storage Used (Byte)",
                            "Storage Allocated (Byte)", "Owner Principal Name"),
    Report.EMAIL_APP_USAGE: (REPORT_REFRESH_DATE, UPN, "Display Name", "Is Deleted", "Last Activity Date",
                             *EMAIL_APP_COLUMNS),
}


@dataclass(frozen=True)
class MailboxRow:
    upn: str
    display_name: str | None
    is_deleted: bool
    last_activity_date: date | None
    item_count: int | None
    storage_used: int | None
    warning_quota: int | None
    send_quota: int | None
    send_receive_quota: int | None
    has_archive: bool | None


@dataclass(frozen=True)
class StorageRow:
    kind: str  # sharepoint | onedrive
    site_id: str | None
    site_url: str | None
    owner_name: str | None
    owner_upn: str | None
    is_deleted: bool
    last_activity_date: date | None
    file_count: int | None
    active_file_count: int | None
    storage_used: int | None
    storage_allocated: int | None
    template: str | None


@dataclass(frozen=True)
class EmailAppRow:
    upn: str
    display_name: str | None
    last_activity_date: date | None
    apps: tuple[str, ...]


@dataclass
class ParsedHealth:
    report_date: date | None = None
    mailboxes: list[MailboxRow] = field(default_factory=list)
    storage: list[StorageRow] = field(default_factory=list)
    email_apps: list[EmailAppRow] = field(default_factory=list)


def _rows(report: Report, text: str) -> list[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    missing = [c for c in REQUIRED_COLUMNS[report] if c not in set(reader.fieldnames or [])]
    if missing:
        raise ReportFormatError(f"{report.value}: colunas ausentes no CSV: {', '.join(missing)}")
    return list(reader)


def _int(value: str | None) -> int | None:
    value = (value or "").strip()
    try:
        return int(value) if value else None
    except ValueError:
        return None


def _bool(value: str | None) -> bool:
    return (value or "").strip().lower() in ("true", "yes")


def _optional_bool(value: str | None) -> bool | None:
    return None if not (value or "").strip() else _bool(value)


def _text(value: str | None) -> str | None:
    return (value or "").strip() or None


def parse_health(csv_by_report: dict[Report, str]) -> ParsedHealth:
    parsed = ParsedHealth()
    dates: set[date] = set()

    def track(row: dict[str, str]) -> None:
        refreshed = parse_date(row.get(REPORT_REFRESH_DATE))
        if refreshed:
            dates.add(refreshed)

    for row in _rows(Report.MAILBOX_USAGE, csv_by_report[Report.MAILBOX_USAGE]):
        if not _text(row.get(UPN)):
            continue
        track(row)
        parsed.mailboxes.append(MailboxRow(
            upn=row[UPN].strip(), display_name=_text(row.get("Display Name")), is_deleted=_bool(row.get("Is Deleted")),
            last_activity_date=parse_date(row.get("Last Activity Date")), item_count=_int(row.get("Item Count")),
            storage_used=_int(row.get("Storage Used (Byte)")),
            warning_quota=_int(row.get("Issue Warning Quota (Byte)")),
            send_quota=_int(row.get("Prohibit Send Quota (Byte)")),
            send_receive_quota=_int(row.get("Prohibit Send/Receive Quota (Byte)")),
            has_archive=_optional_bool(row.get("Has Archive")),
        ))

    for kind, report in (("sharepoint", Report.SHAREPOINT_SITE_USAGE), ("onedrive", Report.ONEDRIVE_USAGE)):
        for row in _rows(report, csv_by_report[report]):
            # "Site URL" costuma vir vazio (conferido no ambiente real): o Site Id identifica o site
            site_id, site_url = _text(row.get("Site Id")), _text(row.get("Site URL"))
            if not site_id and not site_url and not _text(row.get("Owner Principal Name")):
                continue
            track(row)
            parsed.storage.append(StorageRow(
                kind=kind, site_id=site_id.lower() if site_id else None, site_url=site_url,
                owner_name=_text(row.get("Owner Display Name")),
                owner_upn=_text(row.get("Owner Principal Name")), is_deleted=_bool(row.get("Is Deleted")),
                last_activity_date=parse_date(row.get("Last Activity Date")),
                file_count=_int(row.get("File Count")), active_file_count=_int(row.get("Active File Count")),
                storage_used=_int(row.get("Storage Used (Byte)")),
                storage_allocated=_int(row.get("Storage Allocated (Byte)")),
                template=_text(row.get("Root Web Template")),
            ))

    for row in _rows(Report.EMAIL_APP_USAGE, csv_by_report[Report.EMAIL_APP_USAGE]):
        if not _text(row.get(UPN)) or _bool(row.get("Is Deleted")):
            continue
        track(row)
        apps = tuple(app for app in EMAIL_APP_COLUMNS if _bool(row.get(app)))
        parsed.email_apps.append(EmailAppRow(upn=row[UPN].strip(), display_name=_text(row.get("Display Name")),
                                             last_activity_date=parse_date(row.get("Last Activity Date")), apps=apps))

    parsed.report_date = max(dates) if dates else None
    return parsed
