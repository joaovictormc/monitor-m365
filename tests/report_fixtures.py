"""CSVs simulados com os cabeçalhos exatos da documentação do Graph v1.0."""

from __future__ import annotations

import csv
import io
import zlib
from dataclasses import dataclass

from app.core.graph_client import Report

HEADERS: dict[Report, list[str]] = {
    Report.OFFICE365_ACTIVE_USER: [
        "Report Refresh Date", "User Principal Name", "Display Name", "Is Deleted", "Deleted Date",
        "Has Exchange License", "Has OneDrive License", "Has SharePoint License",
        "Has Skype For Business License", "Has Yammer License", "Has Teams License",
        "Exchange Last Activity Date", "OneDrive Last Activity Date", "SharePoint Last Activity Date",
        "Skype For Business Last Activity Date", "Yammer Last Activity Date", "Teams Last Activity Date",
        "Exchange License Assign Date", "OneDrive License Assign Date", "SharePoint License Assign Date",
        "Skype For Business License Assign Date", "Yammer License Assign Date", "Teams License Assign Date",
        "Assigned Products",
    ],
    Report.EMAIL_ACTIVITY: [
        "Report Refresh Date", "User Principal Name", "Display Name", "Is Deleted", "Deleted Date",
        "Last Activity Date", "Send Count", "Receive Count", "Read Count", "Meeting Created Count",
        "Meeting Interacted Count", "Assigned Products", "Report Period",
    ],
    Report.ONEDRIVE_ACTIVITY: [
        "Report Refresh Date", "User Principal Name", "Is Deleted", "Deleted Date", "Last Activity Date",
        "Viewed Or Edited File Count", "Synced File Count", "Shared Internally File Count",
        "Shared Externally File Count", "Assigned Products", "Report Period",
    ],
    Report.SHAREPOINT_ACTIVITY: [
        "Report Refresh Date", "User Principal Name", "Is Deleted", "Deleted Date", "Last Activity Date",
        "Viewed Or Edited File Count", "Synced File Count", "Shared Internally File Count",
        "Shared Externally File Count", "Visited Page Count", "Assigned Products", "Report Period",
    ],
    Report.TEAMS_USER_ACTIVITY: [
        "Report Refresh Date", "Tenant Display Name", "Shared Channel Tenant Display Names", "User Id",
        "User Principal Name", "Last Activity Date", "Is Deleted", "Deleted Date", "Assigned Products",
        "Team Chat Message Count", "Private Chat Message Count", "Call Count", "Meeting Count",
        "Post Messages", "Reply Messages", "Urgent Messages", "Meetings Organized Count",
        "Meetings Attended Count", "Ad Hoc Meetings Organized Count", "Ad Hoc Meetings Attended Count",
        "Scheduled One-time Meetings Organized Count", "Scheduled One-time Meetings Attended Count",
        "Scheduled Recurring Meetings Organized Count", "Scheduled Recurring Meetings Attended Count",
        "Audio Duration", "Video Duration", "Screen Share Duration", "Audio Duration In Seconds",
        "Video Duration In Seconds", "Screen Share Duration In Seconds", "Has Other Action", "Is Licensed",
        "Report Period",
    ],
    Report.MAILBOX_USAGE: [
        "Report Refresh Date", "User Principal Name", "Display Name", "Is Deleted", "Deleted Date", "Created Date",
        "Last Activity Date", "Item Count", "Storage Used (Byte)", "Issue Warning Quota (Byte)",
        "Prohibit Send Quota (Byte)", "Prohibit Send/Receive Quota (Byte)", "Deleted Item Count",
        "Deleted Item Size (Byte)", "Report Period",
    ],
    Report.SHAREPOINT_SITE_USAGE: [
        "Report Refresh Date", "Site Id", "Site URL", "Owner Display Name", "Is Deleted", "Last Activity Date",
        "File Count", "Active File Count", "Page View Count", "Visited Page Count", "Storage Used (Byte)",
        "Storage Allocated (Byte)", "Root Web Template", "Owner Principal Name", "Report Period",
    ],
    Report.ONEDRIVE_USAGE: [
        "Report Refresh Date", "Site Id", "Site URL", "Owner Display Name", "Is Deleted", "Last Activity Date", "File Count",
        "Active File Count", "Storage Used (Byte)", "Storage Allocated (Byte)", "Owner Principal Name",
        "Report Period",
    ],
    Report.EMAIL_APP_USAGE: [
        "Report Refresh Date", "User Principal Name", "Display Name", "Is Deleted", "Deleted Date",
        "Last Activity Date", "Mail For Mac", "Outlook For Mac", "Outlook For Windows", "Outlook For Mobile",
        "Other For Mobile", "Outlook For Web", "POP3 App", "IMAP4 App", "SMTP App", "Report Period",
    ],
}

GB = 1024 ** 3
MAILBOX_WARNING = 49 * GB  # cotas padrão de uma caixa de 50 GB (Business Basic)
MAILBOX_SEND = int(49.5 * GB)
MAILBOX_SEND_RECEIVE = 50 * GB
ONEDRIVE_ALLOCATED = 1024 * GB


@dataclass
class FakeUser:
    upn: str
    name: str
    email: str | None = None  # última atividade por serviço (AAAA-MM-DD ou None)
    onedrive: str | None = None
    sharepoint: str | None = None
    teams: str | None = None
    entra_id: str = ""
    received: int = 40  # e-mails recebidos no período (Receive Count)
    mailbox_gb: float = 2.0  # uso da caixa de e-mail
    onedrive_gb: float = 1.0
    email_apps: tuple[str, ...] = ("Outlook For Windows", "Outlook For Web")


def _write(report: Report, rows: list[dict[str, str]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=HEADERS[report], lineterminator="\r\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({h: row.get(h, "") for h in HEADERS[report]})
    return buffer.getvalue()


def build_reports(users: list[FakeUser], refresh_date: str = "2026-12-12") -> dict[Report, str]:
    products = "MICROSOFT 365 BUSINESS BASIC"
    base = {"Report Refresh Date": refresh_date, "Is Deleted": "False", "Assigned Products": products}
    o365, email, onedrive, sharepoint, teams = [], [], [], [], []
    for u in users:
        o365.append({**base, "User Principal Name": u.upn, "Display Name": u.name,
                     "Exchange Last Activity Date": u.email or "", "OneDrive Last Activity Date": u.onedrive or "",
                     "SharePoint Last Activity Date": u.sharepoint or "", "Teams Last Activity Date": u.teams or ""})
        common = {**base, "User Principal Name": u.upn, "Report Period": "30"}
        email.append({**common, "Display Name": u.name, "Last Activity Date": u.email or "", "Send Count": "5",
                      "Receive Count": str(u.received), "Read Count": "30", "Report Period": "28"})
        onedrive.append({**common, "Last Activity Date": u.onedrive or "", "Viewed Or Edited File Count": "3"})
        sharepoint.append({**common, "Last Activity Date": u.sharepoint or "", "Visited Page Count": "9"})
        teams.append({**common, "User Id": u.entra_id, "Last Activity Date": u.teams or "",
                      "Team Chat Message Count": "12", "Has Other Action": "No", "Is Licensed": "Yes"})
    return {
        Report.OFFICE365_ACTIVE_USER: _write(Report.OFFICE365_ACTIVE_USER, o365),
        Report.EMAIL_ACTIVITY: _write(Report.EMAIL_ACTIVITY, email),
        Report.ONEDRIVE_ACTIVITY: _write(Report.ONEDRIVE_ACTIVITY, onedrive),
        Report.SHAREPOINT_ACTIVITY: _write(Report.SHAREPOINT_ACTIVITY, sharepoint),
        Report.TEAMS_USER_ACTIVITY: _write(Report.TEAMS_USER_ACTIVITY, teams),
        **build_health_reports(users, refresh_date),
    }


@dataclass
class FakeSite:
    url: str
    used_gb: float
    owner: str = "Barboza Contabilidade"
    deleted: bool = False
    site_id: str = ""


DEFAULT_SITES = [FakeSite("https://barboza.sharepoint.com/sites/arquivo-digital-nuvem", 120.0),
                 FakeSite("https://barboza.sharepoint.com", 0.5)]


def build_health_reports(users: list[FakeUser], refresh_date: str = "2026-12-12",
                         sites: list[FakeSite] | None = None, blank_urls: bool = False) -> dict[Report, str]:
    """Relatórios da saúde do ambiente. blank_urls imita o ambiente real: "Site URL" vazio, só "Site Id"."""
    base = {"Report Refresh Date": refresh_date, "Is Deleted": "False"}
    mailboxes, onedrives, apps = [], [], []
    for u in users:
        mailboxes.append({**base, "User Principal Name": u.upn, "Display Name": u.name, "Report Period": "7",
                          "Last Activity Date": u.email or "", "Item Count": "1500",
                          "Storage Used (Byte)": str(int(u.mailbox_gb * GB)),
                          "Issue Warning Quota (Byte)": str(MAILBOX_WARNING),
                          "Prohibit Send Quota (Byte)": str(MAILBOX_SEND),
                          "Prohibit Send/Receive Quota (Byte)": str(MAILBOX_SEND_RECEIVE)})
        site = "https://barboza-my.sharepoint.com/personal/" + u.upn.replace("@", "_").replace(".", "_")
        onedrives.append({**base, "Site URL": "" if blank_urls else site,
                          "Site Id": f"0d000000-0000-4000-8000-{zlib.crc32(u.upn.encode()):012d}",
                          "Owner Display Name": u.name, "Owner Principal Name": u.upn,
                          "Last Activity Date": u.onedrive or "", "File Count": "40", "Active File Count": "3",
                          "Storage Used (Byte)": str(int(u.onedrive_gb * GB)),
                          "Storage Allocated (Byte)": str(ONEDRIVE_ALLOCATED), "Report Period": "7"})
        apps.append({**base, "User Principal Name": u.upn, "Display Name": u.name, "Report Period": "30",
                     "Last Activity Date": u.email or "",
                     **{app: "Yes" for app in u.email_apps}})
    site_rows = [{**base, "Is Deleted": str(site.deleted), "Site URL": "" if blank_urls else site.url,
                  "Site Id": site.site_id or f"5ac1d520-0000-4000-8000-{i:012d}",
                  "Owner Display Name": site.owner, "Last Activity Date": refresh_date, "File Count": "15000",
                  "Active File Count": "120", "Storage Used (Byte)": str(int(site.used_gb * GB)),
                  "Storage Allocated (Byte)": str(1024 * GB), "Root Web Template": "Team Site",
                  "Report Period": "7"}
                 for i, site in enumerate(DEFAULT_SITES if sites is None else sites)]
    return {
        Report.MAILBOX_USAGE: _write(Report.MAILBOX_USAGE, mailboxes),
        Report.SHAREPOINT_SITE_USAGE: _write(Report.SHAREPOINT_SITE_USAGE, site_rows),
        Report.ONEDRIVE_USAGE: _write(Report.ONEDRIVE_USAGE, onedrives),
        Report.EMAIL_APP_USAGE: _write(Report.EMAIL_APP_USAGE, apps),
    }


BARBOZA_USERS = [
    FakeUser("ana@barboza.com.br", "Ana Souza", email="2026-12-11", onedrive="2026-12-10",
             sharepoint="2026-12-11", teams="2026-12-09", entra_id="0d9b3c1e-0000-4000-8000-000000000001"),
    FakeUser("bruno@barboza.com.br", "Bruno Lima", email="2026-11-25", sharepoint="2026-11-20"),
    FakeUser("carla@barboza.com.br", "Carla Dias", email="2026-10-01", received=0),  # inativa (>30 dias)
    FakeUser("diego@barboza.com.br", "Diego Rocha", received=0),  # nunca usou
]

OTHER_CLIENT_USERS = [
    FakeUser("zeca@outra.com.br", "Zeca Segredo", email="2026-12-11", teams="2026-12-11"),
]
