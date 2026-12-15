"""CSVs simulados com os cabeçalhos exatos da documentação do Graph v1.0."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field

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
}


@dataclass
class FakeUser:
    upn: str
    name: str
    email: str | None = None  # última atividade por serviço (AAAA-MM-DD ou None)
    onedrive: str | None = None
    sharepoint: str | None = None
    teams: str | None = None
    entra_id: str = ""
    extra: dict = field(default_factory=dict)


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
                      "Receive Count": "40", "Read Count": "30", "Report Period": "28"})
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
    }


BARBOZA_USERS = [
    FakeUser("ana@barboza.com.br", "Ana Souza", email="2026-12-11", onedrive="2026-12-10",
             sharepoint="2026-12-11", teams="2026-12-09", entra_id="0d9b3c1e-0000-4000-8000-000000000001"),
    FakeUser("bruno@barboza.com.br", "Bruno Lima", email="2026-11-25", sharepoint="2026-11-20"),
    FakeUser("carla@barboza.com.br", "Carla Dias", email="2026-10-01"),  # inativa (>30 dias)
    FakeUser("diego@barboza.com.br", "Diego Rocha"),  # nunca usou
]

OTHER_CLIENT_USERS = [
    FakeUser("zeca@outra.com.br", "Zeca Segredo", email="2026-12-11", teams="2026-12-11"),
]
