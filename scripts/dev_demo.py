"""Modo demonstração local: sobe o painel com login e Microsoft 365 simulados.

Só para desenvolvimento e revisão visual. Não lê o .env, não usa o banco real e não chama a Microsoft:
os dados (28 usuários, eventos de arquivos e de permissões) são fictícios e gerados a cada execução.

    .venv\\Scripts\\python scripts\\dev_demo.py            # http://127.0.0.1:8765
    .venv\\Scripts\\python scripts\\dev_demo.py --port 9000

Entrar: http://127.0.0.1:8765/demo/entrar?perfil=tecnico  (ou perfil=gestor)
"""

from __future__ import annotations

import argparse
import asyncio
import os
import random
import sys
import tempfile
import time
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TENANT = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
MANAGER_GROUP = "a0a0a0a0-0000-0000-0000-00000000000a"
STAFF_GROUP = "22222222-2222-2222-2222-222222222222"
SITE = "https://demo.sharepoint.com/sites/arquivo-digital"
DB_FILE = Path(tempfile.gettempdir()) / "monitor-m365-demo.db"


def _configure_env(port: int) -> None:
    # Antes de importar o app: a configuração é lida das variáveis de ambiente
    os.environ.update({
        "TENANT_ID": TENANT, "TENANT_NAME": "Barboza Contabilidade (demo)",
        "CLIENT_ID": "33333333-3333-3333-3333-333333333333",
        "MANAGER_GROUP_ID": MANAGER_GROUP, "LAB_STAFF_GROUP_ID": STAFF_GROUP,
        "DATABASE_URL": f"sqlite:///{DB_FILE.as_posix()}",
        "SESSION_SECRET": "demo-only-session-secret-not-for-production",
        "CERT_SOURCE": "file", "CERT_PATH": "unused-in-demo.pem",
        "SCHEDULER_ENABLED": "false", "COOKIE_SECURE": "false",
        "APP_BASE_URL": f"http://127.0.0.1:{port}",
        "ANTHROPIC_API_KEY": "demo-not-real",  # liga o botão da IA; a resposta vem de um fake local
    })


FIRST = ["Ana", "Bruno", "Carla", "Diego", "Elisa", "Fábio", "Gabriela", "Heitor", "Isabela", "João", "Karina",
         "Leonardo", "Mariana", "Nícolas", "Olívia", "Paulo", "Quitéria", "Rafael", "Sabrina", "Tiago", "Úrsula",
         "Vinícius", "Wagner", "Xênia", "Yasmin", "Zeca", "Maria Eduarda", "Luiz Fernando"]
LAST = ["Souza", "Lima", "Dias", "Rocha", "Martins", "Albuquerque", "Ferreira", "Costa", "Barbosa", "Nogueira",
        "Carvalho", "Pereira", "Ribeiro", "Gomes", "Teixeira", "Moura", "Cardoso", "Freitas", "Monteiro", "Vieira",
        "Azevedo", "Campos", "Duarte", "Pinto", "Ramos", "Siqueira", "Cavalcanti de Oliveira Neto", "Lopes"]
SECTORS = ["Fiscal", "Contábil", "Societário", "Departamento Pessoal", "Administrativo"]
LIBRARIES = {"Fiscal": "Fiscal", "Contábil": "Contabil", "Societário": "Societario",
             "Departamento Pessoal": "Departamento Pessoal"}
COMPANIES = ["ACME COMERCIO LTDA", "PADARIA BOM PAO", "V L MACIEL", "TRANSPORTES RAPIDO SUL",
             "CLINICA SORRISO", "MERCADINHO DO BAIRRO", "CONSTRUTORA HORIZONTE"]
FILES = ["nf-entrada.xml", "balancete.pdf", "folha-pagamento.xlsx", "contrato-social.docx", "guia-das.pdf",
         "extrato-bancario.pdf", "sped-fiscal.txt", "alteracao-contratual.pdf"]
FILE_OPS = (["FileAccessed"] * 8 + ["FileModified"] * 4 + ["FileDownloaded"] * 3 + ["FileUploaded"] * 3
            + ["FilePreviewed", "FileRecycled", "FileMoved", "FileRenamed", "FileCopied", "FolderCreated"])


def _users(rng: random.Random, today: date) -> list[tuple]:
    """(upn, nome, setor, email, onedrive, sharepoint, teams, entra_id): alguns ativos, alguns inativos, um sem uso."""
    rows = []
    for i, (first, last) in enumerate(zip(FIRST, LAST, strict=True)):
        upn = f"{first.split()[0].lower().translate(str.maketrans('áéíóúâêôãõç', 'aeiouaeoaoc'))}.{i}@barboza.com.br"
        profile = "inativo" if i % 7 == 3 else "nunca" if i == 27 else "ativo"
        def day(max_days: int, chance: float = 1.0, profile: str = profile) -> str | None:
            if profile == "nunca" or rng.random() > chance:
                return None
            back = rng.randint(35, 90) if profile == "inativo" else rng.randint(1, max_days)
            return (today - timedelta(days=back)).isoformat()
        rows.append((upn, f"{first} {last}", SECTORS[i % len(SECTORS)], day(6), day(20, 0.7), day(12, 0.9),
                     day(25, 0.5), f"0d9b3c1e-0000-4000-8000-{i:012d}"))
    return rows


def _file_records(rng: random.Random, users: list[tuple], now: datetime) -> list:
    from app.core.graph_client import AuditRecord

    active = [u for u in users if u[3]]
    records = []
    for n in range(260):
        sector, lib = rng.choice(list(LIBRARIES.items()))
        company, year = rng.choice(COMPANIES), rng.choice(["2024", "2025", "2026"])
        op = rng.choice(FILE_OPS)
        path = f"{lib}/Empresas/{company}/{year}" + ("" if op == "FolderCreated" else f"/{rng.choice(FILES)}")
        data: dict = {"SiteUrl": SITE + "/"}
        if op in ("FileMoved", "FileRenamed", "FileCopied"):
            data |= {"DestinationRelativeUrl": f"{lib}/Empresas/{company}/{year}/revisado",
                     "DestinationFileName": f"revisado-{rng.choice(FILES)}"}
        user = rng.choice(active)
        when = now - timedelta(hours=rng.uniform(1, 24 * 28))
        records.append(AuditRecord(f"f{n}", when, op, user[0], f"177.10.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
                                   f"{SITE}/{path}", data))
    return records


def _permission_records(now: datetime) -> list:
    from app.core.graph_client import AuditRecord

    def rec(rid: str, op: str, hours: float, path: str, **data: object) -> AuditRecord:
        return AuditRecord(rid, now - timedelta(hours=hours), op, "admin@barboza.com.br", None,
                           f"{SITE}/{path}", {"SiteUrl": SITE, **data})

    return [
        rec("p1", "SharingInheritanceBroken", 300, "Contabil", ItemType="DocumentLibrary", SourceRelativeUrl="Contabil"),
        rec("p2", "SharingSet", 299, "Contabil", ItemType="DocumentLibrary", SourceRelativeUrl="Contabil",
            TargetUserOrGroupName="Contábil", TargetUserOrGroupType="SecurityGroup",
            EventData="<PermissionsGranted>Editar</PermissionsGranted>"),
        rec("p3", "SharingSet", 298, "Fiscal", ItemType="DocumentLibrary", SourceRelativeUrl="Fiscal",
            TargetUserOrGroupName="Fiscal", TargetUserOrGroupType="SecurityGroup",
            EventData="<PermissionsGranted>Editar</PermissionsGranted>"),
        rec("p4", "SharingSet", 120, "Fiscal/Empresas/ACME COMERCIO LTDA/2026/balancete.pdf", ItemType="File",
            SourceRelativeUrl="Fiscal/Empresas/ACME COMERCIO LTDA/2026/balancete.pdf", SourceFileName="balancete.pdf",
            TargetUserOrGroupName="cliente.acme@gmail.com", TargetUserOrGroupType="Guest",
            EventData="<PermissionsGranted>Leitura</PermissionsGranted>"),
        rec("p5", "SharingLinkCreated", 60, "Societario/Empresas INATIVAS", ItemType="Folder",
            SourceRelativeUrl="Societario/Empresas INATIVAS", UniqueSharingId="link-demo", Permission="Edit"),
        rec("p6", "SharingInheritanceBroken", 30, "Departamento Pessoal/Empresas/CLINICA SORRISO", ItemType="Folder",
            SourceRelativeUrl="Departamento Pessoal/Empresas/CLINICA SORRISO"),
    ]


def _gateway(users: list[tuple], now: datetime):  # type: ignore[no-untyped-def]
    from app.core.graph_client import DirectoryGroup, GroupMember
    from tests.fakes import ALL_ROLES, SECURITY_ROLES, FakeGateway
    from tests.report_fixtures import FakeUser, build_reports

    rng = random.Random(7)
    # Saúde: caixas e OneDrives de tamanhos variados (uma cheia, uma perto do limite) e apps de e-mail diversos
    apps = [("Outlook For Windows", "Outlook For Web"), ("Outlook For Mobile",), ("Outlook For Web",),
            ("IMAP4 App", "SMTP App")]
    mailbox = {0: 49.7, 5: 45.2}
    onedrive = {2: 940.0}
    fake_users = [FakeUser(u[0], u[1], email=u[3], onedrive=u[4], sharepoint=u[5], teams=u[6], entra_id=u[7],
                           received=0 if i == 27 else rng.randint(5, 900),
                           mailbox_gb=mailbox.get(i, round(rng.uniform(0.3, 18), 1)),
                           onedrive_gb=onedrive.get(i, round(rng.uniform(0.1, 60), 1)),
                           email_apps=apps[i % len(apps)] if u[3] else ())
                  for i, u in enumerate(users)]
    groups = [DirectoryGroup(f"g-{i}", name, f"Equipe {name}", "security") for i, name in enumerate(SECTORS[:4])]
    members = {g.group_id: [GroupMember(u[7], "user", u[1], u[0], u[0]) for u in users if u[2] == g.display_name]
               for g in groups}
    return FakeGateway(
        build_reports(fake_users, refresh_date=(now.date() - timedelta(days=2)).isoformat()),
        roles=ALL_ROLES | SECURITY_ROLES | {"User.Read.All", "AuditLogsQuery-SharePoint.Read.All",
                                            "GroupMember.Read.All"},
        directory=_directory(users, now),
        audit_records=_file_records(rng, users, now) + _permission_records(now) + _security_records(rng, users, now),
        groups=groups, members=members, security=_security(users, now),
    ), groups


def _security(users: list[tuple], now: datetime):  # type: ignore[no-untyped-def]
    """Segurança: 1 admin global, padrões desligados, uma regra encaminhando para fora e um incidente."""
    from app.core.security_graph import (
        GLOBAL_ADMIN_TEMPLATE_ID,
        ControlProfile,
        InboxRule,
        RoleAssignment,
        SecureScorePoint,
        ServiceIssue,
        ServiceMessage,
        ServiceStatus,
    )
    from tests.fakes import FakeSecurityGraph

    exchange_admin = "29232cdf-9323-42fd-ade2-1d097af3e4de"
    owner, second = users[0], users[3]
    profiles = [("MFARegistrationV2", "Exigir MFA de todos os usuários", 9, "Moderate"),
                ("BlockLegacyAuthentication", "Bloquear autenticação legada", 8, "Low"),
                ("AdminMFAV2", "Exigir MFA para funções administrativas", 10, "Low"),
                ("SelfServicePasswordReset", "Habilitar redefinição de senha pelo usuário", 1, "Low"),
                ("mailboxAuditingEnabled", "Auditoria de caixa ligada", 5, "Low")]
    return FakeSecurityGraph(
        assignments=[RoleAssignment(GLOBAL_ADMIN_TEMPLATE_ID, "Global Administrator", "adm", "Administrador LAB",
                                    "admin@barboza.com.br", "user"),
                     RoleAssignment(exchange_admin, "Exchange Administrator", second[7], second[1], second[0], "user")],
        defaults_enabled=False,
        inbox_rules={owner[0]: [InboxRule("Cópia para o pessoal", True, ("marta.pessoal@gmail.com",)),
                                InboxRule("Fiscal para a equipe", True, (users[1][0],))]},
        health=[ServiceStatus("Exchange Online", "serviceDegradation"), ServiceStatus("Microsoft Teams",
                                                                                     "serviceOperational"),
                ServiceStatus("SharePoint Online", "serviceOperational")],
        issues=[ServiceIssue("EX912345", "Exchange Online", "Atraso na entrega de e-mails externos", "incident",
                             "serviceDegradation", False, now - timedelta(hours=5), now - timedelta(hours=1),
                             "Usuários podem notar atraso de até 30 minutos no recebimento de e-mails externos.")],
        messages=[ServiceMessage("MC700001", "O Outlook clássico deixa de aceitar autenticação básica", "planForChange",
                                 "high", ("Exchange Online",), True, now + timedelta(days=20),
                                 now - timedelta(days=4), now - timedelta(days=2)),
                  ServiceMessage("MC700002", "Novidades no Teams: salas de reunião", "stayInformed", "normal",
                                 ("Microsoft Teams",), False, None, now - timedelta(days=9), now - timedelta(days=8))],
        scores=[SecureScorePoint(now - timedelta(days=d), 31 + (30 - d) * 0.2, 98, 46.3,
                                 {"AdminMFAV2": 0, "mailboxAuditingEnabled": 5}) for d in range(30)],
        profiles=[ControlProfile(cid, title, score, rank, "https://security.microsoft.com/securescore", impact,
                                 "Low", "AzureAD", False) for rank, (cid, title, score, impact) in enumerate(profiles)],
    )


def _security_records(rng: random.Random, users: list[tuple], now: datetime) -> list:
    """Logins (com falhas em sequência de uma conta) e eventos do Exchange."""
    from app.core.graph_client import AuditRecord

    records = []
    for i, u in enumerate(users[:20]):
        for k in range(rng.randint(3, 25)):
            moment = now - timedelta(days=rng.uniform(0, 29))
            records.append(AuditRecord(f"si-{i}-{k}", moment, "UserLoggedIn", u[0], f"177.10.{i}.{k % 4}", None,
                                       {"ExtendedProperties": [{"Name": "UserAgent", "Value": "Mozilla/5.0"}]}))
    target = users[6][0]
    for k in range(14):
        records.append(AuditRecord(f"sf-{k}", now - timedelta(days=1, minutes=k * 7), "UserLoginFailed", target,
                                   "45.155.205.12", None, {"LogonError": "InvalidUserNameOrPassword"}))
    owner = users[0][0]
    records += [
        AuditRecord("ex-1", now - timedelta(days=3), "New-InboxRule", owner, "177.10.0.1", None,
                    {"Parameters": [{"Name": "Name", "Value": "Cópia para o pessoal"},
                                    {"Name": "ForwardTo", "Value": "marta.pessoal@gmail.com"}]}),
        AuditRecord("ex-2", now - timedelta(days=2), "Add-MailboxPermission", "admin@barboza.com.br", None, None,
                    {"Parameters": [{"Name": "Identity", "Value": "financeiro@barboza.com.br"},
                                    {"Name": "User", "Value": users[2][0]},
                                    {"Name": "AccessRights", "Value": "FullAccess"}]}),
        AuditRecord("ex-3", now - timedelta(days=6), "HardDelete", users[4][0], None, None,
                    {"AffectedItems": [{}] * 37, "Folder": {"Path": "\\Itens Excluídos"}}),
    ]
    return records


def _directory(users: list[tuple], now: datetime) -> list:
    """Contas do Entra: uma bloqueada com licença, senhas antigas e dois convidados (um recente)."""
    from app.core.graph_client import DirectoryUser

    accounts = [DirectoryUser(u[7], u[0], u[1], u[0], u[2], account_enabled=(i != 10), license_count=1,
                              user_type="Member", created_at=now - timedelta(days=900),
                              password_changed_at=now - timedelta(days=500 if i % 6 == 1 else 60))
                for i, u in enumerate(users)]
    accounts += [
        DirectoryUser("0d9b3c1e-0000-4000-8000-9000000000a1", "contador_acme.com#EXT#@barboza.onmicrosoft.com",
                      "Contador ACME", "contador@acme.com", None, account_enabled=True, user_type="Guest",
                      created_at=now - timedelta(days=2), external_user_state="PendingAcceptance"),
        DirectoryUser("0d9b3c1e-0000-4000-8000-9000000000a2", "auditor_ext.com#EXT#@barboza.onmicrosoft.com",
                      "Auditoria Externa", "auditor@ext.com", None, account_enabled=True, user_type="Guest",
                      created_at=now - timedelta(days=120), external_user_state="Accepted"),
    ]
    return accounts


def _delegated():  # type: ignore[no-untyped-def]
    from app.core.delegated_graph import DriveInfo, ItemPermission
    from tests.fakes import FakeDelegatedFactory

    factory = FakeDelegatedFactory()
    gw = factory.gateway
    gw.drives[SITE] = [DriveInfo(f"d-{addr}", name, addr) for name, addr in LIBRARIES.items()]
    for name, addr in LIBRARIES.items():
        drive = f"d-{addr}"
        gw.add_folder(drive, "", f"{drive}-root", subfolders=["Empresas", "Modelos"])
        gw.add_folder(drive, "Empresas", f"{drive}-emp", subfolders=COMPANIES[:5])
        for company in COMPANIES[:5]:
            gw.add_folder(drive, f"Empresas/{company}", f"{drive}-{company}",
                          [ItemPermission(f"{drive}-{company}-g", "group", name, ("write",)),
                           ItemPermission(f"{drive}-{company}-u", "user", "ana.0@barboza.com.br", ("read",)),
                           ItemPermission(f"{drive}-{company}-l", "link", "Link da organização", ("read",),
                                          link_scope="organization", link_type="view")],
                          subfolders=["2024", "2025", "2026"])
    return factory


class DemoOidc:
    """Login simulado: /demo/entrar escolhe o perfil; o callback devolve as claims dele."""

    PROFILES = {
        "tecnico": {"tid": TENANT, "oid": "demo-tecnico", "name": "Técnico LAB",
                    "preferred_username": "tecnico@lab.demo", "groups": [STAFF_GROUP]},
        "gestor": {"tid": TENANT, "oid": "demo-gestor", "name": "Marta Barboza",
                   "preferred_username": "marta@barboza.com.br", "groups": [MANAGER_GROUP]},
    }

    def __init__(self) -> None:
        self.profile = "tecnico"

    def start(self) -> dict:
        return {"state": "demo", "auth_uri": f"/auth/callback?code={self.profile}&state=demo"}

    def finish(self, flow: dict, query_params: dict[str, str]) -> dict:
        from app.core.auth import AccessDenied

        claims = self.PROFILES.get(query_params.get("code", ""))
        if claims is None or query_params.get("state") != flow.get("state"):
            raise AccessDenied("Login de demonstração inválido.")
        return dict(claims)

    def start_delegated(self, login_hint: str) -> dict:
        return {"state": "demo-delegated", "auth_uri": f"/auth/callback?code={self.profile}&state=demo-delegated"}

    def finish_delegated(self, flow: dict, query_params: dict[str, str]):  # type: ignore[no-untyped-def]
        from app.core.delegated import DelegatedToken

        claims = self.finish({"state": flow.get("state")}, query_params)
        return DelegatedToken(access_token="demo-token", expires_at=int(time.time()) + 3600, oid=claims["oid"],
                              tid=claims["tid"], username=claims["preferred_username"])

    def logout_url(self) -> str:
        return "/demo/entrar"


def _seed_database(gateway, groups) -> None:  # type: ignore[no-untyped-def]
    from alembic.config import Config

    from alembic import command
    from app.core.config import get_settings
    from app.core.db import Database
    from app.core.models import Tenant
    from app.core.tenancy import ensure_tenant
    from app.modules.audit.collector import AuditCollector
    from app.modules.health.collector import HealthCollector
    from app.modules.security.collector import SecurityCollector
    from app.modules.permissions.collector import PermissionsCollector
    from app.modules.permissions.models import SectorGroup
    from app.modules.usage.collector import UsageCollector
    from tests.fakes import FakeFactory

    DB_FILE.unlink(missing_ok=True)
    database = Database(get_settings().database_url)
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    cfg.attributes["configure_logger"] = False
    with database.engine.begin() as connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "head")
    tenant_id = ensure_tenant(database, get_settings())
    with database.session() as s:
        tenant = s.get(Tenant, tenant_id)
        tenant.monitored_sites = [SITE]
        tenant.alert_emails_lab = ["suporte@lab.demo"]
        tenant.alert_emails_client = ["marta@barboza.com.br"]
        for g in groups:
            s.add(SectorGroup(tenant_id=tenant_id, entra_group_id=g.group_id, display_name=g.display_name,
                              group_kind="security"))
        s.commit()

    async def no_sleep(_s: float) -> None:
        return None

    factory = FakeFactory({TENANT: gateway})
    for collector in (UsageCollector(database, factory), AuditCollector(database, factory, sleep=no_sleep),
                      PermissionsCollector(database, factory, sleep=no_sleep),
                      SecurityCollector(database, factory, sleep=no_sleep, poll_start=0), HealthCollector(database, factory)):
        asyncio.run(collector.collect_all(trigger="manual"))
    database.engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    _configure_env(args.port)

    import uvicorn
    from fastapi.responses import RedirectResponse

    from app.core.config import get_settings
    from app.core.db import Database
    from app.main import create_app
    from tests.fakes import FakeAiBackend, FakeFactory, FakeMailer

    now = datetime.now(UTC)
    users = _users(random.Random(42), now.date() - timedelta(days=2))
    gateway, groups = _gateway(users, now)
    _seed_database(gateway, groups)

    oidc = DemoOidc()
    app = create_app(get_settings(), database=Database(get_settings().database_url),
                     graph_factory=FakeFactory({TENANT: gateway}), oidc=oidc,  # type: ignore[arg-type]
                     delegated_graph=_delegated(), mailer=FakeMailer(),  # e-mails ficam na memória
                     ai_backend=FakeAiBackend())  # type: ignore[arg-type]

    @app.get("/demo/entrar", include_in_schema=False)
    def demo_login(perfil: str = "tecnico") -> RedirectResponse:
        oidc.profile = perfil if perfil in DemoOidc.PROFILES else "tecnico"
        return RedirectResponse("/auth/login", status_code=303)

    print(f"Demonstração em http://127.0.0.1:{args.port}/demo/entrar?perfil=tecnico (ou perfil=gestor)")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
