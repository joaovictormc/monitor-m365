"""Fixtures comuns. Nenhum teste chama ambientes reais da Microsoft."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

# Instalação de teste: cliente A (Barboza). B é outro ambiente, que não pertence a esta instalação.
OTHER_TENANT = "11111111-1111-1111-1111-111111111111"
LAB_STAFF_GROUP = "22222222-2222-2222-2222-222222222222"
TENANT_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
GROUP_A = "a0a0a0a0-0000-0000-0000-00000000000a"
GROUP_B = "b0b0b0b0-0000-0000-0000-00000000000b"
CLIENT_ID = "33333333-3333-3333-3333-333333333333"

os.environ.update(
    {
        "TENANT_ID": TENANT_A,
        "TENANT_NAME": "Barboza Contabilidade",
        "CLIENT_ID": CLIENT_ID,
        "MANAGER_GROUP_ID": GROUP_A,
        "LAB_STAFF_GROUP_ID": LAB_STAFF_GROUP,
        "DATABASE_URL": "sqlite://",
        "SESSION_SECRET": "test-session-secret-with-at-least-32-chars",
        "CERT_SOURCE": "file",
        "CERT_PATH": "unused-in-tests.pem",
        "SCHEDULER_ENABLED": "false",
        "COOKIE_SECURE": "false",
        "APP_BASE_URL": "http://testserver",
        "ANTHROPIC_API_KEY": "sk-ant-test-not-real",
    }
)

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.db import Database  # noqa: E402

# Os testes não leem o .env local: o que está nele (ex.: SMTP da instalação) mudaria o resultado.
Settings.model_config["env_file"] = None

ROOT = Path(__file__).resolve().parent.parent


def run_migrations(database: Database) -> None:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", "sqlite://")
    cfg.attributes["configure_logger"] = False
    with database.engine.begin() as connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "head")


@pytest.fixture
def settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    # Arquivo, não memória: a coleta em segundo plano e as requisições usam conexões em threads diferentes
    db = Database(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    run_migrations(db)
    yield db
    db.engine.dispose()


# ---------- Harness web ----------

import asyncio  # noqa: E402
import re  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

from app.core.models import Tenant  # noqa: E402
from app.core.tenancy import ensure_tenant  # noqa: E402
from app.main import create_app  # noqa: E402
from app.modules.health.collector import HealthCollector  # noqa: E402
from app.modules.usage.collector import UsageCollector  # noqa: E402
from tests.fakes import (  # noqa: E402
    FakeAiBackend,
    FakeDelegatedFactory,
    FakeFactory,
    FakeGateway,
    FakeMailer,
    FakeOidc,
)
from tests.report_fixtures import BARBOZA_USERS, OTHER_CLIENT_USERS, build_reports  # noqa: E402

def xlsx_rows(content: bytes) -> list[list[object]]:
    """Linhas da planilha exportada a partir do cabeçalho (as 5 primeiras são marca, título e filtros)."""
    import io

    from openpyxl import load_workbook

    from app.core.exports import HEADER_ROW

    sheet = load_workbook(io.BytesIO(content)).active
    return [list(r) for r in sheet.iter_rows(min_row=HEADER_ROW, values_only=True)]


def xlsx_text(content: bytes) -> str:
    """Todo o conteúdo da planilha como texto, para buscas simples nos testes."""
    import io

    from openpyxl import load_workbook

    sheet = load_workbook(io.BytesIO(content)).active
    return "\n".join(" | ".join("" if v is None else str(v) for v in row) for row in sheet.iter_rows(values_only=True))


CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"|"X-CSRF-Token": "([^"]+)"')


@dataclass
class Web:
    client: TestClient
    database: Database
    factory: FakeFactory
    oidc: FakeOidc
    tenant_a: int
    tenant_b: int
    delegated: FakeDelegatedFactory = field(default_factory=FakeDelegatedFactory)
    mailer: FakeMailer = field(default_factory=FakeMailer)
    ai: FakeAiBackend = field(default_factory=FakeAiBackend)
    last_claims: dict = field(default_factory=dict)

    def login(self, tid: str, groups: list[str] | None = None, *, name: str = "Pessoa", **extra: object):
        code = f"code-{len(self.oidc.claims_by_code)}"
        self.oidc.claims_by_code[code] = {"tid": tid, "oid": f"oid-{code}", "name": name,
                                          "preferred_username": f"{name.lower()}@{tid[:4]}.test",
                                          "groups": groups or [], **extra}
        self.last_claims = self.oidc.claims_by_code[code]
        self.client.cookies.clear()
        self.client.get("/auth/login", follow_redirects=False)
        return self.client.get(f"/auth/callback?code={code}&state=fixed-state", follow_redirects=False)

    def login_lab(self):
        # Técnico da LAB: conta (membro ou convidado) do ambiente do cliente, no grupo de técnicos
        return self.login(TENANT_A, [LAB_STAFF_GROUP], name="Tecnico")

    def login_manager_a(self):
        return self.login(TENANT_A, [GROUP_A, "outro-grupo"], name="GestorA")

    def authorize(self, next_path: str = "/permissions", *, oid: str | None = None):
        """Login extra (token delegado) com a mesma conta logada, ou com outra conta se oid for informado."""
        code = f"delegated-{len(self.oidc.claims_by_code)}"
        self.oidc.claims_by_code[code] = {**self.last_claims, "oid": oid or self.last_claims["oid"]}
        start = self.client.post("/auth/delegated", data={"next": next_path, "csrf_token": self.csrf("/permissions")},
                                 follow_redirects=False)
        assert start.status_code == 303, start.text
        return self.client.get(f"/auth/callback?code={code}&state=delegated-state", follow_redirects=False)

    def csrf(self, path: str = "/usage") -> str:
        match = CSRF_RE.search(self.client.get(path).text)
        assert match, f"token CSRF não encontrado em {path}"
        return match.group(1) or match.group(2)


def _seed(database: Database, settings: Settings) -> tuple[int, int]:
    """Cliente A vem do .env; B simula dados antigos de outro ambiente no mesmo banco."""
    tenant_a = ensure_tenant(database, settings)
    with database.session() as s:
        b = Tenant(name="Cliente B Segredo", entra_tenant_id=TENANT_B, manager_group_id=GROUP_B,
                   monitored_sites=[], inactive_days=30)
        s.add(b)
        s.get(Tenant, tenant_a).monitored_sites = ["https://barboza.sharepoint.com/sites/Central"]
        s.commit()
        return tenant_a, b.id


@pytest.fixture
def web(settings: Settings, database: Database) -> Iterator[Web]:
    factory = FakeFactory({
        TENANT_A: FakeGateway(build_reports(BARBOZA_USERS)),
        TENANT_B: FakeGateway(build_reports(OTHER_CLIENT_USERS)),
    })
    oidc = FakeOidc()
    tenant_a, tenant_b = _seed(database, settings)
    # Coleta os dois enquanto B ainda está ativo; a subida do app (ensure_tenant) desativa B
    asyncio.run(UsageCollector(database, factory).collect_all())
    asyncio.run(HealthCollector(database, factory).collect_all())
    delegated = FakeDelegatedFactory()
    mailer = FakeMailer()
    ai = FakeAiBackend()
    app = create_app(settings, database=database, graph_factory=factory, oidc=oidc,  # type: ignore[arg-type]
                     delegated_graph=delegated, mailer=mailer, ai_backend=ai)  # type: ignore[arg-type]
    with TestClient(app, base_url="http://testserver") as client:
        yield Web(client, database, factory, oidc, tenant_a, tenant_b, delegated, mailer, ai)
