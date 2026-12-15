"""A migração Alembic cria exatamente o esquema dos modelos e toda tabela de dados tem tenant_id."""

from __future__ import annotations

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect

from app.core.db import Database
from app.models_registry import metadata

DATA_TABLES = {"users", "usage_snapshots", "license_snapshots", "job_runs", "audit_log", "file_events",
               "audit_query_runs", "sector_groups", "group_memberships", "permission_events"}


def test_migration_matches_models(database: Database) -> None:
    with database.engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), metadata)
    assert diff == []


def test_every_data_table_has_tenant_id(database: Database) -> None:
    inspector = inspect(database.engine)
    tables = set(inspector.get_table_names())
    assert DATA_TABLES <= tables
    for table in DATA_TABLES:
        columns = {c["name"] for c in inspector.get_columns(table)}
        assert "tenant_id" in columns, table


def test_migration_0003_removes_page_events(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import text

    from tests.conftest import ROOT

    db = Database(f"sqlite:///{(tmp_path / 'm.db').as_posix()}")
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    cfg.attributes["configure_logger"] = False
    with db.engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0002")
        # SQLite sem PRAGMA foreign_keys: o evento não precisa de um tenant real neste teste
        for rid, name in (("p", "AllItems.aspx"), ("f", "nf.pdf"), ("i", "__siteIcon__.png")):
            conn.execute(text("INSERT INTO file_events (tenant_id, record_id, occurred_at, operation, object_id, "
                              "file_name, audit_data, collected_at) VALUES (1, :r, CURRENT_TIMESTAMP, 'FileAccessed', "
                              ":o, :n, '{}', CURRENT_TIMESTAMP)"), {"r": rid, "o": f"https://x/{name}", "n": name})
        command.upgrade(cfg, "head")
        assert conn.execute(text("SELECT record_id FROM file_events")).scalars().all() == ["f"]  # 0003 e 0004
    db.engine.dispose()
