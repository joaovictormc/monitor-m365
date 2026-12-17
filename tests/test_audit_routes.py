"""Tela Arquivos: filtros, CSV, histórico, coleta manual e isolamento entre clientes."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.exports import XLSX_MEDIA_TYPE
from app.core.models import AuditLog, JobRun
from app.modules.audit.collector import JOB_AUDIT
from app.modules.audit.models import FileEvent
from tests.conftest import TENANT_A, Web, xlsx_rows, xlsx_text

SITE = "https://barboza.sharepoint.com/sites/Central"
RECENT = datetime.now(UTC) - timedelta(hours=2)


def _event(tenant_id: int, rid: str, operation: str, user: str, path: str, *, when: datetime = RECENT,
           library: str | None = "Fiscal", company: str | None = "ACME", year: str | None = "2026") -> FileEvent:
    return FileEvent(tenant_id=tenant_id, record_id=rid, occurred_at=when, operation=operation, user_upn=user,
                     client_ip="200.1.2.3", object_id=f"{SITE}/{path}", site_url=SITE, library=library,
                     folder_path=path.rsplit("/", 1)[0], file_name=path.rsplit("/", 1)[1], company=company,
                     year=year, audit_data={})


def _seed(web: Web) -> dict[str, int]:
    with web.database.session() as s:
        events = {
            "a1": _event(web.tenant_a, "a1", "FileAccessed", "ana@barboza.com.br", "Fiscal/Empresas/ACME/2026/nf.pdf"),
            "a2": _event(web.tenant_a, "a2", "FileDownloaded", "bruno@barboza.com.br",
                         "Fiscal/Empresas/ACME/2026/nf.pdf"),
            "a3": _event(web.tenant_a, "a3", "FileModifiedExtended", "ana@barboza.com.br", "DP/Folha/ponto.xlsx",
                         library="DP", company=None, year=None),
            "a4": _event(web.tenant_a, "a4", "FileUploaded", "carla@barboza.com.br",
                         "Fiscal/Empresas/ACME/2026/novo-contrato.pdf"),
            "old": _event(web.tenant_a, "old", "FileAccessed", "ana@barboza.com.br", "Fiscal/antigo.pdf",
                          when=RECENT - timedelta(days=40)),
            "b1": _event(web.tenant_b, "b1", "FileAccessed", "zeca@outra.com.br",
                         "Segredo/Empresas/Rival/2026/plano-secreto.pdf", company="Rival"),
        }
        s.add_all(events.values())
        s.commit()
        return {k: e.id for k, e in events.items()}


def test_events_page_lists_installation_events(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    page = web.client.get("/audit")
    assert page.status_code == 200
    assert "nf.pdf" in page.text and "ponto.xlsx" in page.text
    assert "Editou (uso contínuo)" in page.text
    assert "antigo.pdf" not in page.text  # fora dos 7 dias padrão
    assert "plano-secreto" not in page.text and "zeca@" not in page.text and "Rival" not in page.text


def test_filters_by_action_user_library_and_name(web: Web) -> None:
    _seed(web)
    web.login_lab()
    assert "bruno@" in web.client.get("/audit?action=baixou").text
    assert "ponto.xlsx" not in web.client.get("/audit?action=baixou").text
    by_user = web.client.get("/audit?user=Ana@Barboza.com.br&library=DP").text
    assert "ponto.xlsx" in by_user and "nf.pdf" not in by_user
    by_name = web.client.get("/audit?q=PONTO").text
    assert "ponto.xlsx" in by_name and "nf.pdf" not in by_name
    old = web.client.get("/audit?start=2000-01-01").text
    assert "antigo.pdf" in old


def test_htmx_request_returns_only_table(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    partial = web.client.get("/audit?action=abriu", headers={"HX-Request": "true"}).text
    assert "<table" in partial and "<html" not in partial


def test_invalid_filters_are_rejected(web: Web) -> None:
    web.login_manager_a()
    assert web.client.get("/audit?action=apagou").status_code == 422
    assert web.client.get("/audit?start=ontem").status_code == 422
    assert web.client.get("/audit?q=" + "x" * 201).status_code == 422


def test_csv_export_contains_only_installation_events(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    response = web.client.get("/audit.xlsx?start=2000-01-01")
    assert response.status_code == 200
    assert response.headers["content-type"] == XLSX_MEDIA_TYPE
    assert xlsx_rows(response.content)[0][:3] == ["Data e hora", "Ação", "Usuário"]
    text = xlsx_text(response.content)
    assert "Período: 01/01/2000 a" in text
    assert "nf.pdf" in text and "antigo.pdf" in text
    assert "plano-secreto" not in text and "zeca@" not in text


def test_file_history_and_other_tenant_404(web: Web) -> None:
    ids = _seed(web)
    web.login_manager_a()
    page = web.client.get(f"/audit/events/{ids['a1']}")
    assert page.status_code == 200
    assert "ana@barboza.com.br" in page.text and "bruno@barboza.com.br" in page.text  # mesmo arquivo
    assert "2 evento(s)" in page.text
    assert web.client.get(f"/audit/events/{ids['b1']}").status_code == 404
    assert web.client.get("/audit/events/999999").status_code == 404


def test_query_parameters_cannot_switch_tenant(web: Web) -> None:
    _seed(web)
    web.login_lab()
    for qs in (f"tenant_id={web.tenant_b}", f"tid={web.tenant_b}"):
        for path in ("/audit", "/audit.xlsx"):
            assert "plano-secreto" not in web.client.get(f"{path}?{qs}&start=2000-01-01").text


def test_filter_options_do_not_leak_other_tenant(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    page = web.client.get("/audit").text
    assert "Rival" not in page and "Segredo" not in page


def test_requires_login(web: Web) -> None:
    web.client.cookies.clear()
    response = web.client.get("/audit", follow_redirects=False)
    assert response.status_code in (302, 303, 401)


def _wait_audit_job(web: Web) -> JobRun:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with web.database.session() as s:
            job = s.scalars(select(JobRun).where(JobRun.job == JOB_AUDIT).order_by(JobRun.id.desc())).first()
            if job and job.status != "running":
                return job
        time.sleep(0.05)
    raise AssertionError("coleta de auditoria não terminou")


def test_manual_collection_runs_for_installation_tenant(web: Web) -> None:
    web.factory.gateways[TENANT_A].roles = web.factory.gateways[TENANT_A].roles | {
        "AuditLogsQuery-SharePoint.Read.All"}
    web.login_lab()
    token = web.csrf("/audit")
    response = web.client.post(f"/audit/collect?tenant_id={web.tenant_b}", data={"tenant_id": web.tenant_b},
                               headers={"X-CSRF-Token": token})
    assert response.status_code == 200
    job = _wait_audit_job(web)
    assert job.tenant_id == web.tenant_a
    assert job.status == "success"
    assert job.trigger == "manual"
    with web.database.session() as s:
        assert s.scalars(select(AuditLog).where(AuditLog.action == "audit.collect_manual")).first() is not None
    assert web.client.get("/audit/collect/status").status_code == 200


def test_manual_collection_without_permission_shows_notice_to_staff(web: Web) -> None:
    web.login_lab()
    token = web.csrf("/audit")
    web.client.post("/audit/collect", headers={"X-CSRF-Token": token})
    assert _wait_audit_job(web).status == "skipped"
    assert "AuditLogsQuery-SharePoint.Read.All" in web.client.get("/audit").text
    web.login_manager_a()
    assert "AuditLogsQuery-SharePoint.Read.All" not in web.client.get("/audit").text


def test_collect_requires_csrf(web: Web) -> None:
    web.login_manager_a()
    assert web.client.post("/audit/collect").status_code == 403


def test_manager_cooldown_applies_to_audit(web: Web) -> None:
    web.login_manager_a()
    token = web.csrf("/audit")
    web.client.post("/audit/collect", headers={"X-CSRF-Token": token})
    _wait_audit_job(web)
    second = web.client.post("/audit/collect", headers={"X-CSRF-Token": token})
    assert "menos de 15 minutos" in second.text


def test_outside_sites_notice_only_for_staff(web: Web) -> None:
    other = "https://barboza.sharepoint.com/sites/arquivo-digital-nuvem"
    with web.database.session() as s:
        s.add(JobRun(tenant_id=web.tenant_a, job=JOB_AUDIT, trigger="manual", status="success",
                     details={"outside_monitored_sites": 370, "outside_sites": {other: 370}}))
        s.commit()
    web.login_lab()
    page = web.client.get("/audit").text
    assert "370 evento(s) ficaram de fora" in page and f"{other} (370)" in page
    web.login_manager_a()
    assert "ficaram de fora" not in web.client.get("/audit").text


def test_filter_uploaded(web: Web) -> None:
    _seed(web)
    web.login_manager_a()
    page = web.client.get("/audit?action=enviou").text
    assert "novo-contrato.pdf" in page and "carla@" in page and "Enviou" in page
    assert "ponto.xlsx" not in page


def test_move_shows_destination_and_delete_filter(web: Web) -> None:
    with web.database.session() as s:
        moved = _event(web.tenant_a, "m1", "FileMoved", "ana@barboza.com.br", "Fiscal/rascunho.pdf")
        moved.audit_data = {"DestinationRelativeUrl": "Fiscal/Empresas/ACME/2026", "DestinationFileName": "rascunho.pdf"}
        gone = _event(web.tenant_a, "x1", "FolderRecycled", "bruno@barboza.com.br", "Fiscal/Empresas/Velha")
        s.add_all([moved, gone])
        s.commit()
    web.login_manager_a()
    page = web.client.get("/audit").text
    assert "para Fiscal/Empresas/ACME/2026/rascunho.pdf" in page
    assert "Moveu/renomeou" in page and "Criou pasta" in page  # totais de todas as ações
    deleted = web.client.get("/audit?action=excluiu").text
    assert "Mandou pasta para a lixeira" in deleted and "rascunho.pdf" not in deleted
    assert "Fiscal/Empresas/ACME/2026/rascunho.pdf" in xlsx_text(web.client.get("/audit.xlsx").content)
