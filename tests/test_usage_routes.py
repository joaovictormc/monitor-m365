"""Telas do módulo 1: visão geral, usuários (filtro, ordenação, CSV), detalhe e coleta manual."""

from __future__ import annotations

import io
import time
from datetime import date, datetime

from sqlalchemy import select

from app.core.exports import XLSX_MEDIA_TYPE, Report
from app.core.models import JobRun, Tenant
from app.modules.usage import service
from app.modules.usage.models import M365User
from tests.conftest import Web, xlsx_rows, xlsx_text


def _row_order(text: str, names: list[str]) -> list[str]:
    return sorted(names, key=text.index)


def test_overview_counts(web: Web) -> None:
    web.login_manager_a()
    page = web.client.get("/usage").text
    # referência 12/12/2026: Ana (11/12) ativa em 7 dias; Bruno (25/11) em 30; Carla (01/10) e Diego inativos
    with web.database.session() as s:
        data = service.overview(s, web.tenant_a, 30)
    assert (data.active_7, data.active_30, data.inactive, data.total_users) == (1, 2, 2, 4)
    assert (data.licenses.purchased, data.licenses.assigned) == (30, 28)
    assert "12/12/2026" in page and "1 a 2 dias de atraso" in page
    assert "28<small>/ 30</small>" in page  # FLOW_FREE (10.000 unidades) fora do total


def test_inactive_threshold_is_configurable_per_client(web: Web) -> None:
    with web.database.session() as s:
        s.get(Tenant, web.tenant_a).inactive_days = 10
        s.commit()
    web.login_manager_a()
    page = web.client.get("/usage/users?status=Inativo").text
    assert "Bruno Lima" in page and "Ana Souza" not in page  # 17 dias > 10


def test_users_filter_by_status(web: Web) -> None:
    web.login_manager_a()
    page = web.client.get("/usage/users?status=Inativo").text
    assert "Carla Dias" in page and "Diego Rocha" in page and "Ana Souza" not in page


def test_users_filter_by_department(web: Web) -> None:
    with web.database.session() as s:
        for user in s.scalars(select(M365User).where(M365User.tenant_id == web.tenant_a)):
            user.department = "Fiscal" if user.upn.startswith(("ana", "carla")) else "Pessoal"
        s.commit()
    web.login_manager_a()
    page = web.client.get("/usage/users?department=Fiscal").text
    assert "Ana Souza" in page and "Carla Dias" in page and "Bruno Lima" not in page
    assert '<option value="Pessoal"' in page


def test_users_sorting(web: Web) -> None:
    web.login_manager_a()
    names = ["Ana Souza", "Bruno Lima", "Carla Dias", "Diego Rocha"]
    asc = web.client.get("/usage/users?sort=email_last&order=asc", headers={"HX-Request": "true"}).text
    assert _row_order(asc, names) == ["Carla Dias", "Bruno Lima", "Ana Souza", "Diego Rocha"]  # vazio no fim
    desc = web.client.get("/usage/users?sort=name&order=desc").text
    assert _row_order(desc, names) == list(reversed(names))
    assert "<html" not in asc  # HTMX recebe só a tabela


def test_invalid_sort_falls_back_and_invalid_status_is_422(web: Web) -> None:
    web.login_manager_a()
    assert web.client.get("/usage/users?sort=__class__").status_code == 200
    assert web.client.get("/usage/users?status=Hacker").status_code == 422


def test_xlsx_export(web: Web) -> None:
    web.login_manager_a()
    response = web.client.get("/usage/users.xlsx?status=Ativo")
    assert response.headers["content-type"] == XLSX_MEDIA_TYPE
    assert 'attachment; filename="usuarios-' in response.headers["content-disposition"]
    rows = xlsx_rows(response.content)
    assert rows[0][:3] == ["Nome", "E-mail", "Setor"] and rows[0][-1] == "Situação"
    assert len(rows) == 3 and {r[1] for r in rows[1:]} == {"ana@barboza.com.br", "bruno@barboza.com.br"}
    ana = next(r for r in rows if r[1] == "ana@barboza.com.br")
    assert ana[3] == datetime(2026, 12, 11)  # data de verdade, não texto
    text = xlsx_text(response.content)
    assert "Barboza Contabilidade" in text and "Situação: Ativo" in text and "GestorA" in text


def test_xlsx_never_writes_formulas() -> None:
    from openpyxl import load_workbook

    row = service.UserRow(1, "=HYPERLINK(\"x\")", "a@b.com", "+cmd", {s: None for s in service.SERVICES},
                          None, "Inativo")
    content = service.export_xlsx([row], Report("Usuários", "Cliente"))
    cell = load_workbook(io.BytesIO(content)).active["A7"]
    assert cell.value == '=HYPERLINK("x")' and cell.data_type == "s"


def test_user_detail_shows_history(web: Web) -> None:
    web.login_manager_a()
    with web.database.session() as s:
        ana = s.scalar(select(M365User).where(M365User.upn == "ana@barboza.com.br"))
    page = web.client.get(f"/usage/users/{ana.id}").text
    assert "Histórico das coletas" in page and "12/12/2026" in page and "Send Count" in page


def test_concealed_names_warning(web: Web) -> None:
    with web.database.session() as s:
        s.get(Tenant, web.tenant_a).reports_names_concealed = True
        s.commit()
    web.login_manager_a()
    page = web.client.get("/usage").text
    assert ("Nomes ocultos nos relatórios. Desmarque a opção em Admin Center &gt; Configurações &gt; "
            "Configurações da organização &gt; Serviços &gt; Relatórios") in page


def test_manual_collection_from_button(web: Web) -> None:
    web.login_manager_a()
    token = web.csrf()
    response = web.client.post("/usage/collect", headers={"X-CSRF-Token": token, "HX-Request": "true"})
    assert response.status_code == 200 and "every 3s" in response.text
    deadline = time.time() + 5
    while time.time() < deadline:
        status = web.client.get("/usage/collect/status").text
        if "every 3s" not in status:
            break
        time.sleep(0.05)
    with web.database.session() as s:
        manual = s.scalars(select(JobRun).where(JobRun.trigger == "manual")).all()
    assert [(r.tenant_id, r.status, r.triggered_by) for r in manual] == [
        (web.tenant_a, "success", "gestora@aaaa.test")
    ]


def test_manager_has_cooldown_between_manual_collections(web: Web) -> None:
    web.login_manager_a()
    token = web.csrf()
    web.client.post("/usage/collect", headers={"X-CSRF-Token": token})
    deadline = time.time() + 5
    while web.client.app.state.collector.is_running(web.tenant_a) and time.time() < deadline:
        time.sleep(0.05)
    second = web.client.post("/usage/collect", headers={"X-CSRF-Token": token})
    assert "menos de 15 minutos" in second.text
    with web.database.session() as s:
        assert len(s.scalars(select(JobRun).where(JobRun.trigger == "manual")).all()) == 1


def test_manager_sees_generic_error_staff_sees_detail(web: Web) -> None:
    with web.database.session() as s:
        job = s.scalars(select(JobRun).where(JobRun.tenant_id == web.tenant_a)).first()
        job.status, job.error = "error", "GraphAuthError: AADSTS7000215 detalhe interno"
        s.commit()
    web.login_manager_a()
    page = web.client.get("/usage").text
    assert "AADSTS7000215" not in page and "A coleta não foi concluída" in page
    web.login_lab()
    assert "AADSTS7000215" in web.client.get("/usage").text


def test_scheduled_collection_covers_only_active_tenant(web: Web) -> None:
    # A fixture rodou collect_all() com A e B ativos; depois da subida só A é coletado
    import asyncio

    asyncio.run(web.client.app.state.collector.collect_all())
    with web.database.session() as s:
        runs = s.scalars(select(JobRun).where(JobRun.trigger == "scheduled")).all()
    assert sorted(r.tenant_id for r in runs) == sorted([web.tenant_a, web.tenant_b, web.tenant_a])
    assert all(r.status == "success" for r in runs)


def test_classify_boundary() -> None:
    ref = date(2026, 12, 12)
    assert service.classify(date(2026, 11, 12), ref, 30) == "Ativo"  # exatamente 30 dias
    assert service.classify(date(2026, 11, 11), ref, 30) == "Inativo"
    assert service.classify(None, ref, 30) == "Inativo"
