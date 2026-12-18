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
    # Bruno: 17 dias > 10, mas recebe e-mails, então "Só recebe" (Inativo é só quem nem recebe)
    page = web.client.get("/usage/users", params={"status": "Só recebe"}).text
    assert "Bruno Lima" in page and "Ana Souza" not in page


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
        job = s.scalars(select(JobRun).where(JobRun.tenant_id == web.tenant_a,
                                             JobRun.job == "usage_collection")).one()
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
        runs = s.scalars(select(JobRun).where(JobRun.trigger == "scheduled",
                                              JobRun.job == "usage_collection")).all()
    assert sorted(r.tenant_id for r in runs) == sorted([web.tenant_a, web.tenant_b, web.tenant_a])
    assert all(r.status == "success" for r in runs)


def test_classify_boundary() -> None:
    ref = date(2026, 12, 12)
    assert service.classify(date(2026, 11, 12), ref, 30) == "Ativo"  # exatamente 30 dias
    assert service.classify(date(2026, 11, 11), ref, 30) == "Inativo"
    assert service.classify(None, ref, 30) == "Inativo"


def test_classify_receive_only() -> None:
    ref = date(2026, 12, 14)
    assert service.classify(date(2026, 12, 1), ref, 30, received=900) == service.STATUS_ACTIVE
    assert service.classify(date(2026, 11, 10), ref, 30, received=944) == service.STATUS_RECEIVE_ONLY
    assert service.classify(None, ref, 30, received=6) == service.STATUS_RECEIVE_ONLY
    assert service.classify(None, ref, 30, received=0) == service.STATUS_INACTIVE


def _set_received(web: Web, upn: str, count: int) -> None:
    from app.modules.usage.models import UsageSnapshot
    with web.database.session() as s:
        user = s.scalar(select(M365User).where(M365User.tenant_id == web.tenant_a, M365User.upn == upn))
        snap = s.scalar(select(UsageSnapshot).where(UsageSnapshot.user_id == user.id,
                                                    UsageSnapshot.service == "email"))
        snap.metrics = {**snap.metrics, "Receive Count": count}
        s.commit()


def test_receive_only_status_in_list_overview_and_xlsx(web: Web) -> None:
    _set_received(web, "carla@barboza.com.br", 944)
    with web.database.session() as s:
        data = service.overview(s, web.tenant_a, 30)
    assert (data.inactive, data.receive_only) == (1, 1)
    web.login_manager_a()
    listing = web.client.get("/usage/users", params={"status": "Só recebe"}).text
    assert "Carla Dias" in listing and "Diego Rocha" not in listing and "pill-info" in listing
    assert "Recebeu 944 e-mails" in listing
    assert "1 só recebe" in web.client.get("/usage").text
    rows = xlsx_rows(web.client.get("/usage/users.xlsx", params={"status": "Só recebe"}).content)
    assert [r[0] for r in rows[1:]] == ["Carla Dias"] and rows[1][-1] == "Só recebe"


def test_unknown_status_filter_is_rejected(web: Web) -> None:
    web.login_manager_a()
    assert web.client.get("/usage/users", params={"status": "Qualquer"}).status_code == 422


def _add_login(web: Web, upn: str, *, days_ago: int, success: bool = True, record: str = "r1") -> None:
    from datetime import UTC, datetime, timedelta

    from app.modules.security.models import SignInEvent
    with web.database.session() as s:
        s.add(SignInEvent(tenant_id=web.tenant_a, record_id=record, user_upn=upn, success=success,
                          occurred_at=datetime.now(UTC) - timedelta(days=days_ago)))
        s.commit()


def test_recent_successful_login_counts_as_activity(web: Web) -> None:
    _add_login(web, "Diego@Barboza.com.br", days_ago=2)
    with web.database.session() as s:
        rows, _ = service.user_rows(s, web.tenant_a, 30)
    diego = next(r for r in rows if r.name == "Diego Rocha")
    assert diego.status == service.STATUS_ACTIVE and diego.last_login is not None
    assert diego.last_any == diego.last_login


def test_failed_login_or_other_tenant_user_does_not_count(web: Web) -> None:
    _add_login(web, "diego@barboza.com.br", days_ago=1, success=False)
    with web.database.session() as s:
        rows, _ = service.user_rows(s, web.tenant_a, 30)
    diego = next(r for r in rows if r.name == "Diego Rocha")
    assert diego.status == service.STATUS_INACTIVE and diego.last_login is None


def test_receive_only_is_kept_when_there_is_no_login(web: Web) -> None:
    _set_received(web, "carla@barboza.com.br", 944)
    with web.database.session() as s:
        rows, _ = service.user_rows(s, web.tenant_a, 30)
    assert next(r for r in rows if r.name == "Carla Dias").status == service.STATUS_RECEIVE_ONLY


def test_login_column_in_listing_and_xlsx(web: Web) -> None:
    web.login_manager_a()
    assert "Último login" in web.client.get("/usage/users").text
    header = xlsx_rows(web.client.get("/usage/users.xlsx").content)[0]
    assert "Último login" in header
