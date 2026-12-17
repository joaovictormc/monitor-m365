"""Moldura visual (identidade LAB): logo, navegação com a seção atual e recursos servidos pelo próprio app."""

from __future__ import annotations

import io
import re

from openpyxl import load_workbook

from app.core.exports import FILTER_BUTTON_WIDTH, Column, Report, to_xlsx
from tests.conftest import Web


def _current(html: str) -> list[str]:
    return re.findall(r'<a href="([^"]+)" aria-current="page">', html)


def test_topbar_marks_current_section(web: Web) -> None:
    web.login_lab()
    assert _current(web.client.get("/usage").text) == ["/usage"]
    assert _current(web.client.get("/usage/users").text) == ["/usage/users"]
    assert _current(web.client.get("/audit").text) == ["/audit"]
    assert _current(web.client.get("/admin").text) == ["/admin"]


def test_manager_sees_brand_without_settings(web: Web) -> None:
    web.login_manager_a()
    html = web.client.get("/usage").text
    assert '/static/lab-mark-dark.svg' in html and 'href="/admin"' not in html
    assert "Gestor" in html and "Técnico LAB" not in html


def test_brand_assets_are_served_locally(web: Web) -> None:
    # A CSP só aceita 'self': fonte e logo não podem vir de CDN
    for path, kind in [("/static/fonts/montserrat-latin-wght.woff2", "font/woff2"),
                       ("/static/lab-mark-dark.svg", "image/svg+xml"), ("/static/lab-favicon.svg", "image/svg+xml")]:
        response = web.client.get(path)
        assert response.status_code == 200, path
        assert response.headers["content-type"].startswith(kind), path
    css = web.client.get("/static/app.css").text
    assert "https://" not in css


def test_xlsx_columns_fit_header_and_filter_button():
    header = "Última atividade: E-mail"
    content = to_xlsx(Report("T", "Cliente"), [Column(header, width=8), Column("Ano", width=7)], [["x", "2026"]])
    ws = load_workbook(io.BytesIO(content)).active
    assert ws.column_dimensions["A"].width >= len(header) + FILTER_BUTTON_WIDTH
    assert ws.column_dimensions["B"].width == 7


def test_xlsx_number_column_converts_digit_text_only():
    content = to_xlsx(Report("T", "Cliente"), [Column("Ano", kind="number")], [["2026"], ["=1+1"], [None]])
    ws = load_workbook(io.BytesIO(content)).active
    assert ws["A7"].value == 2026 and ws["A7"].data_type == "n"
    assert ws["A8"].value == "=1+1" and ws["A8"].data_type == "s"
    assert ws["A9"].value is None
