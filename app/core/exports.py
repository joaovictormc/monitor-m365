"""Exportação para Excel (.xlsx) comum aos módulos, com o visual das telas (identidade LAB).

Topo: marca, título, cliente, filtros aplicados e quando foi gerado. Cabeçalho preto com texto branco,
fixo ao rolar e com filtro automático; datas como datas; situações e ações coloridas como nas telas.
Todo texto é gravado como texto: nada vindo dos dados vira fórmula (injeção de fórmula em planilhas).
"""

from __future__ import annotations

import io
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Literal

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

XLSX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

# Paleta da LAB e cores de estado das telas (app/static/app.css), sem o "#"
RED, BLACK, WHITE, INK, MUTED, LINE = "E8263D", "070707", "FEFEFE", "212121", "6B6B6B", "E3E3E1"
TONES: dict[str, tuple[str, str]] = {  # tom: (texto, fundo)
    "ok": ("166B40", "E6F4EC"), "warn": ("9A5800", "FDF1DC"), "bad": ("C8102E", "FCE9EB"),
    "info": ("24527A", "E7EFF7"), "neutral": ("3F3F3F", "ECECEA"),
}
DATE_FORMAT = "dd/mm/yyyy"
DATETIME_FORMAT = "dd/mm/yyyy hh:mm"
HEADER_ROW = 6  # linhas 1 a 5: marca, título, cliente, filtros e geração
# Título em negrito ocupa um pouco mais que um caractere da largura padrão,
# e o botão do filtro automático cobre cerca de 3 caracteres.
HEADER_CHAR_WIDTH = 1.15
FILTER_BUTTON_WIDTH = 3


@dataclass(frozen=True)
class Column:
    header: str
    width: float = 18
    kind: Literal["text", "date", "datetime", "number"] = "text"
    tone: Callable[[object], str | None] | None = None  # valor -> chave de TONES


@dataclass(frozen=True)
class Report:
    title: str  # ex.: "Usuários"
    tenant: str
    filters: Sequence[tuple[str, str]] = field(default_factory=tuple)  # (rótulo, valor) só dos filtros usados
    generated_by: str | None = None


def tone_by_value(mapping: dict[str, str]) -> Callable[[object], str | None]:
    return lambda value: mapping.get(value) if isinstance(value, str) else None


def _clean(value: object) -> object:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        return ILLEGAL_CHARACTERS_RE.sub("", value)
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.replace(tzinfo=None)  # o Excel não guarda fuso: o valor já vem no horário do cliente
    return value


def _describe(filters: Sequence[tuple[str, str]]) -> str:
    used = [f"{label}: {value}" for label, value in filters if value]
    return " · ".join(used) if used else "Sem filtros"


def to_xlsx(report: Report, columns: Sequence[Column], rows: Iterable[Sequence[object]],
            *, now: datetime | None = None) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = report.title[:31]
    ws.sheet_view.showGridLines = False
    last_col = get_column_letter(len(columns))
    generated = (now or datetime.now()).strftime("%d/%m/%Y %H:%M")

    ws["A1"] = "LAB Tecnologia e Inovação · Monitor M365"
    ws["A1"].font = Font(bold=True, size=9, color=RED)
    ws["A2"] = report.title
    ws["A2"].font = Font(bold=True, size=16, color=BLACK)
    ws["A3"] = report.tenant
    ws["A3"].font = Font(bold=True, size=11, color=INK)
    ws["A4"] = _describe(report.filters)
    ws["A5"] = f"Gerado em {generated}" + (f" por {report.generated_by}" if report.generated_by else "")
    for ref in ("A4", "A5"):
        ws[ref].font = Font(size=9, color=MUTED)
    for row in range(1, 6):
        ws.cell(row, 1).data_type = "s"
    ws.row_dimensions[2].height = 24

    header_fill = PatternFill("solid", fgColor=BLACK)
    accent = Side(style="medium", color=RED)
    for index, column in enumerate(columns, start=1):
        cell = ws.cell(HEADER_ROW, index, column.header)
        cell.data_type = "s"
        cell.font = Font(bold=True, color=WHITE, size=10)
        cell.fill = header_fill
        cell.alignment = Alignment(vertical="center", horizontal="right" if column.kind == "number" else "left")
        cell.border = Border(bottom=accent)
        ws.column_dimensions[get_column_letter(index)].width = _column_width(column)
    ws.row_dimensions[HEADER_ROW].height = 22

    line = Border(bottom=Side(style="thin", color=LINE))
    body = Font(size=10, color=INK)
    count = 0
    for count, values in enumerate(rows, start=1):
        r = HEADER_ROW + count
        for index, (column, raw) in enumerate(zip(columns, values, strict=True), start=1):
            value = _clean(raw)
            if column.kind == "number" and isinstance(value, str) and value.isdigit():
                value = int(value)  # ex.: o ano "2026" vira número, sem o aviso de texto do Excel
            cell = ws.cell(r, index, value)
            if isinstance(value, str):
                cell.data_type = "s"  # nunca fórmula, mesmo começando com "=", "+", "-" ou "@"
            cell.font = body
            cell.border = line
            cell.alignment = Alignment(vertical="top", wrap_text=column.kind == "text")
            if column.kind == "date" and isinstance(value, date):
                cell.number_format = DATE_FORMAT
            elif column.kind == "datetime" and isinstance(value, datetime):
                cell.number_format = DATETIME_FORMAT
            tone = column.tone(value) if column.tone and value is not None else None
            if tone in TONES:
                text, fill = TONES[tone]
                cell.font = Font(size=10, bold=True, color=text)
                cell.fill = PatternFill("solid", fgColor=fill)

    if count == 0:
        ws.cell(HEADER_ROW + 1, 1, "Nenhum registro com os filtros aplicados.").font = Font(italic=True, color=MUTED)
    ws.freeze_panes = f"A{HEADER_ROW + 1}"
    ws.auto_filter.ref = f"A{HEADER_ROW}:{last_col}{HEADER_ROW + max(count, 1)}"
    ws.print_title_rows = f"{HEADER_ROW}:{HEADER_ROW}"
    ws.page_setup.orientation = "landscape"
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    wb.properties.creator = "LAB Tecnologia e Inovação"
    wb.properties.title = f"{report.title} · {report.tenant}"

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def _column_width(column: Column) -> float:
    """Largura que mostra o título inteiro ao lado do botão do filtro automático."""
    return max(column.width, len(column.header) * HEADER_CHAR_WIDTH + FILTER_BUTTON_WIDTH)


def xlsx_filename(prefix: str, *parts: object) -> str:
    return "-".join([prefix, *(str(p) for p in parts if p)]) + ".xlsx"
