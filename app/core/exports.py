"""Exportação CSV comum aos módulos (Excel em pt-BR: ponto e vírgula e BOM UTF-8)."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable, Sequence

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: str) -> str:
    """Evita injeção de fórmula ao abrir o CSV em planilhas."""
    return f"'{value}" if value[:1] in FORMULA_PREFIXES else value


def to_csv(header: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";", lineterminator="\r\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow([csv_safe(v) if isinstance(v, str) else ("" if v is None else v) for v in row])
    return "﻿" + buffer.getvalue()
