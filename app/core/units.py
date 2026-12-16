"""Formatação de tamanhos em português (GB binários, como a Microsoft calcula)."""

from __future__ import annotations


def format_bytes(value: int | float | None) -> str:
    if value is None:
        return "—"
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            text = f"{size:.0f}" if unit in ("B", "KB") or size >= 100 else f"{size:.1f}"
            return f"{text.replace('.', ',')} {unit}"
        size /= 1024
    return f"{value} B"  # inalcançável
