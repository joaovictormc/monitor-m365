"""Interpretação dos registros de compartilhamento e permissão do log de auditoria.

Campos usados (amostras reais da Barboza): ItemType, SourceRelativeUrl, SourceFileName, SiteUrl,
TargetUserOrGroupName, TargetUserOrGroupType, UniqueSharingId, Permission e EventData. EventData vem como
trechos de XML com entidades HTML (ex.: <PermissionsGranted>Colabora&#231;&#227;o</PermissionsGranted>).
Bibliotecas: a biblioteca é identificada pelo ENDEREÇO (primeiro trecho do caminho do objeto, ex.: "Contbil"),
que não muda quando ela é renomeada e é o mesmo usado no módulo 2. Nos eventos da própria biblioteca,
SourceRelativeUrl traz o NOME atual com acento ("Contábil"); é de lá que vem o nome exibido (libraries.py).
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from app.modules.audit.paths import data_get, site_of, site_root

EVENT_DATA_RE = re.compile(r"<(\w+)>(.*?)</\1>", re.DOTALL)
LIBRARY_ITEM_TYPES = frozenset({"File", "Folder", "DocumentLibrary"})
NO_PERMISSION = frozenset({"", "none"})


@dataclass(frozen=True)
class PermissionFields:
    site_url: str | None
    item_type: str | None
    item_path: str | None
    library: str | None
    item_name: str | None
    target_name: str | None
    target_type: str | None
    permission: str | None
    sharepoint_group: str | None
    sharing_id: str | None


def event_data(data: dict[str, Any]) -> dict[str, str]:
    """Pares de EventData, com as entidades HTML convertidas. Trechos truncados ficam de fora."""
    raw = data_get(data, "EventData")
    if not isinstance(raw, str) or not raw:
        return {}
    return {key: html.unescape(value).strip() for key, value in EVENT_DATA_RE.findall(raw)}


def parse_permission(object_id: str, data: dict[str, Any]) -> PermissionFields:
    extra = event_data(data)
    item_type = _text(data_get(data, "ItemType"))
    site = site_of(object_id, data)
    path = _item_path(object_id, data, site)
    file_name = _text(data_get(data, "SourceFileName"))
    if item_type == "File" and path and file_name and not path.endswith("/" + file_name) and path != file_name:
        path = f"{path}/{file_name}"  # registros em que SourceRelativeUrl traz só a pasta
    library = (_url_library(object_id, site) or (path.split("/", 1)[0] if path else None)
               if item_type in LIBRARY_ITEM_TYPES else None)
    name = file_name or (path.rsplit("/", 1)[-1] if path else None)
    return PermissionFields(
        site_url=site_root(site) if site else None,
        item_type=item_type,
        item_path=path,
        library=library,
        item_name=name,
        target_name=normalize_target(_text(data_get(data, "TargetUserOrGroupName"))),
        target_type=_text(data_get(data, "TargetUserOrGroupType")),
        permission=_permission(data, extra),
        sharepoint_group=extra.get("Group") or None,
        sharing_id=_text(data_get(data, "UniqueSharingId")),
    )


def normalize_target(value: str | None) -> str | None:
    """Pessoas podem vir no formato de declaração (i:0#.f|membership|fulano@org): fica o e-mail."""
    if not value:
        return None
    if "|" in value and "@" in value:
        return value.rsplit("|", 1)[-1].lower()
    return value


def _permission(data: dict[str, Any], extra: dict[str, str]) -> str | None:
    granted = extra.get("PermissionsGranted")
    if granted:
        return granted
    value = _text(data_get(data, "Permission"))
    return value if value and value.lower() not in NO_PERMISSION else None


def _item_path(object_id: str, data: dict[str, Any], site: str | None) -> str | None:
    relative = _text(data_get(data, "SourceRelativeUrl"))
    if relative:
        return unquote(relative).strip("/") or None
    if not site:
        return None
    root = site_root(site)
    target = unquote(object_id).rstrip("/")
    if target.lower().startswith(root.lower() + "/"):
        return target[len(root) + 1:] or None
    return None


def _url_library(object_id: str, site: str | None) -> str | None:
    """Primeiro trecho do caminho do objeto depois da raiz do site: o endereço da biblioteca."""
    if not site:
        return None
    root = site_root(site).lower()
    target = unquote(object_id).rstrip("/")
    if not target.lower().startswith(root + "/"):
        return None
    return target[len(root) + 1:].split("/", 1)[0] or None


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None
