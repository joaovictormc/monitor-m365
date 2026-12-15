"""Interpreta o caminho do arquivo de um registro de auditoria do SharePoint.

Pela documentação do schema de auditoria, ObjectId é o caminho completo do arquivo e equivale a
SiteUrl + SourceRelativeUrl + SourceFileName. Na Barboza cada setor é uma biblioteca do site central.
Empresa e Ano, abaixo da biblioteca:
- dentro de uma pasta de empresas (EMPRESAS, Empresas INATIVAS...): a pasta seguinte é a empresa e o
  primeiro ano (4 dígitos) depois dela é o ano. Ex.: EMPRESAS/ACME/ALVARÁS/2027 -> ACME, 2027;
- sem pasta de empresas, {Empresa}/{Ano}/... na raiz da biblioteca (estrutura da migração do servidor de
  arquivos). Ex.: V L MACIEL/2024/DPTO FISCAL -> V L MACIEL, 2024.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

# Pasta que agrupa empresas: "Empresas", "EMPRESAS", "Empresas INATIVAS"... (não "EMPRESAS REUNIDAS LTDA")
COMPANIES_FOLDER_RE = re.compile(r"^empresas( (ativas|inativas|baixadas|encerradas))?$", re.IGNORECASE)
YEAR_RE = re.compile(r"^(19|20)\d{2}$")


@dataclass(frozen=True)
class FileLocation:
    site_url: str | None
    library: str | None
    folder_path: str | None
    file_name: str | None
    company: str | None
    year: str | None


def data_get(data: dict[str, Any], key: str) -> Any:
    """Lê uma chave do auditData sem depender de maiúsculas/minúsculas (o formato não é documentado)."""
    if key in data:
        return data[key]
    lowered = key.lower()
    for k, v in data.items():
        if k.lower() == lowered:
            return v
    return None


def _norm(url: str) -> str:
    return unquote(url).rstrip("/")


def site_root(url: str) -> str:
    """Raiz do site a partir de qualquer endereço dele.

    https://org.sharepoint.com/sites/X/SitePages/Home.aspx -> https://org.sharepoint.com/sites/X
    (o mesmo para /teams/X). Fora de /sites e /teams, fica só o host (site raiz).
    """
    parsed = urlparse(url.strip())
    if not parsed.scheme or not parsed.netloc:
        return _norm(url.strip())
    parts = [p for p in unquote(parsed.path).split("/") if p]
    if len(parts) >= 2 and parts[0].lower() in ("sites", "teams"):
        return f"{parsed.scheme}://{parsed.netloc.lower()}/{parts[0].lower()}/{parts[1]}"
    return f"{parsed.scheme}://{parsed.netloc.lower()}"


def matching_site(object_id: str, monitored_sites: list[str]) -> str | None:
    """Site monitorado que contém o arquivo (o mais específico), ou None."""
    target = _norm(object_id).lower()
    best: str | None = None
    for site in monitored_sites:
        prefix = site_root(site)
        if target == prefix.lower() or target.startswith(prefix.lower() + "/"):
            if best is None or len(prefix) > len(best):
                best = prefix
    return best


def site_of(object_id: str, data: dict[str, Any]) -> str | None:
    """Site do arquivo: SiteUrl do auditData ou, sem ele, a raiz tirada do caminho."""
    from_data = data_get(data, "SiteUrl")
    if isinstance(from_data, str) and from_data:
        return _norm(from_data)
    parsed = urlparse(_norm(object_id))
    return site_root(object_id) if parsed.scheme and parsed.netloc else None


def parse_location(object_id: str, data: dict[str, Any], monitored_sites: list[str], *,
                   is_folder: bool = False) -> FileLocation:
    """Para pasta, o nome é o da própria pasta e ela também conta para biblioteca, Empresa e Ano."""
    site = matching_site(object_id, monitored_sites)
    if site is None:
        site = site_of(object_id, data)

    full = _norm(object_id)
    relative = full[len(site):] if site and full.lower().startswith(site.lower()) else ""
    segments = [s for s in relative.split("/") if s]
    file_name = None if is_folder else data_get(data, "SourceFileName")
    if not isinstance(file_name, str) or not file_name:
        file_name = segments[-1] if segments else None
    parents = segments[:-1] if segments else []
    folders = segments if is_folder else parents
    library = folders[0] if folders else None
    company, year = _company_and_year(folders[1:])
    return FileLocation(
        site_url=site,
        library=library,
        folder_path="/".join(parents) or None,
        file_name=file_name,
        company=company,
        year=year,
    )


def _is_year(name: str) -> bool:
    return bool(YEAR_RE.match(name))


def _first_year(folders: list[str]) -> str | None:
    return next((name for name in folders if _is_year(name)), None)


def _company_and_year(folders: list[str]) -> tuple[str | None, str | None]:
    """folders: pastas abaixo da biblioteca, em ordem."""
    for index, name in enumerate(folders):
        if COMPANIES_FOLDER_RE.match(name.strip()):
            rest = folders[index + 1:]
            if not rest:
                return None, None
            if _is_year(rest[0]):  # ex.: Empresas INATIVAS/2024/DPTO FISCAL
                return None, rest[0]
            return rest[0], _first_year(rest[1:])
    if len(folders) >= 2 and not _is_year(folders[0]) and _is_year(folders[1]):
        return folders[0], folders[1]
    return None, None
