"""Interpretação do caminho do arquivo (biblioteca, pasta, Empresa e Ano)."""

from __future__ import annotations

from app.modules.audit.paths import data_get, matching_site, parse_location, site_root

SITE = "https://barboza.sharepoint.com/sites/Central"


def test_parses_library_company_and_year() -> None:
    loc = parse_location(f"{SITE}/Fiscal/Empresas/Padaria Pão Bom/2026/Janeiro/NF 123.pdf", {}, [SITE])
    assert loc.site_url == SITE
    assert loc.library == "Fiscal"
    assert loc.company == "Padaria Pão Bom"
    assert loc.year == "2026"
    assert loc.folder_path == "Fiscal/Empresas/Padaria Pão Bom/2026/Janeiro"
    assert loc.file_name == "NF 123.pdf"


def test_url_encoded_path_and_case_insensitive_site() -> None:
    object_id = "https://barboza.sharepoint.com/sites/central/Contabil/Empresas/ACME%20Ltda/2025/balanco.xlsx"
    loc = parse_location(object_id, {}, [SITE + "/"])
    assert loc.library == "Contabil"
    assert loc.company == "ACME Ltda"
    assert loc.year == "2025"


def test_without_year_folder_year_is_empty() -> None:
    loc = parse_location(f"{SITE}/DP/Empresas/ACME/Folha/recibo.pdf", {}, [SITE])
    assert loc.company == "ACME"
    assert loc.year is None


def test_outside_companies_folder() -> None:
    loc = parse_location(f"{SITE}/Administrativo/Modelos/contrato.docx", {}, [SITE])
    assert loc.library == "Administrativo"
    assert loc.company is None and loc.year is None


def test_file_name_from_audit_data_wins() -> None:
    loc = parse_location(f"{SITE}/Fiscal/a.pdf", {"sourcefilename": "Nome Real.pdf"}, [SITE])
    assert loc.file_name == "Nome Real.pdf"


def test_without_monitored_site_uses_site_url_or_sites_prefix() -> None:
    loc = parse_location("https://barboza.sharepoint.com/sites/Outro/Docs/x.pdf", {}, [])
    assert loc.site_url == "https://barboza.sharepoint.com/sites/Outro"
    assert loc.library == "Docs"
    loc = parse_location("https://barboza.sharepoint.com/sites/Outro/Docs/x.pdf",
                         {"SiteUrl": "https://barboza.sharepoint.com/sites/Outro/"}, [])
    assert loc.site_url == "https://barboza.sharepoint.com/sites/Outro"


def test_monitored_site_matches_by_site_root() -> None:
    # Endereço da página inicial (o erro real da primeira coleta): os arquivos do site precisam casar
    home = SITE + "/SitePages/Home.aspx"
    assert matching_site(f"{SITE}/Documentos Compartilhados/a.pdf", [home]) == SITE
    assert matching_site("https://barboza.sharepoint.com/sites/CentralX/Lib/a.pdf", [SITE]) is None
    loc = parse_location(f"{SITE}/Fiscal/Empresas/ACME/2026/nf.pdf", {}, [home])
    assert (loc.site_url, loc.library, loc.company) == (SITE, "Fiscal", "ACME")


def test_site_root() -> None:
    assert site_root(SITE + "/SitePages/Home.aspx") == SITE
    assert site_root(SITE + "/Shared%20Documents/Forms/AllItems.aspx?x=1") == SITE
    assert site_root("https://Barboza.SharePoint.com/Sites/Central/") == "https://barboza.sharepoint.com/sites/Central"
    assert site_root("https://barboza.sharepoint.com/teams/TI/Lists/x") == "https://barboza.sharepoint.com/teams/TI"
    assert site_root("https://barboza.sharepoint.com/SitePages/Home.aspx") == "https://barboza.sharepoint.com"


def test_data_get_is_case_insensitive() -> None:
    assert data_get({"SiteUrl": "x"}, "siteurl") == "x"
    assert data_get({}, "SiteUrl") is None



def _cy(path: str) -> tuple[str | None, str | None]:
    loc = parse_location(f"{SITE}/{path}", {}, [SITE])
    return loc.company, loc.year


def test_year_found_deeper_after_company() -> None:
    assert _cy("Societrio/EMPRESAS/EMPRESA MODELO/ALVARÁS/AMBIENTAL/2027/05/alvara.pdf") == ("EMPRESA MODELO", "2027")


def test_company_at_library_root_followed_by_year() -> None:
    # Estrutura da migração do servidor de arquivos: {Empresa}/{Ano}/DPTO .../...
    assert _cy("Documentos Compartilhados/V L MACIEL/2024/DPTO FISCAL/NOTAS/nf.xml") == ("V L MACIEL", "2024")
    assert _cy("Documentos Compartilhados/EMPRESAS REUNIDAS LTDA/2025/a.pdf") == ("EMPRESAS REUNIDAS LTDA", "2025")


def test_inactive_companies_folder() -> None:
    base = "Documentos Compartilhados/Empresas INATIVAS"
    assert _cy(f"{base}/A DA SILVA CHAVES/2024/DPTO PESSOAL/x.pdf") == ("A DA SILVA CHAVES", "2024")
    assert _cy(f"{base}/2024/DPTO FISCAL/LIVROS/x.pdf") == (None, "2024")


def test_no_company_pattern() -> None:
    assert _cy("Fiscal/Modelos/planilha.xlsx") == (None, None)
    assert _cy("Fiscal/2026/planilha.xlsx") == (None, None)
