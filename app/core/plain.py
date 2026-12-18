"""Linguagem simples para os alertas: nomes amigáveis dos serviços da Microsoft e rótulo do texto original."""

from __future__ import annotations

SERVICE_NAMES = {
    "exchange online": "E-mail (Exchange Online)",
    "microsoft teams": "Teams",
    "sharepoint online": "SharePoint (sites e arquivos da equipe)",
    "onedrive for business": "OneDrive (arquivos pessoais)",
    "microsoft 365 suite": "Microsoft 365 (conjunto de serviços)",
    "microsoft 365 apps": "Aplicativos do Office (Word, Excel...)",
    "microsoft entra": "Login e contas (Entra)",
    "identity service": "Login e contas",
    "planner": "Planner (tarefas)",
    "microsoft intune": "Gerenciamento de dispositivos (Intune)",
    "dynamics 365 apps": "Dynamics 365",
    "power bi": "Power BI (relatórios)",
    "microsoft bookings": "Bookings (agendamentos)",
    "microsoft forms": "Forms (formulários)",
    "microsoft stream": "Stream (vídeos)",
}


def friendly_service(name: str | None) -> str:
    """Nome do serviço em português simples; se não conhecido, devolve o nome original."""
    cleaned = (name or "").strip()
    return SERVICE_NAMES.get(cleaned.lower(), cleaned or "serviço da Microsoft")


def original_text(text: str | None) -> str:
    """Rótulo do texto que a Microsoft envia em inglês, para quem quiser conferir."""
    cleaned = (text or "").strip()
    return f'Texto original da Microsoft (em inglês): "{cleaned}"' if cleaned else ""
