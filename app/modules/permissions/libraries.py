"""Nome atual de cada biblioteca, a partir dos eventos da própria biblioteca no log.

O endereço da biblioteca (ex.: "Contbil", "Arquivo Digital") é a chave usada nos módulos 2 e 3; o nome exibido
vem de SourceRelativeUrl dos eventos com ItemType=DocumentLibrary (ex.: "Contábil"). Vale o mais recente: se a
biblioteca foi renomeada, aparece o nome novo. Sem evento da biblioteca no log, fica o endereço.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.permissions.models import PermissionEvent


def library_titles(db: Session, tenant_id: int) -> dict[str, str]:
    rows = db.execute(select(PermissionEvent.library, PermissionEvent.item_path).where(
        PermissionEvent.tenant_id == tenant_id, PermissionEvent.item_type == "DocumentLibrary",
        PermissionEvent.library.is_not(None), PermissionEvent.item_path.is_not(None))
        .order_by(PermissionEvent.occurred_at, PermissionEvent.id))
    titles: dict[str, str] = {}
    for address, title in rows:
        if "/" not in title:
            titles[address] = title
    return titles


def renamed(address: str | None, title: str | None) -> bool:
    """True quando o nome é outro, e não só o endereço sem acento (ex.: Contbil x Contábil não conta)."""
    if not address or not title:
        return False
    return _letters(address) != _letters(title)


def _letters(value: str) -> str:
    """O SharePoint tira as letras acentuadas do endereço ("Contábil" vira "Contbil"): compara só o resto."""
    return "".join(c for c in value if c.isascii() and c.isalnum()).lower()
