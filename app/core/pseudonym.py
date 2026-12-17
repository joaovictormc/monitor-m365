"""Pseudonimização dos textos que vão para a IA: e-mails, endereços e nomes viram códigos.

Os códigos valem só para uma análise (cada análise cria um Pseudonymizer novo) e são desfeitos na
resposta antes de ir para a tela. O que fica: tipos de alerta, números, nomes de função e endereços IP.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

MIN_NAME_LENGTH = 4  # nomes curtos demais ("Ana") casariam com palavras comuns

_URL = r"https?://[^\s<>\"')\]]+"
_EMAIL = r"[\w.+'\-]+@[\w\-]+(?:\.[\w\-]+)+"
_CODE = re.compile(r"\[?\b(conta|pessoa|link)-(\d+)\b\]?|\[cliente\]", re.IGNORECASE)
CLIENT_CODE = "[cliente]"


class Pseudonymizer:
    def __init__(self, names: Iterable[str] = (), client_terms: Iterable[str] = ()) -> None:
        self._codes: dict[str, str] = {}      # chave normalizada -> código
        self._originals: dict[str, str] = {}  # código (sem colchetes, minúsculo) -> texto original
        terms = sorted({t.strip() for t in client_terms if t and len(t.strip()) >= MIN_NAME_LENGTH},
                       key=len, reverse=True)
        people = sorted({" ".join(n.split()) for n in names if n and len(n.strip()) >= MIN_NAME_LENGTH},
                        key=len, reverse=True)
        self._client = {t.lower() for t in terms}
        parts = [rf"(?P<url>{_URL})", rf"(?P<email>{_EMAIL})"]
        if terms:
            parts.append("(?P<client>" + "|".join(re.escape(t) for t in terms) + ")")
        if people:
            parts.append(r"(?P<name>\b(?:" + "|".join(re.escape(n) for n in people) + r")\b)")
        self._pattern = re.compile("|".join(parts), re.IGNORECASE)

    def mask(self, text: str) -> str:
        """Uma passada só: o que já virou código não é examinado de novo."""
        return self._pattern.sub(self._replace, text)

    def restore(self, text: str) -> str:
        """Desfaz os códigos que a IA repetiu na resposta; códigos desconhecidos ficam como vieram."""
        def back(match: re.Match[str]) -> str:
            if match.group(0).lower() == CLIENT_CODE:
                return self._originals.get("cliente", match.group(0))
            key = f"{match.group(1).lower()}-{match.group(2)}"
            return self._originals.get(key, match.group(0))

        return _CODE.sub(back, text)

    def _replace(self, match: re.Match[str]) -> str:
        kind = match.lastgroup or ""
        original = match.group(0)
        if kind == "client":
            self._originals.setdefault("cliente", original)
            return CLIENT_CODE
        label = {"url": "link", "email": "conta", "name": "pessoa"}[kind]
        key = f"{label}:{original.lower()}"
        if key not in self._codes:
            number = sum(1 for k in self._codes if k.startswith(f"{label}:")) + 1
            self._codes[key] = f"{label}-{number}"
            self._originals[self._codes[key]] = original
        return f"[{self._codes[key]}]"
