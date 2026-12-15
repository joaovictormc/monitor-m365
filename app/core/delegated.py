"""Token delegado do técnico da LAB para as alterações do módulo 3.

As alterações (remover acesso de item, incluir/remover membro de grupo) são feitas com a conta de quem
clica, não com o aplicativo: o Microsoft 365 só deixa fazer o que aquela conta já pode fazer.

- O técnico autoriza com um login extra da Microsoft (mesmo redirect URI do login).
- O token fica só na memória do servidor (o app roda com 1 processo), indexado por uma chave aleatória
  guardada na sessão; nunca vai para o cookie. Some no logout, no novo login e ao expirar.
- O refresh token não é guardado: ao expirar (cerca de 1 hora), o painel pede a autorização de novo.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass

from azure.core.credentials import AccessToken

GRAPH_RESOURCE = "https://graph.microsoft.com"
# Permissões delegadas (conferidas na documentação do Graph):
# - Files.ReadWrite.All: listar (GET .../permissions) e remover (DELETE .../permissions/{id}) acessos de item;
# - Sites.Read.All: localizar o site pelo endereço (GET /sites/{host}:/{caminho});
# - GroupMember.ReadWrite.All: incluir/remover membro (POST/DELETE /groups/{id}/members/.../$ref).
DELEGATED_SCOPES = [f"{GRAPH_RESOURCE}/Files.ReadWrite.All", f"{GRAPH_RESOURCE}/Sites.Read.All",
                    f"{GRAPH_RESOURCE}/GroupMember.ReadWrite.All"]


def delegated_scope_names() -> list[str]:
    return [scope.rsplit("/", 1)[1] for scope in DELEGATED_SCOPES]


# Margem para não usar um token que expira no meio da ação
EXPIRY_MARGIN_SECONDS = 120
MAX_TOKENS = 200


@dataclass(frozen=True)
class DelegatedToken:
    access_token: str
    expires_at: int
    oid: str
    tid: str
    username: str

    def __repr__(self) -> str:  # nunca expor o token em log
        return f"DelegatedToken(oid={self.oid!r}, username={self.username!r}, expires_at={self.expires_at})"

    def is_valid(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) < self.expires_at - EXPIRY_MARGIN_SECONDS


class StaticTokenCredential:
    """TokenCredential que devolve o token delegado já obtido (o SDK chama get_token a cada requisição)."""

    def __init__(self, token: DelegatedToken) -> None:
        self._token = token

    def get_token(self, *scopes: str, **kwargs: object) -> AccessToken:
        return AccessToken(self._token.access_token, self._token.expires_at)


class DelegatedTokenStore:
    """Tokens delegados em memória, por chave aleatória da sessão."""

    def __init__(self, max_tokens: int = MAX_TOKENS) -> None:
        self._tokens: dict[str, DelegatedToken] = {}
        self._lock = threading.Lock()
        self._max = max_tokens

    def put(self, token: DelegatedToken) -> str:
        key = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            if len(self._tokens) >= self._max:
                # Descarta o que expira primeiro
                oldest = min(self._tokens, key=lambda k: self._tokens[k].expires_at)
                self._tokens.pop(oldest)
            self._tokens[key] = token
        return key

    def get(self, key: str | None, oid: str) -> DelegatedToken | None:
        """Só devolve o token válido da mesma conta logada."""
        if not key:
            return None
        with self._lock:
            self._purge()
            token = self._tokens.get(key)
            if token is None:
                return None
            if not token.is_valid() or token.oid != oid:
                self._tokens.pop(key, None)
                return None
            return token

    def discard(self, key: str | None) -> None:
        if key:
            with self._lock:
                self._tokens.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._tokens)

    def _purge(self) -> None:
        now = time.time()
        for key in [k for k, t in self._tokens.items() if not t.is_valid(now)]:
            self._tokens.pop(key)
