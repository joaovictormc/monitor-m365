"""Carga do certificado do app (arquivo local em desenvolvimento, Azure Key Vault em produção).

O mesmo certificado serve para:
- autenticação de aplicativo no Graph (azure-identity CertificateCredential), por cliente;
- login OIDC do dashboard (msal ConfidentialClientApplication).
Nunca usamos client secret.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from app.core.config import CertSource, Settings


class CertificateError(RuntimeError):
    pass


@dataclass(frozen=True)
class CertificateMaterial:
    private_key_pem: bytes
    certificate_pem: bytes
    thumbprint_sha1: str
    thumbprint_sha256: str

    @property
    def combined_pem(self) -> bytes:
        """Chave + certificado num único PEM (formato aceito pelo azure-identity)."""
        return self.private_key_pem + self.certificate_pem


def _from_private_key_and_cert(private_key, cert: x509.Certificate) -> CertificateMaterial:  # type: ignore[no-untyped-def]
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return CertificateMaterial(
        private_key_pem=key_pem,
        certificate_pem=cert.public_bytes(serialization.Encoding.PEM),
        thumbprint_sha1=cert.fingerprint(hashes.SHA1()).hex().upper(),  # noqa: S324 - thumbprint, não segurança
        thumbprint_sha256=cert.fingerprint(hashes.SHA256()).hex().upper(),
    )


def parse_certificate(data: bytes, password: str | None = None) -> CertificateMaterial:
    """Aceita PEM (chave + certificado) ou PFX/PKCS#12 (binário ou base64)."""
    pwd = password.encode() if password else None
    if b"-----BEGIN" in data:
        try:
            private_key = serialization.load_pem_private_key(data, password=pwd)
            cert = x509.load_pem_x509_certificate(data)
        except ValueError as exc:
            raise CertificateError(f"PEM inválido: precisa conter chave privada e certificado ({exc})") from exc
        return _from_private_key_and_cert(private_key, cert)

    raw = data
    try:
        raw = base64.b64decode(data, validate=True)
    except ValueError:
        pass  # já é binário
    try:
        private_key, cert, _chain = pkcs12.load_key_and_certificates(raw, pwd)
    except ValueError as exc:
        raise CertificateError(f"PFX inválido ou senha incorreta ({exc})") from exc
    if private_key is None or cert is None:
        raise CertificateError("PFX sem chave privada ou sem certificado")
    return _from_private_key_and_cert(private_key, cert)


def _load_from_file(path: str, password: str | None) -> CertificateMaterial:
    file = Path(path)
    if not file.is_file():
        raise CertificateError(f"Arquivo de certificado não encontrado: {path}")
    return parse_certificate(file.read_bytes(), password)


def _load_from_keyvault(vault_url: str, cert_name: str) -> CertificateMaterial:
    # Import tardio: só necessário em produção.
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.secrets import SecretClient

    # Um certificado do Key Vault expõe a chave privada pelo "secret" de mesmo nome
    # (content type application/x-pkcs12 em base64 ou application/x-pem-file).
    client = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())
    secret = client.get_secret(cert_name)
    if not secret.value:
        raise CertificateError(f"Segredo '{cert_name}' vazio no Key Vault")
    return parse_certificate(secret.value.encode())


def load_certificate(settings: Settings) -> CertificateMaterial:
    if settings.cert_source is CertSource.KEYVAULT:
        return _load_from_keyvault(settings.keyvault_url or "", settings.keyvault_cert_name or "")
    return _load_from_file(settings.cert_path or "", settings.cert_password)
