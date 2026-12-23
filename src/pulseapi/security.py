"""Controles de segurança (Security-by-Design) para requisições HTTP/HTTPS."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

ALLOWED_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
)
ALLOWED_SCHEMES = frozenset({"http", "https"})

DEFAULT_TIMEOUT_SEC = 10.0
MAX_TIMEOUT_SEC = 60.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB

# Bloqueia caracteres de controle (CRLF injection) em cabeçalhos e URLs
_CRLF_RE = re.compile(r"[\r\n\x00]")


class SecurityValidationError(ValueError):
    """Exceção lançada quando uma entrada viola os guardrails de segurança."""


def validate_method(method: str) -> str:
    """Valida e normaliza o método HTTP."""
    if not isinstance(method, str):
        raise SecurityValidationError("Método HTTP inválido.")
    normalized = method.strip().upper()
    if normalized not in ALLOWED_METHODS:
        raise SecurityValidationError(
            f"Método '{normalized}' não permitido. Permitidos: {sorted(ALLOWED_METHODS)}"
        )
    return normalized


def validate_timeout(timeout: float | int) -> float:
    """Garante um timeout finito e dentro do limite rígido."""
    try:
        val = float(timeout)
    except (TypeError, ValueError) as exc:
        raise SecurityValidationError("Timeout deve ser numérico.") from exc
    if val <= 0 or val > MAX_TIMEOUT_SEC:
        raise SecurityValidationError(
            f"Timeout deve estar entre 0.1 e {MAX_TIMEOUT_SEC} segundos."
        )
    return val


def sanitize_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Remove ou rejeita cabeçalhos com injeção CRLF ou bytes nulos."""
    clean: dict[str, str] = {}
    if not headers:
        return clean
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise SecurityValidationError("Chaves e valores de cabeçalho devem ser strings.")
        if _CRLF_RE.search(key) or _CRLF_RE.search(value):
            raise SecurityValidationError(f"Possível injeção CRLF detectada no cabeçalho '{key}'.")
        k = key.strip()
        if not k:
            continue
        clean[k] = value.strip()
    return clean


def _is_blocked_ip(ip_str: str) -> bool:
    """Verifica se o endereço IP é privado, loopback, link-local ou reservado."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url(url: str, *, allow_private_networks: bool = False) -> str:
    """Valida esquema, formato e protege contra SSRF para redes internas/metadados."""
    if not isinstance(url, str):
        raise SecurityValidationError("URL inválida.")
    raw = url.strip()
    if not raw or _CRLF_RE.search(raw):
        raise SecurityValidationError("URL vazia ou contendo caracteres de controle.")

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SecurityValidationError(
            f"Esquema '{parsed.scheme}' não permitido. Utilize apenas http:// ou https://."
        )
    if not parsed.hostname:
        raise SecurityValidationError("URL sem hostname válido.")

    if not allow_private_networks:
        hostname = parsed.hostname
        try:
            addr_info = socket.getaddrinfo(hostname, None)
            for info in addr_info:
                ip_str = info[4][0]
                if _is_blocked_ip(ip_str):
                    raise SecurityValidationError(
                        f"Acesso bloqueado por política anti-SSRF ({ip_str}). "
                        "Habilite 'permitir redes privadas' apenas para testes locais confiáveis."
                    )
        except socket.gaierror:
            pass

    return raw
