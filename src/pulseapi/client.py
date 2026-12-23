"""Motor HTTP/HTTPS nativo (stdlib) com métricas de latência e overview de cabeçalhos."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .security import (
    DEFAULT_TIMEOUT_SEC,
    MAX_RESPONSE_BYTES,
    SecurityValidationError,
    sanitize_headers,
    validate_method,
    validate_timeout,
    validate_url,
)


@dataclass(frozen=True)
class PulseResponse:
    """Representação estruturada da resposta HTTP."""

    url: str
    method: str
    status_code: int
    reason: str
    elapsed_ms: float
    headers: dict[str, str]
    security_headers_overview: dict[str, str]
    body_preview: str
    body_bytes: int
    truncated: bool = False
    error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


SECURITY_HEADERS_CHECK = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cache-Control",
    "Server",
)


def _build_security_overview(headers: dict[str, str]) -> dict[str, str]:
    lower_map = {k.lower(): v for k, v in headers.items()}
    return {h: lower_map.get(h.lower(), "Ausente") for h in SECURITY_HEADERS_CHECK}


def _format_body(raw_bytes: bytes, content_type: str) -> str:
    text = raw_bytes.decode("utf-8", errors="replace")
    if "json" in content_type.lower():
        try:
            parsed = json.loads(text)
            return json.dumps(parsed, indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            pass
    return text


def send_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    allow_private_networks: bool = False,
    verify_tls: bool = True,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> PulseResponse:
    """Executa uma requisição HTTP/HTTPS segura com limite de tempo e tamanho."""
    clean_method = validate_method(method)
    clean_url = validate_url(url, allow_private_networks=allow_private_networks)
    clean_timeout = validate_timeout(timeout)
    clean_headers = sanitize_headers(headers)

    clean_headers.setdefault("User-Agent", "PulseAPI/3.0")

    payload: bytes | None = None
    if body is not None and clean_method not in {"GET", "HEAD", "OPTIONS", "TRACE"}:
        payload = body.encode("utf-8") if isinstance(body, str) else body

    req = urllib.request.Request(
        url=clean_url,
        data=payload,
        headers=clean_headers,
        method=clean_method,
    )

    ssl_context = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()  # nosec B323

    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=clean_timeout, context=ssl_context) as resp:  # nosec B310
            raw = resp.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            elapsed_ms = (time.perf_counter() - start) * 1000
            resp_headers = dict(resp.headers.items())
            content_type = resp_headers.get("Content-Type", "")
            return PulseResponse(
                url=clean_url,
                method=clean_method,
                status_code=resp.status,
                reason=getattr(resp, "reason", ""),
                elapsed_ms=round(elapsed_ms, 2),
                headers=resp_headers,
                security_headers_overview=_build_security_overview(resp_headers),
                body_preview=_format_body(raw, content_type),
                body_bytes=len(raw),
                truncated=truncated,
            )
    except urllib.error.HTTPError as exc:
        raw = exc.read(max_bytes + 1) if exc.fp else b""
        truncated = len(raw) > max_bytes
        if truncated:
            raw = raw[:max_bytes]
        elapsed_ms = (time.perf_counter() - start) * 1000
        resp_headers = dict(exc.headers.items()) if exc.headers else {}
        content_type = resp_headers.get("Content-Type", "")
        return PulseResponse(
            url=clean_url,
            method=clean_method,
            status_code=exc.code,
            reason=str(exc.reason),
            elapsed_ms=round(elapsed_ms, 2),
            headers=resp_headers,
            security_headers_overview=_build_security_overview(resp_headers),
            body_preview=_format_body(raw, content_type),
            body_bytes=len(raw),
            truncated=truncated,
        )
    except SecurityValidationError:
        raise
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return PulseResponse(
            url=clean_url,
            method=clean_method,
            status_code=0,
            reason="NETWORK_ERROR",
            elapsed_ms=round(elapsed_ms, 2),
            headers={},
            security_headers_overview={},
            body_preview="",
            body_bytes=0,
            error=str(exc),
        )
