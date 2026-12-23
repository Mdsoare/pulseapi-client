"""Testes automatizados (positivos e negativos) dos controles de segurança."""

import pytest

from pulseapi.security import (
    SecurityValidationError,
    sanitize_headers,
    validate_method,
    validate_timeout,
    validate_url,
)


@pytest.mark.positive
def test_validate_method_positive():
    assert validate_method("get") == "GET"
    assert validate_method(" POST ") == "POST"
    assert validate_method("OPTIONS") == "OPTIONS"


@pytest.mark.negative
def test_validate_method_negative():
    with pytest.raises(SecurityValidationError):
        validate_method("CONNECT_EVIL")


@pytest.mark.positive
def test_validate_timeout_positive():
    assert validate_timeout(5) == 5.0
    assert validate_timeout(60) == 60.0


@pytest.mark.negative
@pytest.mark.parametrize("bad_timeout", [0, -1, 61, 999, "abc"])
def test_validate_timeout_negative(bad_timeout):
    with pytest.raises(SecurityValidationError):
        validate_timeout(bad_timeout)


@pytest.mark.positive
def test_sanitize_headers_positive():
    assert sanitize_headers({"Accept": "application/json", "X-Test": "1"}) == {
        "Accept": "application/json",
        "X-Test": "1",
    }


@pytest.mark.negative
def test_sanitize_headers_blocks_crlf():
    with pytest.raises(SecurityValidationError):
        sanitize_headers({"X-Evil": "ok\r\nInjected: true"})


@pytest.mark.negative
@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/file",
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "",
    ],
)
def test_validate_url_negative(bad_url):
    with pytest.raises(SecurityValidationError):
        validate_url(bad_url, allow_private_networks=False)


@pytest.mark.positive
def test_validate_url_allows_localhost_when_opted_in():
    assert validate_url("http://127.0.0.1:8000/health", allow_private_networks=True) == "http://127.0.0.1:8000/health"
