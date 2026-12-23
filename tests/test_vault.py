"""Testes positivos e negativos do cofre local AES-256-GCM."""

import pytest

pytest.importorskip("cryptography")

from pulseapi.vault import SavedRequest, VaultError, load_collection, save_collection


@pytest.mark.positive
def test_vault_roundtrip_positive(tmp_path):
    vault_file = tmp_path / "colecao.pulse.enc"
    items = [
        SavedRequest(
            name="Healthcheck",
            method="GET",
            url="https://httpbin.org/get",
            headers={"Accept": "application/json"},
        )
    ]
    save_collection(vault_file, items, "SenhaForte!123")
    loaded = load_collection(vault_file, "SenhaForte!123")
    assert len(loaded) == 1
    assert loaded[0].name == "Healthcheck"
    assert loaded[0].method == "GET"


@pytest.mark.negative
def test_vault_wrong_password_negative(tmp_path):
    vault_file = tmp_path / "colecao.pulse.enc"
    save_collection(vault_file, [SavedRequest(name="A", method="GET", url="https://example.com")], "SenhaCorreta123")
    with pytest.raises(VaultError):
        load_collection(vault_file, "SenhaErrada999")


@pytest.mark.negative
def test_vault_short_password_negative(tmp_path):
    vault_file = tmp_path / "colecao.pulse.enc"
    with pytest.raises(VaultError):
        save_collection(vault_file, [], "123")
