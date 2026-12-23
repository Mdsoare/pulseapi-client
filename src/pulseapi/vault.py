"""Cofre local criptografado (AES-256-GCM / PBKDF2-HMAC-SHA256) para coleções de requisições."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .security import SecurityValidationError, sanitize_headers, validate_method

MAGIC_HEADER = b"PULSEVLT1"
SALT_SIZE = 16
NONCE_SIZE = 12
PBKDF2_ITERATIONS = 480_000


class VaultError(RuntimeError):
    """Erro ao ler, descriptografar ou salvar o cofre de coleções."""


@dataclass
class SavedRequest:
    """Item de uma coleção salva no cofre local."""

    name: str
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    allow_private_networks: bool = False

    def validate(self) -> None:
        if not self.name or not self.name.strip():
            raise SecurityValidationError("Nome da requisição salva não pode ser vazio.")
        self.method = validate_method(self.method)
        self.headers = sanitize_headers(self.headers)


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase or len(passphrase) < 8:
        raise VaultError("A senha do cofre deve ter pelo menos 8 caracteres.")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def save_collection(path: str | Path, items: list[SavedRequest], passphrase: str) -> None:
    """Salva uma lista de requisições em arquivo JSON envelope criptografado com AES-256-GCM."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise VaultError(
            "Dependência 'cryptography' não instalada. Instale com: pip install 'pulseapi-client[crypto]'"
        ) from exc

    for item in items:
        item.validate()

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = _derive_key(passphrase, salt)

    plaintext = json.dumps([asdict(i) for i in items], ensure_ascii=False).encode("utf-8")
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, MAGIC_HEADER)

    envelope = {
        "format": MAGIC_HEADER.decode("ascii"),
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass


def load_collection(path: str | Path, passphrase: str) -> list[SavedRequest]:
    """Carrega e autentica uma coleção criptografada."""
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise VaultError(
            "Dependência 'cryptography' não instalada. Instale com: pip install 'pulseapi-client[crypto]'"
        ) from exc

    target = Path(path)
    if not target.exists():
        raise VaultError(f"Arquivo de cofre não encontrado: {target}")

    try:
        envelope: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
        if envelope.get("format") != MAGIC_HEADER.decode("ascii"):
            raise VaultError("Formato de cofre inválido ou corrompido.")
        salt = base64.b64decode(envelope["salt"])
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
    except (KeyError, ValueError, json.JSONDecodeError) as exc:
        raise VaultError("Envelope do cofre inválido.") from exc

    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, MAGIC_HEADER)
    except InvalidTag as exc:
        raise VaultError("Senha incorreta ou arquivo adulterado (falha de autenticação GCM).") from exc

    raw_items = json.loads(plaintext.decode("utf-8"))
    items = [SavedRequest(**entry) for entry in raw_items]
    for item in items:
        item.validate()
    return items
