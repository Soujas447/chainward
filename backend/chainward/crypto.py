"""Ed25519 keys, canonical JSON, hashing and encryption at rest. No custom cryptography."""
import hashlib
import json
import os
import secrets
import time
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_keypair() -> tuple[str, str]:
    key = Ed25519PrivateKey.generate()
    return key.private_bytes_raw().hex(), key.public_key().public_bytes_raw().hex()


def fingerprint(public_key_hex: str) -> str:
    digest = sha256(bytes.fromhex(public_key_hex))[:32]
    return "SHA256:" + ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def sign(private_key_hex: str, obj) -> str:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex)).sign(canonical(obj)).hex()


def verify(public_key_hex: str, signature_hex: str, obj) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(signature_hex), canonical(obj))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _secret(configured: str, filename: str, create) -> str:
    """From the environment, or from a file created once and kept outside the database."""
    if configured:
        return configured
    path = config.VAR_DIR / filename
    config.VAR_DIR.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(create())
    except FileExistsError:
        pass
    for _ in range(200):  # another process may have created the file and not written to it yet
        if value := path.read_text().strip():
            return value
        time.sleep(0.02)
    raise RuntimeError(f"{path} is empty. Restore it from a backup, or remove it to create a new key.")


@lru_cache(maxsize=1)
def authority() -> tuple[str, str]:
    """The control plane's own signing key."""
    private = _secret(config.SIGNING_KEY, "authority.key", lambda: generate_keypair()[0])
    public = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private)).public_key().public_bytes_raw().hex()
    return private, public


def authority_sign(obj) -> str:
    return sign(authority()[0], obj)


def authority_verify(signature: str, obj) -> bool:
    return verify(authority()[1], signature, obj)


@lru_cache(maxsize=1)
def _vault() -> AESGCM:
    return AESGCM(bytes.fromhex(_secret(config.RUNTIME_KEY, "runtime.key", lambda: secrets.token_hex(32))))


def seal(secret: str, context: str) -> str:
    """AES-256-GCM, bound to its owner so a ciphertext cannot be moved to another agent."""
    nonce = secrets.token_bytes(12)
    return (nonce + _vault().encrypt(nonce, secret.encode(), context.encode())).hex()


def unseal(sealed: str, context: str) -> str:
    raw = bytes.fromhex(sealed)
    return _vault().decrypt(raw[:12], raw[12:], context.encode()).decode()
