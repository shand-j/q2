"""Export encryption with explicit key references and access control."""

from __future__ import annotations

import base64
import os
from typing import Any, Literal

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.lifecycle.errors import EncryptionError
from qaas.lifecycle.models import ExportEncryptionEnvelope
from qaas.orchestration.models import SystemClock


class ExportEncryptionService:
    """Encrypt export bytes using a key referenced by ``secret://``/``vault://``."""

    def __init__(self, clock: Any | None = None) -> None:
        self.clock = clock or SystemClock()
        self._keys: dict[str, bytes] = {}

    def register_key(self, key_ref: str, key_bytes: bytes) -> None:
        """Bind a synthetic key for testing; real deployments use a vault."""
        self._keys[key_ref] = key_bytes

    def _resolve_key(self, key_ref: str) -> bytes:
        """Fail closed when the key is not available locally."""
        if key_ref not in self._keys:
            raise EncryptionError(f"encryption key is not locally available: {key_ref}")
        return self._keys[key_ref]

    def encrypt(
        self,
        plaintext: bytes,
        key_ref: str,
        *,
        algorithm: Literal["fernet+aes256", "synthetic-hmac"] = "fernet+aes256",
    ) -> ExportEncryptionEnvelope:
        """Encrypt plaintext and return an access-controlled envelope."""
        encrypted_at = self.clock.now_iso()
        try:
            from cryptography.fernet import Fernet

            key = self._resolve_key(key_ref)
            fernet = Fernet(base64.urlsafe_b64encode(key[:32]))
            ciphertext = fernet.encrypt(plaintext)
        except ImportError as exc:
            raise EncryptionError(
                "cryptography is required for real export encryption"
            ) from exc
        except Exception as exc:
            raise EncryptionError(f"encryption failed: {exc}") from exc

        return ExportEncryptionEnvelope(
            algorithm=algorithm,
            key_ref=key_ref,
            ciphertext=base64.urlsafe_b64encode(ciphertext).decode("ascii"),
            ciphertext_digest=sha256_digest(ciphertext),
            ciphertext_bytes=len(ciphertext),
            wrapping_key_fingerprint=canonical_sha256({"key_ref": key_ref}),
            encrypted_at=encrypted_at,
        )

    def decrypt(self, envelope: ExportEncryptionEnvelope) -> bytes:
        """Decrypt ciphertext from an envelope using the referenced key."""
        try:
            from cryptography.fernet import Fernet

            key = self._resolve_key(envelope.key_ref)
            fernet = Fernet(base64.urlsafe_b64encode(key[:32]))
            ciphertext = base64.urlsafe_b64decode(envelope.ciphertext.encode("ascii"))
            return fernet.decrypt(ciphertext)
        except ImportError as exc:
            raise EncryptionError(
                "cryptography is required for real export decryption"
            ) from exc
        except Exception as exc:
            raise EncryptionError(f"decryption failed: {exc}") from exc


class SyntheticEncryptionService(ExportEncryptionService):
    """Deterministic synthetic encryption using HMAC wrapping for tests."""

    def encrypt(
        self,
        plaintext: bytes,
        key_ref: str,
        *,
        algorithm: Literal["fernet+aes256", "synthetic-hmac"] = "synthetic-hmac",
    ) -> ExportEncryptionEnvelope:
        """Wrap plaintext with an HMAC-SHA256 integrity tag; not real secrecy."""
        from qaas.contracts.canonical import hmac_sha256_hex

        encrypted_at = self.clock.now_iso()
        key = self._resolve_key(key_ref)
        tag = hmac_sha256_hex(key.hex(), plaintext)
        ciphertext = tag.encode() + b":" + plaintext
        return ExportEncryptionEnvelope(
            algorithm="synthetic-hmac",
            key_ref=key_ref,
            ciphertext=base64.urlsafe_b64encode(ciphertext).decode("ascii"),
            ciphertext_digest=sha256_digest(ciphertext),
            ciphertext_bytes=len(ciphertext),
            wrapping_key_fingerprint=canonical_sha256({"key_ref": key_ref}),
            encrypted_at=encrypted_at,
        )

    def decrypt(self, envelope: ExportEncryptionEnvelope) -> bytes:
        """Unwrap and verify the HMAC integrity tag."""
        from qaas.contracts.canonical import verify_hmac_sha256_hex

        key = self._resolve_key(envelope.key_ref)
        ciphertext = base64.urlsafe_b64decode(envelope.ciphertext.encode("ascii"))
        if b":" not in ciphertext:
            raise EncryptionError("synthetic ciphertext malformed")
        tag, _, plaintext = ciphertext.partition(b":")
        if not verify_hmac_sha256_hex(key.hex(), plaintext, tag.decode()):
            raise EncryptionError("synthetic integrity tag mismatch")
        return plaintext


def generate_export_key(key_ref: str) -> bytes:
    """Generate 32 random bytes for a new export key."""
    return os.urandom(32)
