import base64
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .auth import private_file, write_private
from .errors import IntegrityError

SUITE = "X25519-HKDF-SHA256-AES-256-GCM/v1"
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def decode(value: str, *, size: int | None = None, maximum: int = 1040) -> bytes:
    if not isinstance(value, str) or len(value) > (maximum * 4 + 2) // 3:
        raise ValueError()
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if encode(raw) != value or len(raw) > maximum or (size is not None and len(raw) != size):
        raise ValueError()
    return raw


@dataclass(frozen=True, repr=False)
class Recipient:
    private_key: X25519PrivateKey = field(repr=False)

    @classmethod
    def create(cls, path):
        private_key = X25519PrivateKey.generate()
        write_private(Path(path), private_key.private_bytes_raw())
        return cls(private_key)

    @classmethod
    def from_file(cls, path):
        try:
            return cls(X25519PrivateKey.from_private_bytes(private_file(Path(path), 32)))
        except ValueError:
            raise IntegrityError("Invalid activation recipient key") from None

    @property
    def public_key(self) -> str:
        return encode(self.private_key.public_key().public_bytes_raw())

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.private_key.public_key().public_bytes_raw()).hexdigest()

    def decrypt(self, reply: dict, package_id: str, manifest_digest: str) -> tuple[str, bytes]:
        try:
            version = reply["index_key_version"]
            wrapped = reply["wrapped_material"]
            if (reply["package_id"] != package_id or not VERSION.fullmatch(version)
                    or wrapped["suite"] != SUITE):
                raise ValueError()
            sender = decode(wrapped["sender_public_key"], size=32)
            nonce = decode(wrapped["nonce"], size=12)
            associated = json.dumps([SUITE, package_id, manifest_digest, version, self.public_key,
                                     encode(sender)], separators=(",", ":")).encode()
            shared = self.private_key.exchange(X25519PublicKey.from_public_bytes(sender))
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                       info=b"Geo KYC index activation v1\x00" + associated).derive(shared)
            material = AESGCM(key).decrypt(nonce, decode(wrapped["ciphertext"]), associated)
            validate_index_key(material)
        except (KeyError, TypeError, ValueError, InvalidTag):
            raise IntegrityError("Invalid or mismatched index activation envelope") from None
        return version, material


def validate_index_key(material: bytes) -> None:
    if not 32 <= len(material) <= 1024 or any(not 33 <= byte <= 126 for byte in material):
        raise IntegrityError("Invalid index key format")
