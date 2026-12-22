from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time

from .errors import GeoKycError

ACCESS_KEY = re.compile(r"[a-f0-9]{12}")
ACCOUNT = re.compile(r"acct_[a-f0-9]{16}")
SECRET = re.compile(r"[A-Za-z0-9_-]{32,128}")


def private_file(path: Path, limit: int) -> bytes:
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as source:
            import stat
            metadata = os.fstat(source.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                    or metadata.st_mode & 0o077):
                raise GeoKycError("Private files must be owned by the caller and mode 0600 or stricter")
            data = source.read(limit + 1)
        if len(data) > limit:
            raise GeoKycError("Private file exceeds the expected size")
        return data
    except OSError:
        raise GeoKycError("Could not read a private file") from None


def write_private(path: Path, content: bytes) -> None:
    temporary = path.with_name("." + path.name + "." + secrets.token_hex(12))
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@dataclass(frozen=True)
class Credentials:
    access_key_id: str
    secret_access_key: str = field(repr=False)
    account_id: str | None = None

    def __post_init__(self):
        if not ACCESS_KEY.fullmatch(self.access_key_id) or not SECRET.fullmatch(self.secret_access_key):
            raise GeoKycError("Invalid Geo KYC AK/SK format")
        if self.account_id is not None and not ACCOUNT.fullmatch(self.account_id):
            raise GeoKycError("Invalid Geo KYC account identifier")

    @classmethod
    def from_env(cls):
        return cls(os.getenv("GEO_KYC_ACCESS_KEY_ID", ""),
                   os.getenv("GEO_KYC_SECRET_ACCESS_KEY", ""),
                   os.getenv("GEO_KYC_DELIVERY_ACCOUNT") or None)

    @classmethod
    def from_file(cls, path):
        try:
            value = json.loads(private_file(Path(path), 8192))
            return cls(value["access_key_id"], value["secret_access_key"], value.get("account_id") or None)
        except (KeyError, TypeError, ValueError, AttributeError):
            raise GeoKycError("Invalid Geo KYC credential file") from None

    def sign(self, method: str, path: str, query: str = "", body: bytes = b"", *,
             timestamp: int | None = None, nonce: str | None = None) -> dict[str, str]:
        when = str(int(time.time()) if timestamp is None else timestamp)
        nonce = nonce if nonce is not None else secrets.token_urlsafe(24)
        canonical = "\n".join((method.upper(), path, query, when, nonce,
                               hashlib.sha256(body).hexdigest())).encode()
        headers = {
            "X-GK-Key": self.access_key_id, "X-GK-Timestamp": when, "X-GK-Nonce": nonce,
            "X-GK-Signature": hmac.digest(self.secret_access_key.encode(), canonical, "sha256").hex(),
        }
        if self.account_id is not None:
            headers["X-GK-Account"] = self.account_id
        return headers
