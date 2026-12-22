from dataclasses import dataclass
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import GeoKycError, IntegrityError

SHA256 = re.compile(r"[a-f0-9]{64}")
PACKAGE_ID = re.compile(r"([A-Z]{2})@([A-Za-z0-9][A-Za-z0-9._-]{0,63})")
COUNTRY = re.compile(r"[A-Z]{2}")
SEGMENT = re.compile(r"[A-Za-z0-9._-]{1,200}")
CONTROL_FILES = {"checksums.sha256", "checksums.sha256.sig"}
MAX_FILES = 4096
MAX_CONTROL = 8 * 1024 * 1024


@dataclass(frozen=True)
class Package:
    package_id: str
    country: str
    version: str
    manifest_digest: str
    directory: Path


def country_code(country: str) -> str:
    upper = country.upper()
    if not COUNTRY.fullmatch(upper):
        raise GeoKycError("Expected a two-letter country code")
    return upper


def package_parts(package_id: str) -> tuple[str, str]:
    match = PACKAGE_ID.fullmatch(package_id)
    if not match:
        raise GeoKycError("Expected a full release ID in the form GB@VERSION")
    return match[1], match[2]


def encode_json(value) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def file_hash(path: Path) -> str:
    with path.open("rb") as content:
        return hashlib.file_digest(content, "sha256").hexdigest()


def safe_member(root: Path, name: str) -> Path:
    if not isinstance(name, str) or len(name) > 600:
        raise IntegrityError("Invalid package file path")
    parts = PurePosixPath(name).parts
    if (not parts or "/".join(parts) != name
            or any(part in {".", ".."} or not SEGMENT.fullmatch(part) for part in parts)):
        raise IntegrityError("Invalid package file path")
    target = root.joinpath(*parts)
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise IntegrityError("Package files must not use symbolic links")
    return target


def read_small(path: Path) -> bytes:
    try:
        with path.open("rb") as content:
            data = content.read(MAX_CONTROL + 1)
        if len(data) > MAX_CONTROL:
            raise IntegrityError("Package control file is too large")
        return data
    except OSError:
        raise IntegrityError("Could not read package control file") from None


class SigningKey:
    """An Ed25519 key obtained from an independent trusted channel."""

    def __init__(self, public_key: str):
        try:
            public = base64.b64decode(public_key.strip(), validate=True)
            self._key = Ed25519PublicKey.from_public_bytes(public)
        except (ValueError, AttributeError):
            raise IntegrityError("Expected a base64 Ed25519 signing public key") from None
        self.key_id = hashlib.sha256(public).hexdigest()[:16]

    @classmethod
    def from_file(cls, path):
        try:
            return cls(read_small(Path(path)).decode("ascii"))
        except UnicodeError:
            raise IntegrityError("Invalid signing public key file") from None

    def verify_checksums(self, directory: Path) -> dict[str, str]:
        raw = read_small(safe_member(directory, "checksums.sha256"))
        try:
            signature = json.loads(read_small(safe_member(directory, "checksums.sha256.sig")))
            if (signature["algorithm"] != "ed25519" or signature["file"] != "checksums.sha256"
                    or signature["key_id"] != self.key_id):
                raise ValueError()
            self._key.verify(base64.b64decode(signature["signature"], validate=True), raw)
            checksums = {}
            for line in raw.decode("utf-8").splitlines():
                checksum, name = line.split("  ", 1)
                if (not SHA256.fullmatch(checksum) or name in checksums or name in CONTROL_FILES
                        or len(checksums) >= MAX_FILES):
                    raise ValueError()
                safe_member(directory, name)
                checksums[name] = checksum
            if "manifest.json" not in checksums or "schema_manifest.json" not in checksums:
                raise ValueError()
        except (InvalidSignature, ValueError, TypeError, KeyError):
            raise IntegrityError("Invalid or untrusted package checksum signature") from None
        return checksums


def verify_signed_manifest(directory: Path, signing_key: SigningKey) -> tuple[dict, dict]:
    root = directory.resolve()
    checksums = signing_key.verify_checksums(root)
    try:
        for name, checksum in checksums.items():
            if file_hash(safe_member(root, name)) != checksum:
                raise IntegrityError("Package file hash mismatch")
        manifest = json.loads(read_small(safe_member(root, "manifest.json")))
        digest = manifest["package_id"]
        canonical = encode_json({key: value for key, value in manifest.items() if key != "package_id"})
        if (manifest["format"] != "geo-ks-offline-package-v1" or manifest["partial"] is not False
                or hashlib.sha256(canonical).hexdigest() != digest):
            raise ValueError()
        if manifest["schema"]["manifest_sha256"] != checksums["schema_manifest.json"]:
            raise ValueError()
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        raise IntegrityError("Invalid signed package manifest or schema") from None
    return manifest, checksums


def verify_package(directory: Path, package_id: str, signing_key: SigningKey) -> tuple[Package, dict, dict]:
    country, version = package_parts(package_id)
    manifest, checksums = verify_signed_manifest(directory, signing_key)
    try:
        declared = manifest["tables"]["embedding_result_entity"]
        if (manifest["kind"] != "full" or manifest["countries"] != [country] or manifest["version"] != version
                or declared["file_sha256"] != checksums[declared["file"]]):
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise IntegrityError("Package manifest or data does not match the selected release") from None
    return Package(package_id, country, version, manifest["package_id"], directory.resolve()), manifest, checksums
