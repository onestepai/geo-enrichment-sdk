from contextlib import closing, contextmanager
from dataclasses import dataclass
import fcntl
import gzip
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile

from .activation import Recipient, validate_index_key
from .auth import private_file, write_private
from .client import Client
from .errors import GeoKycError, IntegrityError
from .package import (SHA256, Package, SigningKey, country_code, encode_json, package_parts, read_small, safe_member,
                      verify_package, verify_signed_manifest)

TABLE = "embedding_result_entity"
MAX_ROW = 14 * 1024 * 1024
MAX_ROWS = 5_000_000
RELEASE_KEY = re.compile(r"[a-f0-9]{32}")
OBJECT_ID = re.compile(r"[1-9][0-9]{0,23}")
COPY_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)")
ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}


@dataclass(frozen=True)
class InstalledPackage:
    package_id: str
    country: str
    version: str
    manifest_digest: str
    index_key_version: str


def copy_text(value: str) -> str:
    """Decode the PostgreSQL COPY text format used by the delivery exporter."""
    def convert(match):
        sequence = match[1]
        if sequence.startswith("x") and len(sequence) > 1:
            return chr(int(sequence[1:], 16))
        if sequence[0] in "01234567":
            return chr(int(sequence, 8))
        return ESCAPES.get(sequence, sequence)
    return COPY_ESCAPE.sub(convert, value)


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    stat = path.stat()
    if path.is_symlink() or not path.is_dir() or stat.st_uid != os.getuid() or stat.st_mode & 0o077:
        raise GeoKycError("The local SDK storage directory must be private (0700)")
    return path


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _namespace(manifest):
    namespace = manifest["identity"]["namespace"]
    if not isinstance(namespace, str) or not SHA256.fullmatch(namespace):
        raise ValueError()
    return namespace


def _reference_rows(directory, manifest):
    namespace = _namespace(manifest)
    schema_bytes = read_small(safe_member(directory, "schema_manifest.json"))
    if hashlib.sha256(schema_bytes).hexdigest() != manifest["schema"]["manifest_sha256"]:
        raise ValueError()
    columns = [row[1] for row in json.loads(schema_bytes)["metadata"]["columns"] if row[0] == TABLE]
    row_id, description, fingerprint = map(columns.index, ("id", "entity_object_description", "fingerprint"))
    descriptor = manifest["tables"][TABLE]
    count = descriptor["rows"]
    if type(count) is not int or not 0 <= count <= MAX_ROWS:
        raise ValueError()
    digest = hashlib.sha256()
    consumed = 0
    with gzip.open(safe_member(directory, descriptor["file"]), "rb") as source:
        while line := source.readline(MAX_ROW + 1):
            if len(line) > MAX_ROW or not line.endswith(b"\n") or consumed == count:
                raise ValueError()
            digest.update(line)
            consumed += 1
            fields = line[:-1].decode().split("\t")
            if len(fields) != len(columns) or not OBJECT_ID.fullmatch(fields[row_id]):
                raise ValueError()
            if not fields[fingerprint].startswith("geo-reference:"):
                yield fields[row_id], None, None
                continue
            row = json.loads(copy_text(fields[description]))
            key = row["key"]
            if (row["schema"] != "geo_reference_v1" or row["namespace"] != namespace
                    or not isinstance(key, str) or len(key) > 1000):
                raise ValueError()
            expected = f"geo-reference:{namespace}:" + hashlib.sha256(key.encode()).hexdigest()
            if not hmac.compare_digest(expected, fields[fingerprint]):
                raise ValueError()
            yield fields[row_id], key, encode_json(row["value"]).decode()
    if consumed != count or digest.hexdigest() != descriptor["sha256"]:
        raise ValueError()


@contextmanager
def _new_index(destination):
    path = destination / "reference.sqlite3"
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    with closing(sqlite3.connect(path)) as database:
        yield database


def _build(package: Package, manifest: dict, destination: Path) -> None:
    try:
        with _new_index(destination) as database:
            database.execute("CREATE TABLE reference (key TEXT PRIMARY KEY, value TEXT NOT NULL, object_id TEXT NOT NULL) WITHOUT ROWID")
            database.execute("CREATE TABLE metadata (manifest_digest TEXT NOT NULL)")
            database.execute("INSERT INTO metadata VALUES (?)", (package.manifest_digest,))
            database.executemany("INSERT INTO reference VALUES (?,?,?)",
                                 ((key, value, object_id) for object_id, key, value in _reference_rows(package.directory, manifest)
                                  if key is not None))
            if not database.execute("SELECT 1 FROM reference LIMIT 1").fetchone():
                raise ValueError()
            database.commit()
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, RecursionError):
        raise IntegrityError("Could not build a validated local reference index") from None


def _deleted_ids(directory, descriptor):
    count = descriptor["rows"]
    if type(count) is not int or not 0 <= count <= MAX_ROWS:
        raise ValueError()
    with gzip.open(safe_member(directory, descriptor["file"]), "rb") as source:
        for _ in range(count):
            line = source.readline(26).decode("ascii")
            if not line.endswith("\n") or not OBJECT_ID.fullmatch(line[:-1]):
                raise ValueError()
            yield (line[:-1],)
        if source.read(1):
            raise ValueError()


def _apply_delta(package, manifest, destination, previous):
    try:
        with _new_index(destination) as database:
            cache = previous / "reference.sqlite3"
            with closing(sqlite3.connect(cache.as_uri() + "?mode=ro", uri=True)) as source:
                if source.execute("SELECT manifest_digest FROM metadata").fetchall() != [(manifest["base_package_id"],)]:
                    raise ValueError()
                source.backup(database)
            database.execute("CREATE INDEX IF NOT EXISTS reference_object_id ON reference(object_id)")
            database.execute("CREATE TEMP TABLE incoming (object_id TEXT PRIMARY KEY, key TEXT, value TEXT) WITHOUT ROWID")
            database.execute("CREATE TEMP TABLE retired (object_id TEXT PRIMARY KEY) WITHOUT ROWID")
            database.executemany("INSERT INTO incoming VALUES (?,?,?)", _reference_rows(package.directory, manifest))
            if descriptor := manifest.get("deleted", {}).get(TABLE):
                database.executemany("INSERT INTO retired VALUES (?)", _deleted_ids(package.directory, descriptor))
            database.execute("DELETE FROM reference WHERE object_id IN (SELECT object_id FROM retired UNION SELECT object_id FROM incoming)")
            database.execute("""INSERT INTO reference SELECT key,value,object_id FROM incoming
                                WHERE key IS NOT NULL AND object_id NOT IN (SELECT object_id FROM retired)""")
            database.execute("UPDATE metadata SET manifest_digest=?", (package.manifest_digest,))
            database.commit()
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, RecursionError):
        raise IntegrityError("Could not build a validated local delta index") from None


class Store:
    """Private, country-scoped installs with atomic activation of new versions."""

    def __init__(self, directory):
        path = Path(directory).expanduser().absolute()
        self.root = _private_dir(path).resolve()

    @contextmanager
    def _locked(self, country: str):
        directory = _private_dir(self.root / country)
        lock = os.open(directory / "install.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield directory
        finally:
            os.close(lock)

    def _current(self, country: str):
        country = country_code(country)
        directory = self.root / country
        marker = directory / "current"
        if not marker.exists():
            return None
        try:
            key = private_file(marker, 32).decode("ascii")
            if not RELEASE_KEY.fullmatch(key):
                raise ValueError()
            root = directory / "versions" / key
            meta = json.loads(private_file(root / "installed.json", 4096))
            installed = InstalledPackage(**meta)
            if package_parts(installed.package_id) != (country, installed.version) or installed.country != country:
                raise ValueError()
            return root, installed
        except (ValueError, TypeError, OSError, GeoKycError):
            raise IntegrityError("Invalid local installation metadata") from None

    def installed(self, country: str) -> InstalledPackage | None:
        current = self._current(country)
        return current[1] if current else None

    def _install(self, location, package, manifest, key_version, material, *, previous=None):
        from .offline import LocalGeoKyc

        validate_index_key(material)
        versions = _private_dir(location / "versions")
        slot = secrets.token_hex(16)
        installed = InstalledPackage(package.package_id, package.country, package.version,
                                     package.manifest_digest, key_version)
        with tempfile.TemporaryDirectory(prefix=".install-", dir=versions) as temporary:
            staged = Path(temporary)
            if previous is None:
                _build(package, manifest, staged)
            else:
                _apply_delta(package, manifest, staged, previous)
            write_private(staged / "index.key", material)
            write_private(staged / "installed.json", encode_json(vars(installed)))
            LocalGeoKyc(staged, installed).validate()
            os.replace(staged, versions / slot)
        _sync_dir(versions)
        pending = location / (".current-" + slot)
        try:
            write_private(pending, slot.encode())
            os.replace(pending, location / "current")
            _sync_dir(location)
        finally:
            pending.unlink(missing_ok=True)
        return installed

    def _install_from_platform(self, client, package_id, signing_key, recipient, location):
        _, version = package_parts(package_id)
        download = _private_dir(_private_dir(location / "downloads") / version)
        package, manifest = client._download_verified(package_id, download, signing_key)
        key_version, material = client.activate(package, recipient)
        return self._install(location, package, manifest, key_version, material)

    def install(self, client: Client, package_id: str, *, signing_key: SigningKey,
                recipient: Recipient) -> InstalledPackage:
        country, _ = package_parts(package_id)
        with self._locked(country) as location:
            return self._install_from_platform(client, package_id, signing_key, recipient, location)

    def install_local(self, package_id: str, package_directory, *, signing_key: SigningKey,
                      index_key_file) -> InstalledPackage:
        """Install a signed full package and separately provisioned index material."""
        country, _ = package_parts(package_id)
        with self._locked(country) as location:
            package, manifest, _ = verify_package(Path(package_directory), package_id, signing_key)
            material = private_file(Path(index_key_file), 1024).rstrip(b"\r\n")
            return self._install(location, package, manifest, "operator", material)

    def apply_delta_local(self, package_id: str, delta_directory, *, signing_key: SigningKey,
                          index_key_file) -> InstalledPackage:
        """Apply an independently provisioned signed delta to its exact installed base."""
        country, version = package_parts(package_id)
        directory = Path(delta_directory).resolve()
        with self._locked(country) as location:
            current = self._current(country)
            if current is None:
                raise GeoKycError("Install the full base release before applying a delta")
            previous, installed = current
            manifest, checksums = verify_signed_manifest(directory, signing_key)
            try:
                target_digest = manifest["target_package_id"]
                if (manifest["kind"] != "delta" or manifest["countries"] != [country]
                        or manifest["target_version"] != version or not SHA256.fullmatch(target_digest)
                        or manifest["base_version"] != installed.version or version == installed.version
                        or manifest["base_package_id"] != installed.manifest_digest
                        or target_digest == installed.manifest_digest):
                    raise ValueError()
                changed = manifest["tables"][TABLE]
                if changed["file_sha256"] != checksums[changed["file"]]:
                    raise ValueError()
                if deleted := manifest.get("deleted", {}).get(TABLE):
                    if deleted["file_sha256"] != checksums[deleted["file"]] or deleted["file"] == changed["file"]:
                        raise ValueError()
            except (KeyError, TypeError, ValueError, AttributeError):
                raise IntegrityError("Signed delta does not match the installed base or requested target") from None
            package = Package(package_id, country, version, target_digest, directory)
            material = private_file(Path(index_key_file), 1024).rstrip(b"\r\n")
            return self._install(location, package, manifest, "operator", material, previous=previous)

    def update(self, client: Client, country: str, *, signing_key: SigningKey,
               recipient: Recipient) -> InstalledPackage:
        country = country_code(country)
        with self._locked(country) as location:
            current = self.installed(country)
            if current is None:
                raise GeoKycError("Install an explicit full package before requesting an update")
            plan = client.updates(country, current.version)
            if plan.get("kind") == "none" and plan.get("version") == current.version:
                return current
            package_id = plan.get("package_id")
            if plan.get("kind") != "full" or not isinstance(package_id, str):
                raise GeoKycError("Install an authorized full release for this update plan")
            if package_parts(package_id) != (country, plan.get("version")):
                raise IntegrityError("Update plan has the wrong country or version")
            return self._install_from_platform(client, package_id, signing_key, recipient, location)

    def open(self, country: str):
        from .offline import LocalGeoKyc

        current = self._current(country)
        if not current:
            raise GeoKycError("No local package is installed for this country")
        return LocalGeoKyc(*current)
