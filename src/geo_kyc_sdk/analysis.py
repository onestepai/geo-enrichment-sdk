"""Verified, read-only analysis overlays for offline statistical profiles."""

from copy import deepcopy
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path

from .errors import GeoKycError, IntegrityError, RuntimeUnavailable
from .package import SHA256, SigningKey, country_code, encode_json, read_small, safe_member

FORMAT = "geo-kyc-analysis-package-v1"
FILES = {"manifest.json", "schema_manifest.json", "profiles.ndjson"}
MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
CELL = 1000


@lru_cache(maxsize=1)
def public_grid_transformer():
    try:
        from pyproj import Transformer
    except ImportError:
        raise RuntimeUnavailable("Install geo-kyc-sdk[analysis] for latitude/longitude analysis lookup") from None
    return Transformer.from_crs("EPSG:4326", "ESRI:54009", always_xy=True)


class AnalysisPackage:
    """Read approved 1 km grid overlays from a trusted signed local package."""

    def __init__(self, manifest, cells, expires_at):
        self._manifest = manifest
        self._cells = cells
        self._expires_at = expires_at

    @classmethod
    def open(cls, directory: Path | str, signing_key: SigningKey, *, market: str):
        root = Path(directory).resolve()
        expected_market = country_code(market)
        checksums = signing_key.verify_checksums(root)
        try:
            if set(checksums) != FILES:
                raise ValueError()
            raw_manifest = read_small(safe_member(root, "manifest.json"))
            raw_schema = read_small(safe_member(root, "schema_manifest.json"))
            with safe_member(root, "profiles.ndjson").open("rb") as stream:
                payload = stream.read(MAX_PAYLOAD_BYTES + 1)
            if len(payload) > MAX_PAYLOAD_BYTES or any(
                hashlib.sha256(raw).hexdigest() != checksums[name]
                for name, raw in (
                    ("manifest.json", raw_manifest),
                    ("schema_manifest.json", raw_schema),
                    ("profiles.ndjson", payload),
                )
            ):
                raise ValueError()
            schema = json.loads(raw_schema)
            if schema != {
                "grid_crs": "ESRI:54009",
                "cell_m": CELL,
                "schema_version": 1,
                "payload_name": "profiles.ndjson",
                "key": ["x", "y"],
            }:
                raise ValueError()
            manifest = json.loads(raw_manifest)
            identified = hashlib.sha256(
                encode_json({k: v for k, v in manifest.items() if k != "package_id"})
            ).hexdigest()
            expires = datetime.fromisoformat(manifest["valid_until"])
            if (
                manifest["format"] != FORMAT
                or manifest["market"] != expected_market
                or manifest["package_id"] != identified
                or manifest["payload_sha256"] != checksums["profiles.ndjson"]
                or expires.tzinfo is None
                or expires <= datetime.now(timezone.utc)
                or not manifest["approval_ref"]
            ):
                raise ValueError()
            west, south, east, north = manifest["bounds"]
            if any(type(n) is not int or n % CELL for n in (west, south, east, north)) or not (
                west < east and south < north
            ):
                raise ValueError()
            sources = manifest["sources"]
            if (
                not sources
                or any(not SHA256.fullmatch(info["release_id"]) or not info["source"] for info in sources.values())
                or type(manifest["cell_count"]) is not int
                or not 1 <= manifest["cell_count"] <= 100_000
            ):
                raise ValueError()
            cells = {}
            for line in payload.splitlines():
                cell = json.loads(line)
                x, y, layers = cell["x"], cell["y"], cell["layers"]
                coords = (x, y)
                if (
                    any(type(n) is not int or n % CELL for n in coords)
                    or not (west <= x < east and south <= y < north)
                    or coords in cells
                    or not layers
                    or not set(layers) <= sources.keys()
                    or any(not isinstance(data, dict) for data in layers.values())
                ):
                    raise ValueError()
                cells[coords] = layers
            if len(cells) != manifest["cell_count"]:
                raise ValueError()
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            raise IntegrityError("Invalid, unapproved or expired offline analysis package") from None
        return cls(manifest, cells, expires)

    @property
    def manifest(self) -> dict:
        return deepcopy(self._manifest)

    def profile(self, x: int, y: int) -> dict | None:
        if datetime.now(timezone.utc) >= self._expires_at:
            raise IntegrityError("Offline analysis package has expired")
        if any(type(n) is not int or n % CELL for n in (x, y)):
            raise GeoKycError("Expected the lower-left coordinate of a 1 km Mollweide cell")
        return deepcopy(self._cells.get((x, y)))

    @staticmethod
    def cell_at(latitude: float, longitude: float) -> dict[str, int]:
        """Snap WGS84 coordinates to a 1 km grid locally before an online query."""
        if not (
            math.isfinite(latitude) and math.isfinite(longitude) and abs(latitude) <= 90 and abs(longitude) <= 180
        ):
            raise GeoKycError("Invalid WGS84 coordinate")
        x, y = public_grid_transformer().transform(longitude, latitude, errcheck=True)
        return {"x": math.floor(x / CELL) * CELL, "y": math.floor(y / CELL) * CELL}

    def profile_at(self, latitude: float, longitude: float) -> dict | None:
        return self.profile(**self.cell_at(latitude, longitude))
