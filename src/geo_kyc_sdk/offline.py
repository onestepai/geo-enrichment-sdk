from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hmac
import hashlib
from importlib import import_module
import json
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace
from typing import Callable, Literal

from .activation import validate_index_key
from .auth import private_file
from .errors import GeoKycError, IntegrityError, RuntimeUnavailable
from .offline_markets import GRID_MARKETS, REFERENCE_MARKETS
from .store import InstalledPackage

Precision = Literal["any", "grid100", "grid200"]


@dataclass(frozen=True, repr=False)
class RedactedAddress:
    road: str
    postcode: str
    city: str
    country: str

    def as_dict(self) -> dict[str, str]:
        return {"road": self.road, "postcode": self.postcode, "city": self.city, "country": self.country}


LocalGeocoding = Callable[[RedactedAddress], tuple[float, float] | None]


@dataclass(frozen=True)
class Region:
    area_level: str
    dataset_id: str
    grid_id: str | None
    grid_size_m: int | None


@dataclass(frozen=True)
class Resolution:
    country: str
    package_version: str
    status: str
    precision: str
    resolution_method: str
    regions: tuple[Region, ...]

    @property
    def candidate_cells(self) -> tuple[Region, ...]:
        cells = {}
        for region in self.regions:
            if region.grid_id:
                cells.setdefault((region.grid_id, region.grid_size_m), region)
        return tuple(cells.values())


@dataclass(frozen=True)
class Dimension:
    name: str
    description: str
    status: str


@dataclass(frozen=True)
class Profile:
    resolution: Resolution
    profile_status: str
    dimensions: tuple[Dimension, ...]
    grid_size_m: int | None
    fine_grid_assignment: bool | None

    @property
    def status(self) -> str:
        return self.resolution.status

    @property
    def precision(self) -> str:
        return self.resolution.precision

    @property
    def candidate_cells(self) -> tuple[Region, ...]:
        return self.resolution.candidate_cells


def _reference_store(path: Path, installed: InstalledPackage, settings, runtime_store):
    class LocalReferenceStore(runtime_store):
        backend = "signed_local_package"

        def __init__(self):
            self.settings = settings
            self.ks = SimpleNamespace(asset_name="local:" + installed.manifest_digest)
            self._connection = ContextVar("geo_kyc_local_package", default=None)

        @contextmanager
        def read_operation(self):
            if self._connection.get() is not None:
                yield
                return
            database_path = path / "reference.sqlite3"
            if database_path.is_symlink() or not database_path.is_file():
                raise IntegrityError("Local reference index is missing")
            uri = database_path.as_uri() + "?mode=ro&immutable=1"
            with closing(sqlite3.connect(uri, uri=True)) as connection:
                row = connection.execute("SELECT manifest_digest FROM metadata").fetchone()
                if row != (installed.manifest_digest,):
                    raise IntegrityError("Local index does not match its installed manifest")
                token = self._connection.set(connection)
                try:
                    yield
                finally:
                    self._connection.reset(token)

        def _references_allowed(self):
            return None

        def _read_object(self, key, entity_id=None):
            with self.read_operation():
                row = self._connection.get().execute(
                    "SELECT value, object_id FROM reference WHERE key=?", (key,)).fetchone()
                return (json.loads(row[0]), {"entityObjectId": row[1]}) if row else None

        def asset(self, name):
            pointer = super().asset(name)
            if pointer is not None or installed.country != "US" or name != "us_census_acs2024_grid1000":
                return pointer
            # The signed December US export contains equivalent manifests but
            # omits the mutable pointer. Reconstruct it only when every signed
            # manifest agrees on all data fields (derivation prose may differ).
            from onestep_geo_kyc.ks_bulk import content_key
            with self.read_operation():
                records = [(key, json.loads(value)) for key, value in self._connection.get().execute(
                    "SELECT key,value FROM reference WHERE key LIKE 'us-grid1000-manifest:%' ORDER BY key")]
            if not records:
                return None
            root, first = records[0]
            baseline = {key: value for key, value in first.items() if key != "derivation"}
            if any(content_key("us-grid1000-manifest", value) != key or
                   {field: item for field, item in value.items() if field != "derivation"} != baseline
                   for key, value in records):
                raise IntegrityError("The signed US grid has ambiguous reference versions")
            return {"manifest": root, "row_count": first["row_count"], "source_sha256": first["source_sha256"]}

    return LocalReferenceStore()


def _postal_parser(parser_class, geo_error):
    class SdkPostalParser(parser_class):
        def _parse_great_britain(self, address, country, postal_code, market):
            try:
                from postal.parser import parse_address  # noqa: F401
            except Exception:
                # Runtime 0.2.0's missing-libpostal branch can throw before
                # reaching its postcode-only fallback. Use its own postcode
                # extraction and validation for that branch.
                from onestep_geo_kyc.great_britain_national import postcode_from_address
                from onestep_geo_kyc.privacy import validate_minimized_components

                postcode = postcode_from_address(address, postal_code)
                if not postcode:
                    raise geo_error("incomplete_address", "A valid postcode is required without libpostal")
                return validate_minimized_components(
                    {"road": "", "postcode": postcode, "city": "", "country": country},
                    postcode_required=True,
                    numeric_road_allowed=market.get("numeric_road_names_allowed", False),
                    postcode_only_allowed=True,
                )
            return super()._parse_great_britain(address, country, postal_code, market)

    return SdkPostalParser()


class LocalGeoKyc:
    """In-process Geo Enrichment for one verified local country version."""

    def __init__(self, directory: Path, installed: InstalledPackage):
        reference = REFERENCE_MARKETS.get(installed.country)
        self._grid = GRID_MARKETS.get(installed.country)
        if not reference and not self._grid:
            raise RuntimeUnavailable("This market has no configured SDK offline reference strategy") from None
        try:
            import onestep_geo_kyc
            from onestep_geo_kyc import models, resolution
            from onestep_geo_kyc.addresses import AddressDimensions
            from onestep_geo_kyc.errors import GeoError
            from onestep_geo_kyc.geocoding import LocalGeocoder
            from onestep_geo_kyc.ks_repository import KnowledgeSpaceStore
            from onestep_geo_kyc.neighbor_addresses import NeighborAddressStrategy
            from onestep_geo_kyc.presentation import present_address_dimensions
            from onestep_geo_kyc.privacy import PostalParser, validate_minimized_components
            from onestep_geo_kyc.reference_data import address_digest
            from onestep_geo_kyc.service import GeoService
            from onestep_geo_kyc.settings import Policy, Settings
            from onestep_geo_kyc.street_areas import StreetAreaResolver

            if reference:
                module, strategy_prefix = reference
                index = import_module(f"onestep_geo_kyc.{module}_national")
                strategies = import_module(f"onestep_geo_kyc.{module}_resolution")
                strategy = getattr(strategies, strategy_prefix + "ReferenceStrategy")
            else:
                from onestep_geo_kyc.grid_crs import cell_from_wgs84
                index = import_module(f"onestep_geo_kyc.{self._grid.module}_grids")
                self._grid_index = index
                self._cell_from_wgs84 = cell_from_wgs84
        except (ImportError, AttributeError):
            raise RuntimeUnavailable("Install the compatible Geo KYC runtime and country strategy") from None
        if onestep_geo_kyc.__version__ not in {"0.2.0", "0.2.1", "0.2.2"}:
            raise RuntimeUnavailable("Install the supported Geo Enrichment runtime 0.2.2 or a compatible 0.2.0/0.2.1 build")
        material = private_file(directory / "index.key", 1024)
        validate_index_key(material)
        # Settings.from_env loads service credentials and endpoints. A fresh
        # instance here keeps all remote providers, caches and inference disabled.
        if reference and installed.index_key_version.startswith("reference-hmac-"):
            version = "reference-hmac-" + hashlib.sha256(material).hexdigest()[:32]
            if not hmac.compare_digest(version, installed.index_key_version):
                raise IntegrityError("The local key does not match its activation version")
        if self._grid and installed.index_key_version not in {"grid-v1", "operator"}:
            raise IntegrityError("A coordinate package requires a grid activation")
        settings = Settings(address_hmac_key=material.decode("ascii") if reference else "")
        self.installed = installed
        self._store = _reference_store(directory, installed, settings, KnowledgeSpaceStore)
        self._key_tag = address_digest(index.CHECK, installed.country, settings.address_hmac_key) if reference else None
        self._asset_name = index.ASSET
        self._geo_error = GeoError
        self._models = models
        self._present = present_address_dimensions
        self._validate_minimized = validate_minimized_components
        geo = GeoService(settings, Policy(settings.policy_file), self._store,
                         _postal_parser(PostalParser, GeoError), None, self._store.ks)
        try:
            self._market = geo.policy.market(installed.country)
        except GeoError:
            raise RuntimeUnavailable("This country is disabled in the installed Geo KYC runtime") from None
        local = (
            strategy(geo), resolution.ReferenceAddressStrategy(geo), NeighborAddressStrategy(geo),
            StreetAreaResolver(geo), resolution.PostalContextStrategy(geo), resolution.CityContextStrategy(geo),
        ) if reference else ()
        self._engine = AddressDimensions(geo, LocalGeocoder(settings), local)

    def validate(self) -> None:
        try:
            with self._store.read_operation():
                if self._grid:
                    pointer, manifest = self._grid_index.active_manifest(self._store)
                    if not pointer or not manifest:
                        raise IntegrityError("The signed coordinate grid is missing")
                    return
                root_id = self._store.asset(self._asset_name)
                root = self._store._read(root_id) if isinstance(root_id, str) else None
                if (not isinstance(root, dict) or not isinstance(root.get("key_tag"), str)
                        or not hmac.compare_digest(root["key_tag"], self._key_tag)):
                    raise IntegrityError("The local key does not match the package index")
                from onestep_geo_kyc.ks_bulk import content_key
                kind = root_id.partition(":")[0]
                if content_key(kind, root) != root_id:
                    raise IntegrityError("The local reference root failed verification")
        except (ValueError, OSError, sqlite3.Error):
            raise IntegrityError("Could not validate the local reference index") from None

    def _options(self, address, postal_code, allow_coarse, required_precision):
        minimized = isinstance(address, RedactedAddress)
        if minimized:
            if address.country != self.installed.country or postal_code is not None:
                raise GeoKycError("Address input does not match the installed country")
            if address.country == "GB" and address.road == address.city == "":
                # Without libpostal, the GB parser retains only a valid postcode.
                # The runtime accepts that input through its postcode-only lookup.
                data = {"address": address.postcode, "country_code": "GB"}
                model = self._models.AddressDimensionsRequest
                redacted = False
            else:
                data = {"redacted_address": address.as_dict()}
                model = self._models.RedactedAddressDimensionsRequest
                redacted = True
        else:
            data = {"address": address, "postal_code": postal_code, "country_code": self.installed.country}
            model = self._models.AddressDimensionsRequest
            redacted = False
        try:
            options = model.model_validate({**data, "required_precision": required_precision,
                "allow_coarse": minimized if allow_coarse is None else allow_coarse})
            return options, redacted
        except ValueError:
            raise GeoKycError("Invalid address input") from None

    @contextmanager
    def _operation(self):
        try:
            with self._store.read_operation():
                yield
        except self._geo_error as error:
            if re.fullmatch(r"[a-z_]{1,80}", error.code):
                raise GeoKycError(f"Geo KYC local query rejected ({error.code})") from None
            raise GeoKycError("Geo KYC local query rejected") from None
        except (OSError, ValueError, sqlite3.Error):
            raise IntegrityError("Could not read the validated local reference data") from None

    def redact(self, address: str, *, postal_code: str | None = None) -> RedactedAddress:
        options, _ = self._options(address, postal_code, None, "any")
        with self._operation():
            value = self._engine.redact(options)["components"]
            return RedactedAddress(value["road"], value["postcode"], value["city"], value["country"])

    def _resolve(self, options, redacted):
        if redacted:
            return self._engine.resolve_redacted(options)
        return self._engine.resolve_full(options)

    def _resolution(self, result):
        regions = []
        for profile in result["profiles"]:
            grid = profile.get("grid_context") or {}
            grid_id, grid_size = grid.get("grid_id"), grid.get("grid_size_m")
            if not grid_id and profile["area_level"] == "grid":
                # Some published grid readers expose the cell as the area key.
                from onestep_geo_kyc.grid_crs import parse_cell_id
                parsed = parse_cell_id(profile.get("area_key"))
                if parsed:
                    grid_id, grid_size = profile["area_key"], parsed[1]
            regions.append(Region(profile["area_level"], profile["dataset_id"],
                                  grid_id, grid_size))
        return Resolution(self.installed.country, self.installed.version, result["status"],
                          result["quality"].get("precision", "unresolved"),
                          result["resolution_method"], tuple(regions))

    def _coordinate_result(self, latitude: float, longitude: float, required_precision: Precision):
        if self._grid is None:
            raise RuntimeUnavailable("This package uses an address index; use resolve or dimensions")
        if required_precision not in {"any", "grid100", "grid200"}:
            raise GeoKycError("Invalid requested grid precision")
        cell = self._cell_from_wgs84({"lat": latitude, "lon": longitude}, self._grid.size_m, self._grid.crs)
        if cell is None:
            raise GeoKycError("Coordinates must be valid WGS84 latitude and longitude")
        quality = {"precision": "unresolved", "fine_grid_assignment": False}
        if required_precision != "any" and self._grid.size_m > int(required_precision[4:]):
            return self._engine.geo.result("low_precision", "local_coordinate_grid", [], quality)
        profile = self._grid_index.profile(self._store, cell)
        if profile is None:
            return self._engine.geo.result("not_covered", "local_coordinate_grid", [], quality)
        self._engine.geo.policy.check_license(profile["license_id"])
        quality.update(precision="coordinate_grid", grid_size_m=self._grid.size_m, candidate_cells=1)
        return self._engine.geo.result("coarse", "local_coordinate_grid", [profile], quality)

    def _geocoded_result(self, address, postal_code, geocoder, required_precision):
        if geocoder is None:
            raise RuntimeUnavailable("This market requires local coordinates or an enterprise geocoder callback")
        if isinstance(address, RedactedAddress):
            if address.country != self.installed.country or postal_code is not None:
                raise GeoKycError("Address input does not match the installed country")
            values = self._validate_minimized(address.as_dict(),
                postcode_required=self._market.get("postcode_required", True),
                numeric_road_allowed=self._market.get("numeric_road_names_allowed", False),
                postcode_only_allowed=self._market.get("postcode_only_allowed", False) is True,
                postcode_pattern=self._market.get("postcode_pattern"))
            redacted = RedactedAddress(**values)
        else:
            redacted = self.redact(address, postal_code=postal_code)
        try:
            coordinates = geocoder(redacted)
            if coordinates is None:
                return self._engine.geo.result("not_covered", "local_coordinate_grid", [], {"precision": "unresolved"})
            latitude, longitude = coordinates
        except Exception:
            raise GeoKycError("Enterprise geocoder did not return a coordinate pair") from None
        return self._coordinate_result(latitude, longitude, required_precision)

    def _coordinate_profile(self, result):
        presented = self._present({"status": result["status"], "dimensions": [
            dimension for profile in result["profiles"] for dimension in profile["dimensions"]]})
        return Profile(self._resolution(result), presented.status,
                       tuple(Dimension(d.name, d.description, d.status) for d in presented.dimensions),
                       result["quality"].get("grid_size_m"), False)

    def resolve_at(self, latitude: float, longitude: float, *, required_precision: Precision = "any") -> Resolution:
        """Resolve a locally supplied WGS84 coordinate to a published statistical grid."""
        with self._operation():
            return self._resolution(self._coordinate_result(latitude, longitude, required_precision))

    def dimensions_at(self, latitude: float, longitude: float, *, required_precision: Precision = "any") -> Profile:
        """Read a coordinate grid profile without contacting any geocoder or service."""
        with self._operation():
            return self._coordinate_profile(self._coordinate_result(latitude, longitude, required_precision))

    def resolve(self, address: str | RedactedAddress, *, postal_code: str | None = None,
                allow_coarse: bool | None = None, required_precision: Precision = "any",
                geocoder: LocalGeocoding | None = None) -> Resolution:
        if self._grid:
            with self._operation():
                return self._resolution(self._geocoded_result(address, postal_code, geocoder, required_precision))
        options, redacted = self._options(address, postal_code, allow_coarse, required_precision)
        with self._operation():
            _, result = self._resolve(options, redacted)
            return self._resolution(result)

    def dimensions(self, address: str | RedactedAddress, *, postal_code: str | None = None,
                   allow_coarse: bool | None = None, required_precision: Precision = "any",
                   geocoder: LocalGeocoding | None = None) -> Profile:
        if self._grid:
            with self._operation():
                return self._coordinate_profile(self._geocoded_result(address, postal_code, geocoder, required_precision))
        options, redacted = self._options(address, postal_code, allow_coarse, required_precision)
        with self._operation():
            minimized, result = self._resolve(options, redacted)
            presented = self._present(self._engine.response(
                options, minimized, result, input_type="redacted" if redacted else "full"))
            quality = result["quality"]
            size, fine = quality.get("grid_size_m"), quality.get("fine_grid_assignment")
            return Profile(self._resolution(result), presented.status,
                           tuple(Dimension(d.name, d.description, d.status) for d in presented.dimensions),
                           size if type(size) is int else None, fine if isinstance(fine, bool) else None)
