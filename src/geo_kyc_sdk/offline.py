from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hmac
from importlib import import_module
import json
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace
from typing import Literal

from .activation import validate_index_key
from .auth import private_file
from .errors import GeoKycError, IntegrityError, RuntimeUnavailable
from .store import InstalledPackage

Precision = Literal["any", "grid100", "grid200"]
REFERENCE_MARKETS = {
    "AU": ("australia", "Australian"), "BE": ("belgium", "Belgium"),
    "BR": ("brazil", "Brazil"), "CZ": ("czechia", "Czech"),
    "DK": ("denmark", "Danish"), "EE": ("estonia", "Estonian"),
    "ES": ("spain", "Spanish"), "FR": ("france", "French"),
    "GB": ("great_britain", "GreatBritain"), "HK": ("hong_kong", "HongKong"),
    "JP": ("japan", "Japanese"), "LU": ("luxembourg", "Luxembourg"),
    "NL": ("netherlands", "Netherlands"), "NO": ("norway", "Norwegian"),
    "NZ": ("newzealand", "NewZealand"), "PL": ("poland", "Polish"),
    "SI": ("slovenia", "Slovenian"), "SK": ("slovakia", "Slovak"),
}


@dataclass(frozen=True, repr=False)
class RedactedAddress:
    road: str
    postcode: str
    city: str
    country: str

    def as_dict(self) -> dict[str, str]:
        return {"road": self.road, "postcode": self.postcode, "city": self.city, "country": self.country}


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
        try:
            module, strategy_prefix = REFERENCE_MARKETS[installed.country]
        except KeyError:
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
            from onestep_geo_kyc.privacy import PostalParser
            from onestep_geo_kyc.reference_data import address_digest
            from onestep_geo_kyc.service import GeoService
            from onestep_geo_kyc.settings import Policy, Settings
            from onestep_geo_kyc.street_areas import StreetAreaResolver

            index = import_module(f"onestep_geo_kyc.{module}_national")
            strategies = import_module(f"onestep_geo_kyc.{module}_resolution")
            strategy = getattr(strategies, strategy_prefix + "ReferenceStrategy")
        except (ImportError, AttributeError):
            raise RuntimeUnavailable("Install the compatible Geo KYC runtime and country strategy") from None
        if onestep_geo_kyc.__version__ != "0.2.0":
            raise RuntimeUnavailable("Install the supported Geo KYC runtime version 0.2.0")
        material = private_file(directory / "index.key", 1024)
        validate_index_key(material)
        # Settings.from_env loads service credentials and endpoints. A fresh
        # instance here keeps all remote providers, caches and inference disabled.
        settings = Settings(address_hmac_key=material.decode("ascii"))
        self.installed = installed
        self._store = _reference_store(directory, installed, settings, KnowledgeSpaceStore)
        self._key_tag = address_digest(index.CHECK, installed.country, settings.address_hmac_key)
        self._asset_name = index.ASSET
        self._geo_error = GeoError
        self._models = models
        self._present = present_address_dimensions
        geo = GeoService(settings, Policy(settings.policy_file), self._store,
                         _postal_parser(PostalParser, GeoError), None, self._store.ks)
        try:
            geo.policy.market(installed.country)
        except GeoError:
            raise RuntimeUnavailable("This country is disabled in the installed Geo KYC runtime") from None
        local = (
            strategy(geo), resolution.ReferenceAddressStrategy(geo), NeighborAddressStrategy(geo),
            StreetAreaResolver(geo), resolution.PostalContextStrategy(geo), resolution.CityContextStrategy(geo),
        )
        self._engine = AddressDimensions(geo, LocalGeocoder(settings), local)

    def validate(self) -> None:
        try:
            with self._store.read_operation():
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
            regions.append(Region(profile["area_level"], profile["dataset_id"],
                                  grid.get("grid_id"), grid.get("grid_size_m")))
        return Resolution(self.installed.country, self.installed.version, result["status"],
                          result["quality"].get("precision", "unresolved"),
                          result["resolution_method"], tuple(regions))

    def resolve(self, address: str | RedactedAddress, *, postal_code: str | None = None,
                allow_coarse: bool | None = None, required_precision: Precision = "any") -> Resolution:
        options, redacted = self._options(address, postal_code, allow_coarse, required_precision)
        with self._operation():
            _, result = self._resolve(options, redacted)
            return self._resolution(result)

    def dimensions(self, address: str | RedactedAddress, *, postal_code: str | None = None,
                   allow_coarse: bool | None = None, required_precision: Precision = "any") -> Profile:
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
