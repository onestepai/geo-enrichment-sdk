import gzip
import hashlib
from unittest.mock import patch

import pytest

from geo_kyc_sdk import GeoKycError, IntegrityError, RedactedAddress, RuntimeUnavailable, Store
from geo_kyc_sdk.offline_markets import GRID_MARKETS, REFERENCE_MARKETS
from geo_kyc_sdk.package import encode_json, file_hash
from test_flow import sign_fixture


def make_grid_package(directory, country, lat, lon, *, ambiguous=False):
    grid_crs = pytest.importorskip("onestep_geo_kyc.grid_crs")
    if not hasattr(grid_crs, "cell_from_wgs84"):
        pytest.skip("The private runtime 0.2.1 is required for coordinate queries")
    cell_from_wgs84 = grid_crs.cell_from_wgs84
    from onestep_geo_kyc.ks_bulk import content_key, encode_page

    market = GRID_MARKETS[country]
    grids = pytest.importorskip(f"onestep_geo_kyc.{market.module}_grids")
    cell = cell_from_wgs84({"lat": lat, "lon": lon}, market.size_m, market.crs)
    records = {}

    def add(kind, value):
        key = content_key(kind, value)
        records[key] = value
        return key

    stats = {"area_id": cell, "population": "1234", "employment_rate": "0.6"}
    page = add(grids.PAGE_KIND, {"layout": grids.PAGE_LAYOUT,
               "payload": encode_page([[stats.get(column, "") for column in grids.COLUMNS]])})
    grid_manifest = {"layout": grids.MANIFEST_LAYOUT, "country_code": country,
                     "grid_size_m": market.size_m, "crs": market.crs,
                     "columns": grids.COLUMNS, "source_sha256": "a"*64, "row_count": 1,
                     "pages": [{"record": page, "first": cell, "last": cell, "count": 1}]}
    manifest_key = add(grids.MANIFEST_KIND, {**grid_manifest, "derivation": "One"})
    if country == "US":
        alternate = {**grid_manifest, "derivation": "Two"}
        if ambiguous:
            alternate["source_sha256"] = "c"*64
        add(grids.MANIFEST_KIND, alternate)
    else:
        records["asset:" + grids.ASSET] = {"manifest": manifest_key, "row_count": 1, "source_sha256": "a"*64}
    directory.mkdir()
    table = "embedding_result_entity"
    schema = directory/"schema_manifest.json"
    schema.write_bytes(encode_json({"metadata": {"columns": [[table, name] for name in
         ("id", "entity_object_description", "fingerprint")]}}))
    namespace = "b"*64
    rows = bytearray()
    for row_id, (key, value) in enumerate(records.items(), start=1):
        envelope = encode_json({"schema":"geo_reference_v1","namespace":namespace,"key":key,"value":value}).decode().replace("\\", "\\\\")
        fingerprint = f"geo-reference:{namespace}:" + hashlib.sha256(key.encode()).hexdigest()
        rows.extend(f"{row_id}\t{envelope}\t{fingerprint}\n".encode())
    path = directory/"reference.tsv.gz"
    path.write_bytes(gzip.compress(rows))
    manifest = {"format":"geo-ks-offline-package-v1","kind":"full","version":"grid-test","countries":[country],
                "partial":False,"identity":{"namespace":namespace},"schema":{"manifest_sha256":file_hash(schema)},
                "tables":{table:{"file":path.name,"file_sha256":file_hash(path),"sha256":hashlib.sha256(rows).hexdigest(),"rows":len(records)}}}
    publisher, _ = sign_fixture(directory, manifest, (schema.name,path.name))
    return publisher, cell


def test_coordinate_and_address_market_coverage():
    assert len(REFERENCE_MARKETS) == 24
    assert {"IS", "UY"} <= REFERENCE_MARKETS.keys()
    assert len(GRID_MARKETS) == 23
    assert not (REFERENCE_MARKETS.keys() & GRID_MARKETS.keys())


@pytest.mark.parametrize("country,latitude,longitude", [
    ("CY", 35.17, 33.36), ("US", 40.71, -74.0), ("EC", -0.2200, -78.5125),
    ("KE", -1.2864, 36.8172), ("RS", 44.8125, 20.4573),
])
def test_coordinate_query_without_network(tmp_path, country, latitude, longitude):
    publisher, cell = make_grid_package(tmp_path/"signed", country, latitude, longitude)
    key = tmp_path/"index.key"
    key.write_bytes(b"x"*64)
    key.chmod(0o600)
    store = Store(tmp_path/"store")
    with patch("socket.socket.connect", side_effect=AssertionError("Network access forbidden")):
        store.install_local(country+"@grid-test",tmp_path/"signed",signing_key=publisher,index_key_file=key)
        query = store.open(country)
        profile = query.dimensions_at(latitude,longitude)
        assert profile.status == "coarse" and profile.precision == "coordinate_grid"
        assert not profile.fine_grid_assignment
        assert profile.candidate_cells[0].grid_id == cell
        assert profile.dimensions and "1234" in profile.dimensions[0].description
        assert query.resolve_at(latitude,longitude,required_precision="grid100").status == "low_precision"
        with pytest.raises(GeoKycError):query.dimensions_at(999,longitude)
        if country == "CY":
            calls = []
            address = RedactedAddress("Arch. Makarios III Avenue","1065","Nicosia",country)
            def internal_geocoder(minimized):
                calls.append(minimized)
                return latitude,longitude
            assert query.dimensions(address,geocoder=internal_geocoder).candidate_cells[0].grid_id==cell
            assert calls and isinstance(calls[0],RedactedAddress)
            with pytest.raises(RuntimeUnavailable):query.dimensions(address)


def test_ambiguous_us_manifest_refused(tmp_path):
    publisher,_=make_grid_package(tmp_path/"signed","US",40.71,-74.0,ambiguous=True)
    key=tmp_path/"index.key"
    key.write_bytes(b"x"*64);key.chmod(0o600)
    store=Store(tmp_path/"store")
    with pytest.raises(IntegrityError,match="ambiguous reference versions"):
        store.install_local("US@grid-test",tmp_path/"signed",signing_key=publisher,index_key_file=key)
