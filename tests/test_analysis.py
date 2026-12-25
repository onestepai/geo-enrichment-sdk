from base64 import b64encode
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from geo_kyc_sdk import AnalysisPackage, IntegrityError, SigningKey
from geo_kyc_sdk.package import encode_json


def signed_overlay(directory, expires):
    private = Ed25519PrivateKey.generate()
    public = SigningKey(b64encode(private.public_key().public_bytes_raw()).decode("ascii"))
    payload = {"x": 0, "y": 0, "layers": {"roads": {"road_length_m": 40.0}}}
    raw = encode_json(payload) + b"\n"
    manifest = {
        "format": "geo-kyc-analysis-package-v1",
        "market": "HK",
        "bounds": [0, 0, 2000, 1000],
        "cell_count": 1,
        "valid_until": expires.isoformat(),
        "approval_ref": "test-only",
        "sources": {"roads": {"release_id": "a" * 64, "source": {"version": "test"}}},
        "payload_sha256": sha256(raw).hexdigest(),
    }
    manifest["package_id"] = sha256(encode_json(manifest)).hexdigest()
    schema = {
        "grid_crs": "ESRI:54009",
        "cell_m": 1000,
        "schema_version": 1,
        "payload_name": "profiles.ndjson",
        "key": ["x", "y"],
    }
    contents = {
        "manifest.json": encode_json(manifest),
        "schema_manifest.json": encode_json(schema),
        "profiles.ndjson": raw,
    }
    for name, data in contents.items():
        (directory / name).write_bytes(data)
    checksums = "".join(
        f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(contents.items())
    ).encode()
    (directory / "checksums.sha256").write_bytes(checksums)
    (directory / "checksums.sha256.sig").write_bytes(
        encode_json(
            {
                "algorithm": "ed25519",
                "file": "checksums.sha256",
                "key_id": public.key_id,
                "signature": b64encode(private.sign(checksums)).decode("ascii"),
            }
        )
    )
    return public


def test_offline_analysis_rejects_wrong_market_tampering_and_expiry(tmp_path):
    now = datetime.now(timezone.utc)
    public = signed_overlay(tmp_path, now + timedelta(hours=1))
    overlay = AnalysisPackage.open(tmp_path, public, market="HK")
    assert overlay.profile(0, 0) == {"roads": {"road_length_m": 40}}
    assert overlay.profile(1000, 0) is None
    with pytest.raises(IntegrityError):
        AnalysisPackage.open(tmp_path, public, market="GB")
    (tmp_path / "profiles.ndjson").write_bytes(b"{}\n")
    with pytest.raises(IntegrityError):
        AnalysisPackage.open(tmp_path, public, market="HK")
    public = signed_overlay(tmp_path, now - timedelta(hours=1))
    with pytest.raises(IntegrityError):
        AnalysisPackage.open(tmp_path, public, market="HK")


def test_coordinates_resolve_to_the_same_cell_as_an_offline_query(tmp_path):
    pytest.importorskip("pyproj")
    public = signed_overlay(tmp_path, datetime.now(timezone.utc) + timedelta(hours=1))
    overlay = AnalysisPackage.open(tmp_path, public, market="HK")
    cell = AnalysisPackage.cell_at(0.001, 0.001)
    assert cell == {"x": 0, "y": 0}
    assert overlay.profile_at(0.001, 0.001) == overlay.profile(**cell)
