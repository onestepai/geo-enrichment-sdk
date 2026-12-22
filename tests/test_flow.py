import base64
import gzip
import hashlib
import json
import logging
import secrets
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import httpx
import pytest

from geo_kyc_sdk import Client, Credentials, GeoKycError, IntegrityError, Recipient, RedactedAddress, SigningKey, Store
from geo_kyc_sdk.activation import SUITE, encode
from geo_kyc_sdk.package import encode_json, file_hash

COUNTRY = "GB"
CELL = "EPSG27700RES1000mN179000E530000"
ISSUE = "GB@sdk-test-01"
PUBLIC_ADDRESS = "10 Downing Street, London SW1A 2AA"


def test_private_platform_ca_keeps_public_cos_trust():
    import ssl

    platform_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    credentials = Credentials("0" * 12, "x" * 43)
    with (patch("geo_kyc_sdk.client.ssl.create_default_context", return_value=platform_context) as load_ca,
          patch("geo_kyc_sdk.client.httpx.Client") as platform,
          patch("geo_kyc_sdk.client.httpx.HTTPTransport") as objects):
        with Client("https://geo-kyc.example.com", credentials, verify="platform-ca.pem"):
            pass
    load_ca.assert_called_once_with(cafile="platform-ca.pem")
    assert platform.call_args.kwargs["verify"] is platform_context
    objects.assert_called_once_with(trust_env=False)


def test_prefixed_gateways_sign_upstream_paths():
    credentials = Credentials("0" * 12, "x" * 43)
    requests = []

    def gateway(request):
        prefix = "/geo-kyc-bff" if request.url.host == "platform.example.com" else "/ingest"
        assert request.url.path.startswith(prefix + "/")
        upstream_path = request.url.path.removeprefix(prefix)
        expected = credentials.sign(
            request.method, upstream_path, request.url.query.decode("ascii"), request.content,
            timestamp=int(request.headers["X-GK-Timestamp"]), nonce=request.headers["X-GK-Nonce"],
        )
        assert all(request.headers[name] == value for name, value in expected.items())
        requests.append(upstream_path)
        if upstream_path == "/delivery/v1/packages":
            return httpx.Response(200, json={"packages": []})
        if upstream_path == "/delivery/v1/countries":
            return httpx.Response(200, json={"countries": ["GB"]})
        return httpx.Response(200, json={"status": "coarse"})

    with Client("https://platform.example.com/geo-kyc-bff/", credentials,
                delivery_server="https://delivery.example.com/ingest", transport=httpx.MockTransport(gateway)) as client:
        assert client.countries() == ["GB"]
        assert client.packages("GB") == []
        assert client.online_profile(road="Downing Street", postcode="SW1A 2AA", city="London", country="GB")["status"] == "coarse"
    assert requests == ["/delivery/v1/countries", "/delivery/v1/packages", "/v1/address/dimensions/redacted"]


@pytest.mark.parametrize("server", [
    "https://platform.example.com/a/../b", "https://platform.example.com/a/./b",
    "https://platform.example.com/a//b", "https://platform.example.com/a/%2e%2e/b",
    "https://platform.example.com/geo?x=1", "https://platform.example.com/geo#fragment",
])
def test_invalid_gateway_prefix_rejected(server):
    with pytest.raises(GeoKycError, match="Expected a Geo KYC HTTPS origin"):
        Client(server, Credentials("0" * 12, "x" * 43))


def make_package(root, version, material, *, first_id=1):
    from onestep_geo_kyc import great_britain_grids as grids, great_britain_national as postcodes
    from onestep_geo_kyc.ks_bulk import content_key, encode_page
    from onestep_geo_kyc.reference_data import address_digest

    root.mkdir()
    records = {}

    def record(kind, data):
        identity = content_key(kind, data)
        records[identity] = data
        return identity

    statistics = dict(area_id=CELL, population="3048.4", households="1122.69", children_under15_share="0.0884",
                      seniors_share="0.0563", employment_rate="0.4708", foreign_born_share="0.5908",
                      population_churn_rate="0.3446", land_surface_share="752800.03")
    page = record(grids.PAGE_KIND, {"layout": grids.PAGE_LAYOUT,
                  "payload": encode_page([[statistics.get(key, "") for key in grids.COLUMNS]])})
    grid_manifest = record(grids.MANIFEST_KIND, {"layout": grids.MANIFEST_LAYOUT, "country_code": COUNTRY,
        "grid_size_m": 1000, "crs": "EPSG:27700", "source_sha256": "a"*64,
        "columns": grids.COLUMNS, "row_count": 1,
        "pages": [{"record": page, "first": CELL, "last": CELL, "count": 1}]})
    records["asset:" + grids.ASSET] = {"manifest": grid_manifest, "row_count": 1, "source_sha256": "a"*64}
    lookup = postcodes.lookup_digest("SW1A 2AA", material.decode("ascii"))
    page = record("gb-postcode-page", encode_page([[lookup, 530000, 179000, CELL, 51.5, -0.12]]))
    shard = record("gb-postcode-shard", {"prefix": lookup[:2],
                   "pages": [{"record": page, "first": lookup, "last": lookup, "count": 1}]})
    key_tag = address_digest(postcodes.CHECK, COUNTRY, material.decode("ascii"))
    root_id = record("gb-postcode-national", {"layout": "gb_nspl_postcode_national_v1",
                     "country_code": COUNTRY, "key_tag": key_tag, "grid_manifest": grid_manifest,
                     "shards": {lookup[:2]: shard}})
    records["asset:" + postcodes.ASSET] = root_id
    table = "embedding_result_entity"
    columns = ["id", "entity_object_id", "entity_object_description", "fingerprint"]
    schema = root / "schema_manifest.json"
    schema.write_bytes(encode_json({"metadata": {"columns": [[table, name] for name in columns]}}))
    namespace = "b"*64
    raw = bytearray()
    for row_id, (key, value) in enumerate(records.items(), start=first_id):
        envelope = encode_json({"schema": "geo_reference_v1", "namespace": namespace,
                                "key": key, "value": value}).decode().replace("\\", "\\\\")
        fingerprint = f"geo-reference:{namespace}:" + hashlib.sha256(key.encode()).hexdigest()
        raw.extend(f"{row_id}\t\\N\t{envelope}\t{fingerprint}\n".encode())
    path = root / "reference.tsv.gz"
    path.write_bytes(gzip.compress(raw))
    manifest = {"format": "geo-ks-offline-package-v1", "kind": "full", "version": version,
                "countries": [COUNTRY], "partial": False, "identity": {"namespace": namespace},
                "schema": {"manifest_sha256": file_hash(schema)},
                "tables": {table: {"file": path.name, "file_sha256": file_hash(path),
                    "sha256": hashlib.sha256(raw).hexdigest(), "rows": len(records)}}}
    key, files = sign_fixture(root, manifest, (schema.name, path.name))
    return key, manifest, files


def sign_fixture(root, manifest, filenames):
    manifest["package_id"] = hashlib.sha256(encode_json(manifest)).hexdigest()
    (root / "manifest.json").write_bytes(encode_json(manifest))
    files = {name: file_hash(root / name) for name in (*filenames, "manifest.json")}
    checksums = "".join(f"{value}  {name}\n" for name, value in files.items()).encode()
    (root / "checksums.sha256").write_bytes(checksums)
    publisher = Ed25519PrivateKey.generate()
    public_bytes = publisher.public_key().public_bytes_raw()
    key = SigningKey(base64.b64encode(public_bytes).decode())
    (root / "checksums.sha256.sig").write_bytes(encode_json({
        "algorithm": "ed25519", "file": "checksums.sha256", "key_id": key.key_id,
        "signature": base64.b64encode(publisher.sign(checksums)).decode(),
    }))
    return key, files


def wrap_for_sdk(recipient, manifest, version, package_id, material):
    """Generate the BFF v1 activation wire format with an independent peer."""
    private = X25519PrivateKey.generate()
    sender = encode(private.public_key().public_bytes_raw())
    shared = private.exchange(X25519PublicKey.from_public_bytes(recipient.private_key.public_key().public_bytes_raw()))
    aad = json.dumps([SUITE, package_id, manifest["package_id"], version,
                      recipient.public_key, sender], separators=(",", ":")).encode()
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"Geo KYC index activation v1\x00" + aad).derive(shared)
    nonce = secrets.token_bytes(12)
    return {"package_id": package_id, "index_key_version": version, "wrapped_material": {
        "suite": SUITE, "sender_public_key": sender, "nonce": encode(nonce),
        "ciphertext": encode(AESGCM(key).encrypt(nonce, material, aad)),
    }}


def test_signature_matches_public_m2_vector():
    secret = hashlib.sha256(b"public-example-v1").hexdigest()[:43]
    credentials = Credentials("0"*12, secret)
    raw = b'{"redacted_address":{"road":"Downing Street","postcode":"SW1A 2AA","city":"London","country":"GB"},"allow_coarse":true}'
    headers = credentials.sign("POST", "/v1/address/dimensions/redacted", "", raw,
                               timestamp=1797120000, nonce="vector-0000000001")
    assert headers["X-GK-Signature"] == "0478824163d2f0a78391f93bd6e062b620bdf75d4f0dd2a261a04c5cdc390a9b"
    headers = credentials.sign("GET", "/delivery/v1/updates", "country=GB&from_version=20261201T000000Z",
                               timestamp=1797120000, nonce="vector-0000000002")
    assert headers["X-GK-Signature"] == "f9fbdc3848f886d0eecf0d6d61bb6e16adf6aafc18a5406f947e73b4a670e48d"
    assert secret not in repr(credentials)


@pytest.fixture
def service(tmp_path, request):
    pytest.importorskip("onestep_geo_kyc")
    material = secrets.token_urlsafe(48).encode()
    source = tmp_path / "publisher"
    signing_key, manifest, files = make_package(source, "sdk-test-01", material)
    recipient_file = tmp_path / "recipient.key"
    recipient = Recipient.create(recipient_file)
    assert Recipient.from_file(recipient_file).fingerprint == recipient.fingerprint
    assert recipient_file.stat().st_mode & 0o777 == 0o600
    account = Credentials("a"*12, secrets.token_urlsafe(32), "acct_"+"f"*16)
    observed_nonces = set()
    observed_ranges = []
    flags = {"wrong_index": False, "expire_file": None, "exchanges": {}}
    direct = getattr(request, "param", False)

    def platform(request):
        query = request.url.query.decode("ascii")
        nonce = request.headers["X-GK-Nonce"]
        assert nonce not in observed_nonces
        observed_nonces.add(nonce)
        expected = account.sign(request.method, request.url.path, query, request.content,
                                timestamp=int(request.headers["X-GK-Timestamp"]), nonce=nonce)
        assert all(request.headers[key] == value for key, value in expected.items())
        path = request.url.path
        expected_host = "ingest.example.com" if direct and path.startswith("/delivery/v1/") else "geo-kyc.example.com"
        assert request.url.host == expected_host
        if path.endswith("/countries"):
            return httpx.Response(200, json={"countries": ["GB"]})
        if path.endswith("/updates"):
            assert query == "country=GB&from_version=sdk-test-01"
            return httpx.Response(200, json={"kind": "none", "version": "sdk-test-01"})
        if path.endswith("/packages"):
            return httpx.Response(200, json={"packages": [{"package_id": ISSUE, "country": COUNTRY,
                                                          "version": "sdk-test-01", "kind": "full"}]})
        if path.endswith("/download-url"):
            assert path == f"/delivery/v1/packages/{ISSUE}/download-url"
            relative = json.loads(request.content)["file"]
            assert relative in {item.name for item in source.iterdir()}
            exchange = flags["exchanges"].get(relative, 0) + 1
            flags["exchanges"][relative] = exchange
            return httpx.Response(200, json={"url": f"https://bucket.myqcloud.com/{relative}?one-time=value-{exchange}"})
        if path.endswith("/activations"):
            assert json.loads(request.content) == {"package_id": ISSUE, "manifest_digest": manifest["package_id"],
                                                    "recipient_public_key": recipient.public_key}
            return httpx.Response(200, json=wrap_for_sdk(recipient, manifest, "isolated-v1", ISSUE,
                                         secrets.token_urlsafe(48).encode() if flags["wrong_index"] else material))
        if path.startswith("/v1/address/"):
            return httpx.Response(200, json={"status": "coarse", "billing": {"quota_remaining": 49}})
        assert path == f"/delivery/v1/packages/{ISSUE}"
        return httpx.Response(200, json={"package_id": ISSUE, "country": COUNTRY, "version": "sdk-test-01",
                    "kind": "full", "partial": False, "manifest": manifest, "files": files,
                    "checksums_sha256": file_hash(source / "checksums.sha256"),
                    "sizes": {name: (source / name).stat().st_size for name in files}})

    def objects(request):
        assert "X-GK-Key" not in request.headers and "Cookie" not in request.headers
        assert request.url.host == "bucket.myqcloud.com"
        filename = request.url.path.lstrip("/")
        if filename == flags["expire_file"] and request.url.params["one-time"] == "value-1":
            return httpx.Response(403)
        contents = (source / filename).read_bytes()
        if request.headers.get("Range"):
            offset = int(request.headers["Range"].partition("=")[2].rstrip("-"))
            observed_ranges.append(offset)
            return httpx.Response(206, stream=httpx.ByteStream(contents[offset:]), headers={
                "Content-Range": f"bytes {offset}-{len(contents)-1}/{len(contents)}"})
        return httpx.Response(200, stream=httpx.ByteStream(contents))

    with Client("https://geo-kyc.example.com", account, delivery_server="https://ingest.example.com" if direct else None,
                transport=httpx.MockTransport(platform),
                object_transport=httpx.MockTransport(objects)) as client:
        yield client, signing_key, recipient, source, observed_ranges, flags


@pytest.mark.parametrize("service", [False, True], indirect=True, ids=["single-origin", "direct-ingest"])
def test_install_activate_update_and_query_offline(tmp_path, service, caplog):
    caplog.set_level(logging.INFO)
    client, signing_key, recipient, source, observed_ranges, flags = service
    store = Store(tmp_path / "private")
    staged = store.root / COUNTRY / "downloads" / "sdk-test-01"
    for path in (store.root / COUNTRY, store.root / COUNTRY / "downloads", staged):
        path.mkdir(mode=0o700)
    (staged / "reference.tsv.gz.part").write_bytes((source / "reference.tsv.gz").read_bytes()[:10])
    assert client.countries() == ["GB"] and client.packages("GB")[0]["package_id"] == ISSUE
    installed = store.install(client, ISSUE, signing_key=signing_key, recipient=recipient)
    assert installed.index_key_version == "isolated-v1"
    assert observed_ranges == [10]
    assert store.update(client, "GB", signing_key=signing_key, recipient=recipient) == installed
    original_pointer = (store.root / "GB/current").read_bytes()

    flags["wrong_index"] = True
    with pytest.raises(IntegrityError, match="does not match"):
        store.install(client, ISSUE, signing_key=signing_key, recipient=recipient)
    assert (store.root / "GB/current").read_bytes() == original_pointer

    with patch("socket.socket.connect", side_effect=AssertionError("Local lookup used the network")):
        gb = store.open("GB")
        query = RedactedAddress("Downing Street", "SW1A 2AA", "London", "GB")
        profile = gb.dimensions(query)
        assert profile.status == "coarse" and profile.precision == "postcode"
        assert profile.candidate_cells[0].grid_id == CELL and len(profile.dimensions) == 3
        assert gb.resolve(query) == profile.resolution
        assert gb.dimensions(RedactedAddress("", "SW1A 2AA", "", "GB")) == profile
        minimized = gb.redact(PUBLIC_ADDRESS)
        assert "10" not in minimized.road
        assert gb.dimensions(minimized) == profile
        assert gb.dimensions(PUBLIC_ADDRESS) == profile
        assert gb.dimensions(RedactedAddress(query.road, "AB1 2AA", query.city, "GB")).status == "not_covered"
        assert PUBLIC_ADDRESS not in repr(minimized)
        assert PUBLIC_ADDRESS not in caplog.text
        assert all("one-time=value" not in entry.message for entry in caplog.records)
    assert (store.root / "GB/current").stat().st_mode & 0o777 == 0o600
    assert client.online_profile(road="Downing Street", postcode="SW1A 2AA",
                                 city="London", country="GB")["billing"]["quota_remaining"] == 49


def test_packaged_checksum_detects_tampering(tmp_path, service):
    client, signing_key, _, _, _, _ = service
    package = client.download(ISSUE, tmp_path / "download", signing_key=signing_key)
    with (package.directory / "reference.tsv.gz").open("ab") as edited:
        edited.write(b"tampered bytes")
    from geo_kyc_sdk.package import verify_package
    with pytest.raises(IntegrityError, match="hash mismatch"):
        verify_package(package.directory, ISSUE, signing_key)


def test_expired_object_url_is_replaced_and_retried(tmp_path, service, caplog):
    client, signing_key, _, source, _, flags = service
    filename = flags["expire_file"] = "reference.tsv.gz"
    package = client.download(ISSUE, tmp_path / "expired-link", signing_key=signing_key)
    assert flags["exchanges"][filename] == 2
    assert file_hash(package.directory / filename) == file_hash(source / filename)
    assert "one-time=" not in caplog.text


def test_update_promotes_full_release_without_changing_existing_readers(tmp_path):
    pytest.importorskip("onestep_geo_kyc")
    from geo_kyc_sdk.auth import write_private
    from geo_kyc_sdk.package import verify_package

    first, second = tmp_path / "first", tmp_path / "second"
    first_key, second_key = [secrets.token_urlsafe(48).encode() for _ in range(2)]
    first_signer, _, _ = make_package(first, "v1", first_key)
    second_signer, _, _ = make_package(second, "v2", second_key)
    write_private(tmp_path / "first.key", first_key)
    store = Store(tmp_path / "store")
    store.install_local("GB@v1", first, signing_key=first_signer, index_key_file=tmp_path / "first.key")
    previous_reader = store.open("GB")

    class Catalog:
        def updates(self, country, version):
            assert (country, version) == ("GB", "v1")
            return {"kind": "full", "package_id": "GB@v2", "version": "v2"}

        def _download_verified(self, package_id, directory, signing_key):
            package, manifest, _ = verify_package(second, package_id, signing_key)
            return package, manifest

        def activate(self, package, recipient):
            assert package.version == "v2"
            return "key-v2", second_key

    registered = Recipient.create(tmp_path / "recipient.key")
    replacement = store.update(Catalog(), "GB", signing_key=second_signer, recipient=registered)
    assert replacement.version == store.open("GB").resolve(PUBLIC_ADDRESS).package_version == "v2"
    assert previous_reader.resolve(PUBLIC_ADDRESS).package_version == "v1"


def test_local_delta_retires_old_ids_and_keeps_previous_index_until_verified(tmp_path):
    pytest.importorskip("onestep_geo_kyc")
    from geo_kyc_sdk.auth import write_private

    base, target, delta = (tmp_path / name for name in ("base", "target", "delta"))
    old_material, new_material = [secrets.token_urlsafe(48).encode() for _ in range(2)]
    old_signer, base_manifest, _ = make_package(base, "v1", old_material)
    new_signer, target_manifest, _ = make_package(target, "v2", new_material, first_id=100)
    table = "embedding_result_entity"
    changed = target_manifest["tables"][table]
    removed_ids = b"".join(f"{value}\n".encode() for value in range(1, base_manifest["tables"][table]["rows"]+1))
    delta.mkdir()
    for name in ("schema_manifest.json", changed["file"]):
        (delta / name).write_bytes((target / name).read_bytes())
    removed = delta / "deleted.ids.gz"
    removed.write_bytes(gzip.compress(removed_ids))
    delta_signer, _ = sign_fixture(delta, {
        "format": target_manifest["format"], "kind": "delta", "partial": False, "countries": ["GB"],
        "base_version": "v1", "base_package_id": base_manifest["package_id"],
        "target_version": "v2", "target_package_id": target_manifest["package_id"],
        "identity": target_manifest["identity"], "schema": target_manifest["schema"], "tables": {table: changed},
        "deleted": {table: {"file": removed.name, "file_sha256": file_hash(removed), "rows": removed_ids.count(b"\n")}},
    }, ("schema_manifest.json", changed["file"], removed.name))
    old_key, new_key = tmp_path / "old.key", tmp_path / "new.key"
    write_private(old_key, old_material)
    write_private(new_key, new_material)

    with patch("socket.socket.connect", side_effect=AssertionError("Unexpected network connection")):
        store = Store(tmp_path / "store")
        installed = store.install_local("GB@v1", base, signing_key=old_signer, index_key_file=old_key)
        reader = store.open("GB")
        with pytest.raises(IntegrityError, match="does not match"):
            store.apply_delta_local("GB@v3", delta, signing_key=delta_signer, index_key_file=new_key)
        with pytest.raises(IntegrityError, match="does not match"):
            store.apply_delta_local("GB@v2", delta, signing_key=delta_signer, index_key_file=old_key)
        assert store.installed("GB") == installed
        replacement = store.apply_delta_local("GB@v2", delta, signing_key=delta_signer, index_key_file=new_key)
        assert replacement.manifest_digest == target_manifest["package_id"]
        assert reader.resolve(PUBLIC_ADDRESS).package_version == "v1"
        after_delta = store.open("GB").dimensions(PUBLIC_ADDRESS)
        assert after_delta.resolution.package_version == "v2" and len(after_delta.dimensions) == 3
        with pytest.raises(IntegrityError, match="does not match"):
            store.apply_delta_local("GB@v2", delta, signing_key=delta_signer, index_key_file=new_key)
        store.install_local("GB@v2", target, signing_key=new_signer, index_key_file=new_key)
        assert store.open("GB").dimensions(PUBLIC_ADDRESS) == after_delta
