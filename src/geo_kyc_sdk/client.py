import hashlib
import json
import os
from pathlib import Path
import re
import ssl
from urllib.parse import urlencode, urlsplit

import httpx

from .activation import Recipient
from .auth import Credentials
from .errors import ApiError, GeoKycError, IntegrityError
from .package import (CONTROL_FILES, MAX_CONTROL, Package, SigningKey, country_code, file_hash,
                      package_parts, safe_member, verify_package)

DELIVERY = "/delivery/v1"
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,100}")
CONTENT_RANGE = re.compile(r"bytes (\d+)-(\d+)/(\d+)")
DEFAULT_MAX_FILE = 24 * 1024**3
BASE_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")


def service_origin(server: str, allow_insecure_loopback: bool) -> str:
    try:
        parsed = urlsplit(server)
        # The ingress may mount the service below a path such as /geo-kyc-bff.
        # Reject ambiguous segments that could be normalized by an HTTP client.
        path = parsed.path.removesuffix("/")
        valid_path = not path or (path.startswith("/") and all(
            BASE_SEGMENT.fullmatch(segment) and segment not in {".", ".."}
            for segment in path[1:].split("/")
        ))
        valid = (parsed.hostname and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
                 and valid_path and parsed.port != 0)
    except ValueError:
        raise GeoKycError("Invalid Geo KYC origin") from None
    loopback = parsed.hostname in {"127.0.0.1", "::1", "localhost"}
    if not valid or (parsed.scheme != "https" and not (
        parsed.scheme == "http" and loopback and allow_insecure_loopback
    )):
        raise GeoKycError("Expected a Geo KYC HTTPS origin")
    return server.rstrip("/")


class Client:
    """Signed Geo Enrichment client for online queries and reference package management."""

    def __init__(self, server: str, credentials: Credentials, *,
                 delivery_server: str | None = None,
                 download_hosts: tuple[str, ...] = ("myqcloud.com",),
                 verify: bool | str = True, allow_insecure_loopback: bool = False,
                 transport: httpx.BaseTransport | None = None,
                 object_transport: httpx.BaseTransport | None = None):
        self._origin = service_origin(server, allow_insecure_loopback)
        self._delivery_origin = service_origin(delivery_server, allow_insecure_loopback) if delivery_server else self._origin
        if verify is False:
            raise GeoKycError("TLS certificate validation is required")
        if isinstance(verify, str):
            verify = ssl.create_default_context(cafile=verify)
        self._credentials = credentials
        self._hosts = tuple(value.lower().strip(".") for value in download_hosts if value.strip("."))
        self._platform = httpx.Client(verify=verify, trust_env=False, follow_redirects=False,
                                      timeout=httpx.Timeout(45, connect=5), transport=transport)
        # A private platform CA must not replace the public trust roots for COS.
        self._objects = object_transport or httpx.HTTPTransport(trust_env=False)

    def close(self) -> None:
        self._platform.close()
        self._objects.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _json(self, method, path, *, query="", body=None, headers=None):
        raw = json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode() if body is not None else b""
        # Ingress strips the configured base path before upstream authentication.
        # The signature therefore always uses the original API contract path.
        all_headers = self._credentials.sign(method, path, query, raw) | (headers or {})
        if body is not None:
            all_headers["Content-Type"] = "application/json"
        origin = self._delivery_origin if path.startswith(DELIVERY + "/") else self._origin
        try:
            with self._platform.stream(method, origin + path + ("?" + query if query else ""),
                                       content=raw, headers=all_headers) as response:
                content = bytearray()
                for chunk in response.iter_bytes():
                    if len(content) + len(chunk) > MAX_CONTROL:
                        raise GeoKycError("Geo KYC response exceeds the size limit")
                    content.extend(chunk)
                status = response.status_code
                request_id = response.headers.get("X-Request-Id", "")
        except httpx.HTTPError:
            raise GeoKycError("Geo KYC connection failed") from None
        try:
            data = json.loads(content)
        except (ValueError, RecursionError):
            data = None
        if not 200 <= status < 300:
            error = data.get("error") if isinstance(data, dict) else {}
            code = error.get("code", "") if isinstance(error, dict) else ""
            raise ApiError(status, code if isinstance(code, str) and TOKEN.fullmatch(code) else "request_failed",
                           request_id if TOKEN.fullmatch(request_id) else None)
        if not isinstance(data, dict):
            raise GeoKycError("Geo KYC returned an invalid response")
        return data

    def countries(self) -> list[str]:
        data = self._json("GET", DELIVERY + "/countries").get("countries")
        if not isinstance(data, list) or any(not isinstance(item, str) or country_code(item) != item for item in data):
            raise GeoKycError("Invalid country list")
        return data

    def packages(self, country: str | None = None) -> list[dict]:
        query = urlencode({"country": country_code(country)}) if country else ""
        data = self._json("GET", DELIVERY + "/packages", query=query).get("packages")
        if not isinstance(data, list) or not all(isinstance(value, dict) for value in data):
            raise GeoKycError("Invalid package list")
        return data

    def updates(self, country: str, from_version: str) -> dict:
        market, version = package_parts(f"{country_code(country)}@{from_version}")
        if self._delivery_origin != self._origin:
            # Ingest can recommend deltas. Online SDK updates install an authorized full release.
            full = next((item for item in self.packages(market)
                         if item.get("kind") == "full" and item.get("country") == market and not item.get("partial")), None)
            if full is None:
                raise GeoKycError("No authorized full release for this market")
            target = full.get("version")
            if target == version:
                return {"kind": "none", "version": version}
            return {"kind": "full", "version": target, "package_id": full.get("package_id")}
        return self._json("GET", DELIVERY + "/updates",
                          query=urlencode({"country": market, "from_version": version}))

    def online_profile(self, *, road: str, postcode: str, city: str, country: str,
                       allow_coarse: bool = True, idempotency_key: str | None = None,
                       analysis_cell: dict[str, int] | None = None) -> dict:
        body = {"redacted_address": {"road": road, "postcode": postcode,
                                     "city": city, "country": country_code(country)},
                "allow_coarse": allow_coarse}
        if analysis_cell is not None:
            body["analysis_cell"] = analysis_cell
        return self._json("POST", "/v1/address/dimensions/redacted",
                          body=body,
                          headers={"X-Idempotency-Key": idempotency_key} if idempotency_key else None)

    def _object_url(self, package_id: str, filename: str) -> str:
        reply = self._json("POST", f"{DELIVERY}/packages/{package_id}/download-url",
                           body={"file": filename})
        url = reply.get("url")
        if not isinstance(url, str):
            raise IntegrityError("Delivery did not return an object URL")
        try:
            target = urlsplit(url)
            host = target.hostname or ""
            if (target.scheme != "https" or target.username or target.password or target.fragment
                    or target.port not in (None, 443) or not any(
                        host == allowed or host.endswith("." + allowed) for allowed in self._hosts)):
                raise ValueError()
        except ValueError:
            raise IntegrityError("Delivery object origin is outside the HTTPS allowlist") from None
        return url

    def _download(self, package_id, name, path, maximum, *, expected=None, exact_size=None):
        if path.is_file() and expected is not None and file_hash(path) == expected:
            return
        partial = path.with_name(path.name + ".part")
        if partial.is_symlink():
            raise IntegrityError("Download staging file must not be a symbolic link")
        path.parent.mkdir(parents=True, exist_ok=True)
        if expected is None:
            partial.unlink(missing_ok=True)
        for attempt in range(2):
            offset = partial.stat().st_size if partial.exists() else 0
            if offset and offset >= maximum:
                partial.unlink()
                offset = 0
            url = self._object_url(package_id, name)
            # Call the transport directly so httpx's Client INFO log can't emit
            # presigned URLs and platform cookies or auth headers cannot follow.
            request = httpx.Request("GET", url, headers={
                "Accept-Encoding": "identity", **({"Range": f"bytes={offset}-"} if offset else {}),
            }, extensions={"timeout": httpx.Timeout(60, connect=5).as_dict()})
            try:
                response = self._objects.handle_request(request)
                response.request = request
                try:
                    if response.status_code in (403, 408, 416, 429, 500, 502, 503, 504) and attempt == 0:
                        if response.status_code == 416:
                            partial.unlink(missing_ok=True)
                        continue
                    if response.status_code == 206:
                        match = CONTENT_RANGE.fullmatch(response.headers.get("Content-Range", ""))
                        if (not offset or not match or int(match[1]) != offset
                                or not offset <= int(match[2]) < int(match[3]) <= maximum
                                or (exact_size is not None and int(match[3]) != exact_size)):
                            raise IntegrityError("Invalid delivery resume range")
                    elif response.status_code == 200:
                        offset = 0
                    else:
                        raise GeoKycError(f"Delivery download rejected (HTTP {response.status_code})")
                    total = offset
                    with partial.open("ab" if offset else "wb") as output:
                        for chunk in response.iter_raw():
                            total += len(chunk)
                            if total > maximum:
                                raise IntegrityError("Delivery object exceeds the allowed size")
                            output.write(chunk)
                finally:
                    response.close()
            except httpx.HTTPError:
                if attempt == 0:
                    continue
                raise GeoKycError("Delivery object connection failed") from None
            if ((exact_size is not None and total != exact_size)
                    or (expected is not None and file_hash(partial) != expected)):
                partial.unlink(missing_ok=True)
                if attempt == 0:
                    continue
                raise IntegrityError("Downloaded object failed size or hash validation")
            os.replace(partial, path)
            return
        raise GeoKycError("Delivery object could not be downloaded")

    def _download_verified(self, package_id, directory, signing_key):
        market, version = package_parts(package_id)
        root = Path(directory).resolve()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        metadata = self._json("GET", f"{DELIVERY}/packages/{package_id}")
        if (metadata.get("package_id") != package_id or metadata.get("country") != market
                or metadata.get("version") != version or metadata.get("kind") != "full"
                or metadata.get("partial") is True):
            raise IntegrityError("Delivery metadata does not match the requested full release")
        for name in sorted(CONTROL_FILES):
            self._download(package_id, name, safe_member(root, name), MAX_CONTROL)
        checksums = signing_key.verify_checksums(root)
        if (metadata.get("files") != checksums
                or metadata.get("checksums_sha256") != file_hash(root / "checksums.sha256")):
            raise IntegrityError("Delivery metadata differs from the signed package")
        sizes = metadata.get("sizes") or {}
        if not isinstance(sizes, dict):
            raise IntegrityError("Invalid delivery file sizes")
        for name, digest in checksums.items():
            size = sizes.get(name)
            if size is not None and (type(size) is not int or not 0 <= size <= DEFAULT_MAX_FILE):
                raise IntegrityError("Invalid delivery file size")
            self._download(package_id, name, safe_member(root, name), size if size is not None else DEFAULT_MAX_FILE,
                           expected=digest, exact_size=size)
        package, manifest, _ = verify_package(root, package_id, signing_key)
        if manifest != metadata.get("manifest"):
            raise IntegrityError("Delivery manifest differs from the signed package")
        return package, manifest

    def download(self, package_id: str, directory, *, signing_key: SigningKey) -> Package:
        package, _ = self._download_verified(package_id, directory, signing_key)
        return package

    def activate(self, package: Package, recipient: Recipient) -> tuple[str, bytes]:
        response = self._json("POST", "/v1/local/activations", body={
            "package_id": package.package_id, "manifest_digest": package.manifest_digest,
            "recipient_public_key": recipient.public_key,
        })
        return recipient.decrypt(response, package.package_id, package.manifest_digest)
