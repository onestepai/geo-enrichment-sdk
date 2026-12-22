import argparse
from dataclasses import asdict, is_dataclass
import json
import os
import sys

from . import Client, Credentials, GeoKycError, Recipient, RedactedAddress, SigningKey, Store


def _print(value):
    print(json.dumps(value, ensure_ascii=False,
                     default=lambda item: asdict(item) if is_dataclass(item) else None))


def _remote(args):
    credentials = Credentials.from_file(args.credentials) if args.credentials else Credentials.from_env()
    return Client(args.server, credentials, delivery_server=args.delivery_server)


def _input():
    try:
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384:
            raise ValueError()
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError()
        if set(data) == {"address"} and isinstance(data["address"], str):
            return data["address"]
        if set(data) == {"road", "postcode", "city", "country"} and all(isinstance(v, str) for v in data.values()):
            return RedactedAddress(**data)
    except (ValueError, RecursionError):
        pass
    raise GeoKycError("Provide an address object or the four redacted fields as JSON on stdin")


def _coordinates():
    try:
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384:
            raise ValueError()
        data = json.loads(raw)
        if set(data) == {"latitude", "longitude"} and all(type(value) in (int, float) for value in data.values()):
            return data["latitude"], data["longitude"]
    except (ValueError, TypeError, AttributeError, RecursionError):
        pass
    raise GeoKycError("Provide latitude and longitude as JSON numbers on stdin")


def main():
    parser = argparse.ArgumentParser(description="Geo Enrichment Python SDK: signed package delivery and local address enrichment")
    parser.add_argument("--store", default=os.getenv("GEO_KYC_SDK_STORE", "~/.geo-kyc-sdk"))
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare", help="Create a private activation recipient key")
    prepare.add_argument("--recipient", required=True)
    for name in ("countries", "packages", "install", "update"):
        remote = commands.add_parser(name)
        remote.add_argument("--server", required=True)
        remote.add_argument("--delivery-server", default=os.getenv("GEO_KYC_DELIVERY_SERVER"),
                            help="Ingest origin for package delivery; --server is the platform origin")
        remote.add_argument("--credentials")
        if name == "packages":
            remote.add_argument("--country")
        if name in {"install", "update"}:
            remote.add_argument("release" if name == "install" else "country")
            remote.add_argument("--signing-key", required=True)
            remote.add_argument("--recipient", required=True)
    for name in ("install-local", "apply-delta-local"):
        local = commands.add_parser(name)
        local.add_argument("release")
        local.add_argument("--package-dir", required=True)
        local.add_argument("--signing-key", required=True)
        local.add_argument("--index-key", required=True)
    for name in ("status", "redact", "resolve", "dimensions", "resolve-at", "dimensions-at"):
        query = commands.add_parser(name)
        query.add_argument("country")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            _print({"recipient_fingerprint": Recipient.create(args.recipient).fingerprint})
            return
        if args.command in {"countries", "packages"}:
            with _remote(args) as client:
                _print(client.countries() if args.command == "countries" else client.packages(args.country))
            return
        store = Store(args.store)
        if args.command in {"install", "update"}:
            key = SigningKey.from_file(args.signing_key)
            recipient = Recipient.from_file(args.recipient)
            with _remote(args) as client:
                result = (store.install(client, args.release, signing_key=key, recipient=recipient)
                          if args.command == "install" else
                          store.update(client, args.country, signing_key=key, recipient=recipient))
            _print(result)
        elif args.command in {"install-local", "apply-delta-local"}:
            install = store.install_local if args.command == "install-local" else store.apply_delta_local
            _print(install(args.release, args.package_dir, signing_key=SigningKey.from_file(args.signing_key),
                           index_key_file=args.index_key))
        elif args.command == "status":
            _print(store.installed(args.country))
        else:
            engine = store.open(args.country)
            if args.command in {"resolve-at", "dimensions-at"}:
                _print(getattr(engine, args.command.replace("-", "_"))(*_coordinates()))
                return
            address = _input()
            if args.command == "redact" and not isinstance(address, str):
                raise GeoKycError("Redaction expects an address string in the JSON object")
            _print(getattr(engine, args.command)(address))
    except GeoKycError as error:
        parser.exit(1, str(error) + "\n")
    except OSError:
        parser.exit(1, "Geo KYC could not access a local file\n")


if __name__ == "__main__":
    main()
