class GeoKycError(Exception):
    """SDK error. The message excludes credentials and request payloads."""


class ApiError(GeoKycError):
    """A rejected platform request."""

    def __init__(self, status: int, code: str, request_id: str | None = None):
        super().__init__(f"Geo KYC rejected the request (HTTP {status}, {code})")
        self.status = status
        self.code = code
        self.request_id = request_id


class IntegrityError(GeoKycError):
    """A delivery artifact or local index failed validation."""


class RuntimeUnavailable(GeoKycError):
    """The local resolver cannot serve the requested market or mode."""
