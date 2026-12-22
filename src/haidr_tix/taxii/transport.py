"""TAXII 2.1 transport: the only module that talks HTTP to a TAXII server.

``TaxiiTransport`` is a small protocol so the publishing logic is independent of
the client library and can be unit-tested against an in-memory fake.
``Taxii2ClientTransport`` implements it with the OASIS ``taxii2-client`` library,
adding what that library does not do by itself: request timeouts, HTTPS
enforcement (plain HTTP only for explicitly allowed localhost staging servers)
and normalised error types.

Nothing here is specific to OpenTAXII; any TAXII 2.1 server works.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Protocol
from urllib.parse import urlsplit

from haidr_tix import __version__

MEDIA_TYPE_TAXII_V21 = "application/taxii+json;version=2.1"
_LOCAL_HOSTS = {"localhost"}


class TaxiiError(RuntimeError):
    """A TAXII request failed."""


class TaxiiAuthError(TaxiiError):
    """Authentication failed or the identity lacks permission (401/403, can_write=false)."""


class TaxiiConfigError(TaxiiError):
    """The TAXII target is misconfigured (URL, TLS policy, credentials)."""


class TaxiiTransport(Protocol):
    api_root_url: str

    def discover(self) -> dict[str, Any]: ...

    def api_root_info(self) -> dict[str, Any]: ...

    def list_collections(self) -> list[dict[str, Any]]: ...

    def add_objects(self, collection_id: str, envelope: bytes) -> dict[str, Any]: ...

    def get_status(self, status_id: str) -> dict[str, Any]: ...

    def get_objects(self, collection_id: str, **params: Any) -> dict[str, Any]: ...

    def get_manifest(self, collection_id: str, **params: Any) -> dict[str, Any]: ...


def _is_local(host: str) -> bool:
    if host in _LOCAL_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_target_url(url: str, *, allow_insecure_localhost: bool) -> str:
    """Validate a TAXII URL: HTTPS, or HTTP only for an allowed loopback host."""
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise TaxiiConfigError(f"invalid TAXII URL {url!r}")
    if parts.username or parts.password:
        raise TaxiiConfigError("credentials must not be embedded in the TAXII URL")
    if parts.scheme == "http" and not (allow_insecure_localhost and _is_local(parts.hostname)):
        raise TaxiiConfigError(
            "plain HTTP is only allowed for localhost staging servers "
            "(set HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST=true for local testing)"
        )
    return url if url.endswith("/") else url + "/"


def _status_to_dict(status: Any) -> dict[str, Any]:
    return {
        "id": status.id,
        "status": status.status,
        "request_timestamp": getattr(status, "request_timestamp", None),
        "total_count": status.total_count,
        "success_count": status.success_count,
        "failure_count": status.failure_count,
        "pending_count": status.pending_count,
        "successes": list(status.successes or []),
        "failures": list(status.failures or []),
        "pendings": list(status.pendings or []),
    }


class Taxii2ClientTransport:
    """TAXII 2.1 transport built on ``taxii2-client`` (``requests`` underneath)."""

    def __init__(
        self,
        api_root_url: str,
        *,
        discovery_url: str | None = None,
        user: str | None = None,
        password: str | None = None,
        auth: Any = None,
        verify: bool | str = True,
        connect_timeout: float = 10.0,
        read_timeout: float = 60.0,
        allow_insecure_localhost: bool = False,
    ) -> None:
        import requests
        from requests.adapters import HTTPAdapter
        from taxii2client.common import _HTTPConnection

        self.api_root_url = check_target_url(api_root_url, allow_insecure_localhost=allow_insecure_localhost)
        self.discovery_url = (
            check_target_url(discovery_url, allow_insecure_localhost=allow_insecure_localhost)
            if discovery_url
            else None
        )
        if verify is False:
            raise TaxiiConfigError("TLS verification cannot be disabled; use a CA bundle path instead")
        timeout = (connect_timeout, read_timeout)

        class _TimeoutAdapter(HTTPAdapter):
            def send(self, request: Any, **kwargs: Any) -> Any:  # type: ignore[override]
                if kwargs.get("timeout") is None:
                    kwargs["timeout"] = timeout
                return super().send(request, **kwargs)

        self._conn = _HTTPConnection(
            user=user,
            password=password,
            verify=verify,
            user_agent=f"haidr-tix/{__version__} (+https://tix.haidr.net)",
            version="2.1",
            auth=auth,
        )
        session: requests.Session = self._conn.session
        session.mount("https://", _TimeoutAdapter(max_retries=0))
        session.mount("http://", _TimeoutAdapter(max_retries=0))
        session.trust_env = False  # never pick up proxy credentials from the environment implicitly
        self._requests = requests

    # ---------------------------------------------------------------- helpers
    def _call(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        from taxii2client.exceptions import AccessError, InvalidJSONError, TAXIIServiceException

        try:
            return fn(*args, **kwargs)
        except AccessError as exc:
            raise TaxiiAuthError(str(exc)) from exc
        except self._requests.HTTPError as exc:
            code = exc.response.status_code if exc.response is not None else None
            if code in (401, 403):
                raise TaxiiAuthError(f"HTTP {code}: authentication or permission failure") from exc
            raise TaxiiError(f"HTTP {code}: {exc}") from exc
        except self._requests.Timeout as exc:
            raise TaxiiError(f"timeout talking to TAXII server: {exc}") from exc
        except self._requests.RequestException as exc:
            raise TaxiiError(f"connection error: {exc}") from exc
        except (TAXIIServiceException, InvalidJSONError, ValueError) as exc:
            raise TaxiiError(str(exc)) from exc

    def _collection(self, collection_id: str) -> Any:
        from taxii2client.v21 import Collection

        return Collection(f"{self.api_root_url}collections/{collection_id}/", conn=self._conn)

    # ---------------------------------------------------------------- protocol
    def discover(self) -> dict[str, Any]:
        if not self.discovery_url:
            raise TaxiiConfigError("no discovery URL configured")
        result: dict[str, Any] = self._call(
            self._conn.get, self.discovery_url, headers={"Accept": MEDIA_TYPE_TAXII_V21}
        )
        return result

    def api_root_info(self) -> dict[str, Any]:
        result: dict[str, Any] = self._call(
            self._conn.get, self.api_root_url, headers={"Accept": MEDIA_TYPE_TAXII_V21}
        )
        return result

    def list_collections(self) -> list[dict[str, Any]]:
        resp = self._call(
            self._conn.get, f"{self.api_root_url}collections/", headers={"Accept": MEDIA_TYPE_TAXII_V21}
        )
        return list(resp.get("collections", []) or [])

    def add_objects(self, collection_id: str, envelope: bytes) -> dict[str, Any]:
        collection = self._collection(collection_id)
        status = self._call(collection.add_objects, envelope, wait_for_completion=False)
        return _status_to_dict(status)

    def get_status(self, status_id: str) -> dict[str, Any]:
        result: dict[str, Any] = self._call(
            self._conn.get,
            f"{self.api_root_url}status/{status_id}/",
            headers={"Accept": MEDIA_TYPE_TAXII_V21},
        )
        return result

    def get_objects(self, collection_id: str, **params: Any) -> dict[str, Any]:
        collection = self._collection(collection_id)
        result: dict[str, Any] = self._call(collection.get_objects, **params)
        return result

    def get_manifest(self, collection_id: str, **params: Any) -> dict[str, Any]:
        collection = self._collection(collection_id)
        result: dict[str, Any] = self._call(collection.get_manifest, **params)
        return result


class BearerAuth:
    """``Authorization: Bearer <token>`` for TAXII servers that use API tokens."""

    def __init__(self, token: str) -> None:
        if not token or any(c in token for c in "\r\n"):
            raise TaxiiConfigError("invalid TAXII bearer token")
        self._token = token

    def __call__(self, request: Any) -> Any:
        request.headers["Authorization"] = f"Bearer {self._token}"
        return request

    def __repr__(self) -> str:
        return "BearerAuth(<redacted>)"


def transport_from_settings(settings: Any, **overrides: Any) -> Taxii2ClientTransport:
    """Build the configured transport (``HAIDR_TIX_TAXII_*`` settings).

    A bearer token (``taxii_token``, when the settings define it) takes precedence
    over username/password.
    """
    if not settings.taxii_api_root_url:
        raise TaxiiConfigError("HAIDR_TIX_TAXII_API_ROOT_URL is not set")
    if not settings.taxii_verify_tls:
        raise TaxiiConfigError(
            "TLS verification cannot be disabled; trust a private CA with HAIDR_TIX_HTTP_CA_BUNDLE instead"
        )
    password = settings.taxii_password.get_secret_value() if settings.taxii_password else None
    verify: bool | str = str(settings.http_ca_bundle) if settings.http_ca_bundle else True
    kwargs: dict[str, Any] = {
        "discovery_url": settings.taxii_discovery_url,
        "user": settings.taxii_username,
        "password": password,
        "verify": verify,
        "connect_timeout": settings.http_connect_timeout_seconds,
        "read_timeout": settings.http_read_timeout_seconds,
        "allow_insecure_localhost": settings.taxii_allow_insecure_localhost,
    }
    token = getattr(settings, "taxii_token", None)
    if token is not None:
        value = token.get_secret_value() if hasattr(token, "get_secret_value") else str(token)
        kwargs.update(user=None, password=None, auth=BearerAuth(value))
    kwargs.update(overrides)
    return Taxii2ClientTransport(settings.taxii_api_root_url, **kwargs)
