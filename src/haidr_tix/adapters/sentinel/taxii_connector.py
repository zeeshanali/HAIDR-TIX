"""Values for the Microsoft Sentinel "Threat Intelligence - TAXII" data connector.

The TAXII connector is the primary HAIDR-TIX integration with Sentinel: Sentinel
polls the HAIDR-TIX TAXII 2.1 server and writes indicators to ``ThreatIntelIndicators``.
This helper prints exactly what to type into the connector page. It reads local
configuration only and never contacts Azure or the TAXII server.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from haidr_tix.config.settings import Settings
from haidr_tix.governance.collections import load_collections
from haidr_tix.taxii.collections import default_api_root_id, default_collection_id

DEFAULT_COLLECTION = "haidr-curated-high-confidence"
DEFAULT_READER = "haidr-reader"
#: Options offered by the connector page (verify against the current Sentinel UI).
POLLING_CHOICES = ("Once a minute", "Once an hour", "Once a day")
IMPORT_FROM_CHOICES = ("All available", "One day", "One week", "One month")


class ConnectorConfigError(ValueError):
    pass


@dataclass(frozen=True)
class ConnectorValues:
    friendly_name: str
    api_root_url: str
    collection_id: str
    collection_name: str
    collection_visibility: str
    username: str
    password_source: str
    polling_frequency: str
    import_from: str
    warnings: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        out = asdict(self)
        out["warnings"] = list(self.warnings)
        return out

    def render(self) -> str:
        rows = [
            ("Friendly name", self.friendly_name),
            ("API root URL", self.api_root_url),
            ("Collection ID", self.collection_id),
            ("Username", self.username),
            ("Password", self.password_source),
            ("Import indicators", self.import_from),
            ("Polling frequency", self.polling_frequency),
        ]
        width = max(len(k) for k, _ in rows)
        lines = [
            "Microsoft Sentinel > Data connectors > Threat Intelligence - TAXII > Open connector page",
            "",
            *(f"  {k.ljust(width)} : {v}" for k, v in rows),
            "",
            f"  Collection: {self.collection_name} ({self.collection_visibility})",
        ]
        lines += [f"  WARNING: {w}" for w in self.warnings]
        lines += [
            "",
            "Verify ingestion (Logs, after the first poll; SourceSystem is the friendly name):",
            "  ThreatIntelIndicators",
            "  | where TimeGenerated > ago(1d)",
            f'  | where SourceSystem == "{self.friendly_name}"',
            "  | summarize Indicators = dcount(Id), Latest = max(TimeGenerated)",
            "See docs/integrations/SENTINEL.md for the full checklist.",
        ]
        return "\n".join(lines)


def _api_root_url(settings: Settings, server_url: str | None) -> tuple[str, list[str]]:
    warnings: list[str] = []
    if settings.taxii_api_root_url:
        url = settings.taxii_api_root_url
    elif server_url:
        url = f"{server_url.rstrip('/')}/taxii2/{default_api_root_id()}/"
    else:
        warnings.append("no server URL given: pass --server-url or set HAIDR_TIX_TAXII_API_ROOT_URL")
        return f"https://<TAXII_HOST>/taxii2/{default_api_root_id()}/", warnings
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ConnectorConfigError(
            f"the API root URL must be an https:// URL reachable by Sentinel, got {url!r}"
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConnectorConfigError("the API root URL must not contain credentials, a query or a fragment")
    if not url.endswith("/"):
        url += "/"
    return url, warnings


def connector_values(
    settings: Settings,
    *,
    collection: str = DEFAULT_COLLECTION,
    server_url: str | None = None,
    username: str = DEFAULT_READER,
    polling_frequency: str = "Once an hour",
    import_from: str = "One day",
) -> ConnectorValues:
    if polling_frequency not in POLLING_CHOICES:
        raise ConnectorConfigError(f"polling frequency must be one of {POLLING_CHOICES}")
    if import_from not in IMPORT_FROM_CHOICES:
        raise ConnectorConfigError(f"import-from must be one of {IMPORT_FROM_CHOICES}")
    collections = load_collections(settings)
    if collection not in collections:
        raise ConnectorConfigError(
            f"unknown collection {collection!r}; known: {', '.join(sorted(collections))}"
        )
    coll = collections[collection]
    url, warnings = _api_root_url(settings, server_url)
    if coll.visibility != "public":
        warnings.append(f"{collection} is a private collection: use it for staging workspaces only")
    if coll.content == "objects":
        warnings.append(
            f"{collection} carries behavioural objects, not indicators; ThreatIntelIndicators stays empty"
        )
    if polling_frequency == "Once a minute":
        warnings.append("polling every minute is rarely needed; hourly keeps load on the TAXII server low")
    return ConnectorValues(
        friendly_name=f"HAIDR-TIX {coll.title}",
        api_root_url=url,
        collection_id=coll.taxii_collection_id or default_collection_id(collection),
        collection_name=collection,
        collection_visibility=coll.visibility,
        username=username,
        password_source="the reader password from your secret store (never commit it)",  # noqa: S106 - hint text
        polling_frequency=polling_frequency,
        import_from=import_from,
        warnings=tuple(warnings),
    )
