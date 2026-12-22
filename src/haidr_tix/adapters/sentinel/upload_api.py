"""Optional Microsoft Sentinel threat-intelligence upload API helper. Disabled by default.

The recommended integration is the "Threat Intelligence - TAXII" data connector
polling a HAIDR-TIX TAXII server (see ``docs/integrations/SENTINEL.md``). This module
is for operators who cannot expose a TAXII server to Sentinel. It:

- builds upload payloads from a STIX 2.1 bundle, in batches of at most 100 objects;
- writes them as a review package (payload files, ``REVIEW.md``, ``SHA256SUMS``);
- refuses to send unless the configuration enables sending, the caller passes an
  explicit approval, and the operator injects a transport and a token provider.

HAIDR-TIX ships no Azure credentials and never calls Azure by itself. The upload API
was in preview when this was written: the endpoint and ``api_version`` are configurable
and must be verified against the current Microsoft documentation before enabling.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

#: Verify against current Microsoft documentation before use.
DEFAULT_ENDPOINT = (
    "https://api.ti.sentinel.azure.com/workspaces/{workspace_id}/threat-intelligence-stix-objects:upload"
)
DEFAULT_API_VERSION = "2024-02-01-preview"
MAX_OBJECTS_PER_REQUEST = 100
UPLOADABLE_TYPES = (
    "identity",
    "marking-definition",
    "indicator",
    "attack-pattern",
    "threat-actor",
    "intrusion-set",
    "malware",
    "tool",
    "infrastructure",
    "relationship",
)
_FIRST = {"identity": 0, "marking-definition": 0, "relationship": 2}


class UploadRefused(RuntimeError):
    """Sending was refused by a safety control."""


class SentinelUploadConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(
        default=False, description="Sending is disabled unless explicitly enabled after review"
    )
    workspace_id: str | None = Field(default=None, description="Log Analytics workspace ID (GUID)")
    endpoint: str = DEFAULT_ENDPOINT
    api_version: str = DEFAULT_API_VERSION
    source_system: str = Field(default="HAIDR-TIX", min_length=1, max_length=64)
    batch_size: int = Field(default=MAX_OBJECTS_PER_REQUEST, ge=1, le=MAX_OBJECTS_PER_REQUEST)
    allowed_hosts: list[str] = Field(default_factory=lambda: ["api.ti.sentinel.azure.com"])
    object_types: list[str] = Field(default_factory=lambda: list(UPLOADABLE_TYPES))

    @field_validator("workspace_id")
    @classmethod
    def _workspace(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            return str(uuid.UUID(v))
        except ValueError as exc:
            raise ValueError("workspace_id must be the workspace GUID") from exc

    @field_validator("endpoint")
    @classmethod
    def _endpoint(cls, v: str) -> str:
        if not v.startswith("https://") or "{workspace_id}" not in v:
            raise ValueError("endpoint must be https:// and contain {workspace_id}")
        return v

    @field_validator("object_types")
    @classmethod
    def _types(cls, v: list[str]) -> list[str]:
        bad = sorted(set(v) - set(UPLOADABLE_TYPES))
        if bad:
            raise ValueError(f"unsupported object types {bad}")
        return v

    def url(self, workspace_id: str | None = None) -> str:
        ws = workspace_id or self.workspace_id or "<WORKSPACE_ID>"
        url = f"{self.endpoint.format(workspace_id=ws)}?api-version={self.api_version}"
        host = urlsplit(url).hostname or ""
        if host.lower() not in {h.lower() for h in self.allowed_hosts}:
            raise UploadRefused(f"endpoint host {host!r} is not in allowed_hosts")
        return url


def _objects(bundle: Mapping[str, Any] | Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(bundle, Mapping):
        if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
            raise ValueError("expected a STIX 2.1 bundle with an 'objects' list")
        return [dict(o) for o in bundle["objects"]]
    return [dict(o) for o in bundle]


def check_object(obj: Mapping[str, Any]) -> str | None:
    """Return a reason the object cannot be uploaded, or None."""
    otype, oid = obj.get("type"), str(obj.get("id", ""))
    if not otype or not oid.startswith(f"{otype}--"):
        return "missing type or id does not match type"
    try:
        uuid.UUID(oid.split("--", 1)[1])
    except ValueError:
        return "id is not '<type>--<uuid>'"
    if obj.get("spec_version") != "2.1":
        return "spec_version must be 2.1"
    if "created" not in obj:
        return "missing created"
    if otype != "marking-definition" and "modified" not in obj:
        return "missing modified"
    if otype == "indicator" and not all(obj.get(k) for k in ("pattern", "pattern_type", "valid_from")):
        return "indicator needs pattern, pattern_type and valid_from"
    return None


@dataclass
class PayloadPlan:
    payloads: list[dict[str, Any]]
    skipped: list[tuple[str, str]]
    counts: dict[str, int]


def build_payloads(
    bundle: Mapping[str, Any] | Iterable[Mapping[str, Any]], config: SentinelUploadConfig | None = None
) -> PayloadPlan:
    """Split a bundle into upload payloads. Shared objects (identity, markings) go first."""
    config = config or SentinelUploadConfig()
    keep: dict[tuple[str, str], dict[str, Any]] = {}
    skipped: list[tuple[str, str]] = []
    for obj in _objects(bundle):
        oid = str(obj.get("id", "?"))
        if obj.get("type") not in config.object_types:
            skipped.append((oid, f"type {obj.get('type')!r} is not uploaded"))
            continue
        reason = check_object(obj)
        if reason:
            skipped.append((oid, reason))
            continue
        keep[(oid, str(obj.get("modified", obj.get("created"))))] = obj
    ordered = sorted(keep.values(), key=lambda o: (_FIRST.get(o["type"], 1), o["type"], o["id"]))
    payloads = [
        {"sourcesystem": config.source_system, "stixobjects": ordered[i : i + config.batch_size]}
        for i in range(0, len(ordered), config.batch_size)
    ]
    return PayloadPlan(payloads, skipped, dict(sorted(Counter(o["type"] for o in ordered).items())))


def write_review_package(
    plan: PayloadPlan, out_dir: Path, config: SentinelUploadConfig | None = None
) -> list[Path]:
    """Write payload files, REVIEW.md and SHA256SUMS for human review. Sends nothing."""
    config = config or SentinelUploadConfig()
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for i, payload in enumerate(plan.payloads, 1):
        path = out_dir / f"payload-{i:04d}.json"
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written.append(path)
    review = [
        "# Microsoft Sentinel upload API - review package",
        "",
        "Generated by HAIDR-TIX (https://tix.haidr.net). **Nothing has been sent.**",
        "",
        "The recommended integration is the *Threat Intelligence - TAXII* data connector. Use these",
        "payloads only if the TAXII connector is not an option.",
        "",
        f"- Endpoint: `{config.url(config.workspace_id or '<WORKSPACE_ID>')}`",
        f"- API version: `{config.api_version}` (verify against current Microsoft documentation)",
        f"- Source system: `{config.source_system}`",
        f"- Payloads: {len(plan.payloads)} (at most {config.batch_size} objects each)",
        f"- Sending enabled in configuration: {'yes' if config.enabled else 'no'}",
        "",
        "| Object type | Count |",
        "|---|---|",
        *(f"| {t} | {n} |" for t, n in plan.counts.items()),
        "",
    ]
    if plan.skipped:
        review += ["## Skipped objects", "", "| Id | Reason |", "|---|---|"]
        review += [f"| `{oid}` | {reason} |" for oid, reason in plan.skipped[:500]]
        review.append("")
    review += [
        "## Before sending",
        "",
        "1. Confirm the workspace and that the identity used has only the role the upload API requires.",
        "2. Review the indicators: confidence, tier, expiry (`valid_until`) and revocations.",
        "3. Respect the published request-rate limits; send to a staging workspace first.",
    ]
    review_path = out_dir / "REVIEW.md"
    review_path.write_text("\n".join(review) + "\n", encoding="utf-8")
    written.append(review_path)
    sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in written)
    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_text(sums, encoding="utf-8")
    return [*written, sums_path]


class UploadTransport(Protocol):
    def post(self, url: str, *, json: Mapping[str, Any], headers: Mapping[str, str]) -> tuple[int, str]: ...


TokenProvider = Callable[[], str]


@dataclass
class UploadResult:
    index: int
    objects: int
    status_code: int
    body: str


def send(
    plan: PayloadPlan,
    config: SentinelUploadConfig,
    *,
    approved: bool,
    transport: UploadTransport | None,
    token_provider: TokenProvider | None,
) -> list[UploadResult]:
    """Send reviewed payloads. Every safety control must pass; stops at the first failure."""
    if not config.enabled:
        raise UploadRefused(
            "sending is disabled (enabled: false). Review the package and deploy it manually."
        )
    if not approved:
        raise UploadRefused("sending requires an explicit approval flag")
    if not config.workspace_id:
        raise UploadRefused("workspace_id is not configured")
    if transport is None or token_provider is None:
        raise UploadRefused("no transport or token provider was supplied; HAIDR-TIX ships no Azure client")
    url = config.url()
    results: list[UploadResult] = []
    for i, payload in enumerate(plan.payloads, 1):
        headers = {"Authorization": f"Bearer {token_provider()}", "Content-Type": "application/json"}
        status, body = transport.post(url, json=payload, headers=headers)
        results.append(UploadResult(i, len(payload["stixobjects"]), status, body[:2000]))
        if status >= 300:
            break
    return results
