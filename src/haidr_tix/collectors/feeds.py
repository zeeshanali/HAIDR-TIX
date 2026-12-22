"""Shared behaviour for adapters that fetch one document from one URL.

Used by the STIX bundle, HTTPS feed and CSV feed adapters. Incremental fetching
uses ETag/Last-Modified first and the SHA-256 of the body second, so a server
without validators still yields ``not_modified`` when nothing changed.
"""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import urlsplit

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact, health_from_exception
from haidr_tix.collectors.http import HttpError, ResponseTooLarge
from haidr_tix.collectors.integrity import (
    IntegrityError,
    combine,
    sha256_hex,
    verify_sha256,
    verify_signed_manifest,
)
from haidr_tix.domain import FetchResult, IntegrityReport, SourceHealth

PROBE_BYTES = 256 * 1024


def verify_with_config(
    ctx: FetchContext,
    name: str,
    content: bytes,
    reports: list[IntegrityReport] | None = None,
    *,
    manifest_cache: dict[str, dict[str, str]] | None = None,
) -> IntegrityReport:
    """Apply the source's pinned hashes / signed manifest on top of adapter-specific ``reports``.

    Raises :class:`IntegrityError` on any mismatch, or when ``integrity.require`` is set and
    nothing could be verified.
    """
    cfg = ctx.source.integrity
    out = list(reports or [])
    pinned = cfg.pinned_sha256.get(name)
    if pinned:
        out.append(verify_sha256(content, pinned, method="pinned-sha256", name=name))
    if cfg.signed_manifest_url:
        if not (cfg.signature_url and cfg.public_key_pem):
            raise IntegrityError("signed_manifest_url needs signature_url and public_key_pem")
        cache = manifest_cache if manifest_cache is not None else {}
        if "files" not in cache:
            manifest = ctx.http.get(cfg.signed_manifest_url).content
            signature = ctx.http.get(cfg.signature_url, max_bytes=4096).content
            cache["files"] = verify_signed_manifest(manifest, signature, cfg.public_key_pem)
        expected = cache["files"].get(name)
        if expected is None:
            raise IntegrityError(f"{name} is not listed in the signed manifest")
        out.append(verify_sha256(content, expected, method="signed-manifest", name=name))
    report = combine(out)
    if cfg.require and not report.verified:
        raise IntegrityError(f"{name}: integrity verification is required but no method verified it")
    return report


class SingleUrlFeedAdapter:
    """Base class; subclasses set ``kind`` and ``media_type``."""

    kind: ClassVar[str] = "https_feed"
    media_type: ClassVar[str] = "application/octet-stream"

    def _url(self, ctx: FetchContext) -> str:
        if not ctx.source.url:
            raise AdapterError(f"source {ctx.source.id} has no url", kind="misconfigured")
        return ctx.source.url

    def _name(self, ctx: FetchContext) -> str:
        explicit = ctx.option("artifact_name")
        if explicit:
            return str(explicit)
        path = urlsplit(self._url(ctx)).path.rstrip("/")
        return path.rsplit("/", 1)[-1] or f"{ctx.source.id}.dat"

    def _headers(self, ctx: FetchContext) -> dict[str, str]:
        headers = {str(k): str(v) for k, v in (ctx.option("headers") or {}).items()}
        headers.setdefault("Accept", self.media_type)
        return headers

    def check(self, ctx: FetchContext) -> SourceHealth:
        try:
            resp = ctx.http.get(
                self._url(ctx),
                headers=self._headers(ctx),
                etag=ctx.state.get("etag"),
                last_modified=ctx.state.get("last_modified"),
                max_bytes=PROBE_BYTES,
            )
        except ResponseTooLarge:
            return SourceHealth(source_id=ctx.source.id, ok=True, status="ok", detail="reachable")
        except (HttpError, AdapterError) as exc:
            return health_from_exception(ctx.source.id, exc)
        detail = "not modified" if resp.not_modified else "reachable"
        return SourceHealth(
            source_id=ctx.source.id,
            ok=True,
            status="ok",
            detail=detail,
            latency_ms=resp.elapsed_ms,
            upstream_version=resp.etag or resp.last_modified,
        )

    def fetch(self, ctx: FetchContext) -> FetchResult:
        url = self._url(ctx)
        resp = ctx.http.get(
            url,
            headers=self._headers(ctx),
            etag=ctx.state.get("etag"),
            last_modified=ctx.state.get("last_modified"),
        )
        prev_version = ctx.state.get("version")
        if resp.not_modified:
            return FetchResult(
                source_id=ctx.source.id,
                not_modified=True,
                state=dict(ctx.state),
                upstream_version=prev_version,
            )
        digest = sha256_hex(resp.content)
        new_state: dict[str, Any] = {
            "etag": resp.etag,
            "last_modified": resp.last_modified,
            "sha256": digest,
            "version": resp.etag or resp.last_modified or digest[:16],
        }
        if digest == ctx.state.get("sha256"):
            return FetchResult(
                source_id=ctx.source.id,
                not_modified=True,
                state=new_state,
                upstream_version=new_state["version"],
            )
        name = self._name(ctx)
        report = verify_with_config(ctx, name, resp.content)
        art = artifact(
            name,
            resp.content,
            media_type=resp.headers.get("content-type", self.media_type).split(";")[0].strip()
            or self.media_type,
            url=resp.url,
            version=new_state["version"],
            integrity=report,
        )
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=[art],
            state=new_state,
            upstream_version=new_state["version"],
            complete_snapshot=bool(ctx.option("complete_snapshot", True)),
        )
