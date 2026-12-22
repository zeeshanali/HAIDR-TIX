"""GitHub Releases adapter.

- Version detection via the release ``tag_name`` (plus ETag on the release API call).
- Downloads only the assets named in ``options.assets`` (exact names or glob patterns).
- Integrity: the ``integrity.sha256sums_asset`` file and/or GitHub's per-asset
  ``digest``; any mismatch rejects the whole fetch (last-known-good is kept).
- ``mode: monitor`` is metadata-only: no asset is downloaded.
- Archives listed in ``options.archive_members`` are read in memory with limits;
  only the named members become artifacts. Nothing is ever extracted or executed.

Options: ``repo`` (owner/name; derived from ``url``/``homepage`` if absent), ``tag``
(default ``latest``), ``assets``, ``archive_members`` ({asset: [members]}),
``api_base`` (default https://api.github.com), ``complete_snapshot`` (default true),
``allow_no_release`` (monitor mode only: a repository that has never published a
release is reported as such instead of failing; default false).
"""

from __future__ import annotations

import fnmatch
import json
import re
from typing import Any, ClassVar
from urllib.parse import quote

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact, health_from_exception
from haidr_tix.collectors.feeds import verify_with_config
from haidr_tix.collectors.http import HttpError, StatusError
from haidr_tix.collectors.integrity import (
    IntegrityError,
    parse_sha256sums,
    verify_github_digest,
    verify_sha256,
)
from haidr_tix.domain import FetchResult, IntegrityReport, RawArtifact, SourceHealth, SourceMode

_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_GH_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$")
GITHUB_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
NO_RELEASE_TAG = "(none)"


def resolve_repo(ctx: FetchContext) -> str:
    repo = ctx.option("repo")
    if not repo:
        for candidate in (ctx.source.url, ctx.source.homepage):
            m = _GH_URL.match(candidate or "")
            if m:
                repo = m.group(1)
                break
    if not repo or not _REPO.match(str(repo)) or any(part in (".", "..") for part in str(repo).split("/")):
        raise AdapterError(f"source {ctx.source.id}: options.repo must be 'owner/name'", kind="misconfigured")
    return str(repo)


def _media_type(name: str) -> str:
    lower = name.lower()
    if lower.endswith((".json", ".ndjson")):
        return "application/json"
    if lower.endswith(".csv"):
        return "text/csv"
    if lower.endswith((".yaml", ".yml")):
        return "application/yaml"
    if lower.endswith(".zip"):
        return "application/zip"
    if lower.endswith((".tar.gz", ".tgz")):
        return "application/gzip"
    return "text/plain"


class GitHubReleaseAdapter:
    kind: ClassVar[str] = "github_release"

    def _release_url(self, ctx: FetchContext) -> str:
        api = str(ctx.option("api_base", "https://api.github.com")).rstrip("/")
        repo = resolve_repo(ctx)
        tag = str(ctx.option("tag", "latest"))
        if tag == "latest":
            return f"{api}/repos/{repo}/releases/latest"
        return f"{api}/repos/{repo}/releases/tags/{quote(tag, safe='')}"

    def _get_release(
        self, ctx: FetchContext, *, conditional: bool
    ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            resp = ctx.http.get(
                self._release_url(ctx),
                headers=GITHUB_HEADERS,
                etag=ctx.state.get("etag") if conditional else None,
            )
        except StatusError as exc:
            if (
                exc.status_code == 404
                and ctx.option("allow_no_release", False)
                and ctx.source.mode is not SourceMode.INGEST
            ):
                return {"tag_name": NO_RELEASE_TAG, "assets": [], "no_release": True}, None
            raise
        if resp.not_modified:
            return None, resp.etag
        try:
            release = resp.json()
        except ValueError as exc:
            raise AdapterError("GitHub release API returned invalid JSON", kind="parse_error") from exc
        if not isinstance(release, dict) or "tag_name" not in release:
            raise AdapterError("unexpected GitHub release API response", kind="parse_error")
        return release, resp.etag

    def check(self, ctx: FetchContext) -> SourceHealth:
        try:
            release, _ = self._get_release(ctx, conditional=False)
        except (HttpError, AdapterError) as exc:
            return health_from_exception(ctx.source.id, exc)
        assert release is not None
        return SourceHealth(
            source_id=ctx.source.id,
            ok=True,
            status="ok",
            detail=(
                "repository has no published release"
                if release.get("no_release")
                else f"latest release {release.get('tag_name')} published {release.get('published_at')}"
            ),
            upstream_version=str(release.get("tag_name")),
        )

    def fetch(self, ctx: FetchContext) -> FetchResult:
        release, etag = self._get_release(ctx, conditional=True)
        if release is None:
            return FetchResult(
                source_id=ctx.source.id,
                not_modified=True,
                state=dict(ctx.state),
                upstream_version=ctx.state.get("tag"),
            )
        tag = str(release["tag_name"])
        state = {
            "tag": tag,
            "release_id": release.get("id"),
            "published_at": release.get("published_at"),
            "etag": etag,
        }
        if tag == ctx.state.get("tag") and not ctx.option("refetch_same_tag", False):
            return FetchResult(source_id=ctx.source.id, not_modified=True, state=state, upstream_version=tag)

        assets: list[dict[str, Any]] = [a for a in release.get("assets") or [] if isinstance(a, dict)]
        if ctx.source.mode is not SourceMode.INGEST:
            meta = {
                "repo": resolve_repo(ctx),
                "tag": tag,
                "name": release.get("name"),
                "published_at": release.get("published_at"),
                "html_url": release.get("html_url"),
                "prerelease": release.get("prerelease"),
                "assets": [
                    {"name": a.get("name"), "size": a.get("size"), "digest": a.get("digest")} for a in assets
                ],
            }
            body = json.dumps(meta, sort_keys=True, indent=2).encode()
            return FetchResult(
                source_id=ctx.source.id,
                artifacts=[artifact("release.json", body, media_type="application/json", version=tag)],
                state=state,
                upstream_version=tag,
            )
        return self._fetch_assets(ctx, assets, tag, state)

    def _select(self, ctx: FetchContext, assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
        wanted = [str(p) for p in (ctx.option("assets") or [])]
        if not wanted:
            raise AdapterError(
                f"source {ctx.source.id}: options.assets is required in ingest mode", kind="misconfigured"
            )
        chosen: list[dict[str, Any]] = []
        for pattern in wanted:
            matches = [a for a in assets if fnmatch.fnmatchcase(str(a.get("name", "")), pattern)]
            if not matches:
                raise AdapterError(f"release has no asset matching {pattern!r}", kind="upstream_changed")
            for a in matches:
                if a not in chosen:
                    chosen.append(a)
        return chosen

    def _download(self, ctx: FetchContext, asset: dict[str, Any]) -> bytes:
        size = asset.get("size")
        cap = ctx.source.limits.max_bytes or ctx.settings.http_max_bytes
        if isinstance(size, int) and size > cap:
            raise AdapterError(
                f"asset {asset.get('name')} is {size} bytes (cap {cap})", kind="response_too_large"
            )
        url = asset.get("browser_download_url")
        if not isinstance(url, str):
            raise AdapterError(f"asset {asset.get('name')} has no download URL", kind="upstream_changed")
        return ctx.http.get(url, headers={"Accept": "application/octet-stream"}).content

    def _fetch_assets(
        self, ctx: FetchContext, assets: list[dict[str, Any]], tag: str, state: dict[str, Any]
    ) -> FetchResult:
        by_name = {str(a.get("name")): a for a in assets}
        sums: dict[str, str] = {}
        sums_name = ctx.source.integrity.sha256sums_asset
        if sums_name:
            sums_asset = by_name.get(sums_name)
            if sums_asset is None:
                if ctx.source.integrity.require:
                    raise IntegrityError(f"release {tag} has no {sums_name} asset")
            else:
                sums = parse_sha256sums(self._download(ctx, sums_asset).decode("utf-8", errors="strict"))

        from haidr_tix.quarantine.archive import ArchiveLimits, read_archive

        members_cfg: dict[str, list[str]] = {
            str(k): [str(m) for m in v] for k, v in (ctx.option("archive_members") or {}).items()
        }
        out: list[RawArtifact] = []
        manifest_cache: dict[str, dict[str, str]] = {}
        for asset in self._select(ctx, assets):
            name = str(asset["name"])
            content = self._download(ctx, asset)
            reports: list[IntegrityReport] = []
            if name in sums:
                reports.append(verify_sha256(content, sums[name], method="sha256sums", name=name))
            digest = asset.get("digest")
            if ctx.source.integrity.use_github_digest and isinstance(digest, str) and digest:
                reports.append(verify_github_digest(content, digest, name=name))
            report = verify_with_config(ctx, name, content, reports, manifest_cache=manifest_cache)
            if name in members_cfg:
                limits = ArchiveLimits(
                    max_member_bytes=ctx.source.limits.max_bytes or ctx.settings.http_max_bytes
                )
                members = read_archive(name, content, limits=limits, only=members_cfg[name])
                for member_name, data in members.items():
                    out.append(
                        artifact(
                            f"{name}!{member_name}",
                            data,
                            media_type=_media_type(member_name),
                            url=asset.get("browser_download_url"),
                            version=tag,
                            integrity=IntegrityReport(
                                verified=report.verified,
                                method=f"archive-member:{report.method}",
                                detail=f"member of verified archive {name}",
                            ),
                        )
                    )
            else:
                out.append(
                    artifact(
                        name,
                        content,
                        media_type=_media_type(name),
                        url=asset.get("browser_download_url"),
                        version=tag,
                        integrity=report,
                    )
                )
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=out,
            state=state,
            upstream_version=tag,
            complete_snapshot=bool(ctx.option("complete_snapshot", True)),
        )
