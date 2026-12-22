"""GitHub repository adapter.

Change detection uses the head commit SHA of ``options.ref`` (default ``main``). In
``mode: monitor`` only that commit id is recorded. In ``mode: ingest`` the files in
``options.paths`` are fetched *at that exact commit* via the contents API (metadata)
and ``raw.githubusercontent.com`` (bytes), and each file is verified against the
git blob SHA the API reports.

Options: ``repo``, ``ref``, ``paths`` (list), ``api_base``, ``raw_base``,
``complete_snapshot`` (default true).
"""

from __future__ import annotations

import json
from typing import Any, ClassVar
from urllib.parse import quote

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact, health_from_exception
from haidr_tix.collectors.feeds import verify_with_config
from haidr_tix.collectors.github_release import GITHUB_HEADERS, _media_type, resolve_repo
from haidr_tix.collectors.http import HttpError
from haidr_tix.collectors.integrity import verify_git_blob
from haidr_tix.domain import FetchResult, RawArtifact, SourceHealth, SourceMode


class GitHubRepoAdapter:
    kind: ClassVar[str] = "github_repo"

    @staticmethod
    def _api(ctx: FetchContext) -> str:
        return str(ctx.option("api_base", "https://api.github.com")).rstrip("/")

    def _head(self, ctx: FetchContext, *, conditional: bool) -> tuple[str | None, str | None]:
        repo = resolve_repo(ctx)
        ref = quote(str(ctx.option("ref", "main")), safe="")
        resp = ctx.http.get(
            f"{self._api(ctx)}/repos/{repo}/commits/{ref}",
            headers={**GITHUB_HEADERS, "Accept": "application/vnd.github.sha"},
            etag=ctx.state.get("etag") if conditional else None,
            max_bytes=4096,
        )
        if resp.not_modified:
            return None, resp.etag
        sha = resp.content.decode("ascii", errors="replace").strip()
        if len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha):
            raise AdapterError("GitHub returned an unexpected commit id", kind="parse_error")
        return sha, resp.etag

    def check(self, ctx: FetchContext) -> SourceHealth:
        try:
            sha, _ = self._head(ctx, conditional=False)
        except (HttpError, AdapterError) as exc:
            return health_from_exception(ctx.source.id, exc)
        return SourceHealth(
            source_id=ctx.source.id, ok=True, status="ok", detail=f"head {sha}", upstream_version=sha
        )

    def fetch(self, ctx: FetchContext) -> FetchResult:
        sha, etag = self._head(ctx, conditional=True)
        if sha is None or sha == ctx.state.get("commit"):
            state: dict[str, Any] = {**ctx.state, "etag": etag or ctx.state.get("etag")}
            return FetchResult(
                source_id=ctx.source.id,
                not_modified=True,
                state=state,
                upstream_version=ctx.state.get("commit"),
            )
        state = {"commit": sha, "etag": etag}
        repo = resolve_repo(ctx)
        if ctx.source.mode is not SourceMode.INGEST:
            body = json.dumps(
                {
                    "repo": repo,
                    "ref": ctx.option("ref", "main"),
                    "commit": sha,
                    "previous": ctx.state.get("commit"),
                },
                sort_keys=True,
                indent=2,
            ).encode()
            return FetchResult(
                source_id=ctx.source.id,
                artifacts=[artifact("commit.json", body, media_type="application/json", version=sha)],
                state=state,
                upstream_version=sha,
            )
        paths = [str(p) for p in (ctx.option("paths") or [])]
        if not paths:
            raise AdapterError(
                f"source {ctx.source.id}: options.paths is required in ingest mode", kind="misconfigured"
            )
        raw_base = str(ctx.option("raw_base", "https://raw.githubusercontent.com")).rstrip("/")
        out: list[RawArtifact] = []
        for path in paths:
            if path.startswith("/") or ".." in path.split("/"):
                raise AdapterError(f"unsafe repository path {path!r}", kind="misconfigured")
            meta_resp = ctx.http.get(
                f"{self._api(ctx)}/repos/{repo}/contents/{quote(path)}",
                headers=GITHUB_HEADERS,
                params={"ref": sha},
                max_bytes=2 * 1024 * 1024,
            )
            meta = meta_resp.json()
            if (
                not isinstance(meta, dict)
                or meta.get("type") != "file"
                or not isinstance(meta.get("sha"), str)
            ):
                raise AdapterError(f"{path} is not a file in {repo}@{sha}", kind="upstream_changed")
            content = ctx.http.get(f"{raw_base}/{repo}/{sha}/{quote(path)}").content
            report = verify_with_config(
                ctx, path, content, [verify_git_blob(content, meta["sha"], name=path)]
            )
            out.append(
                artifact(
                    path,
                    content,
                    media_type=_media_type(path),
                    url=meta.get("html_url"),
                    version=sha,
                    integrity=report,
                )
            )
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=out,
            state=state,
            upstream_version=sha,
            complete_snapshot=bool(ctx.option("complete_snapshot", True)),
        )
