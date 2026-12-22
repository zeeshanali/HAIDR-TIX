"""Local file adapter (test fixtures, air-gapped imports).

Reads ``options.path`` (one file) or every file matching ``options.glob`` inside
``options.directory``. Relative paths are resolved against the directory of the
sources file, so a scheduled job does not depend on its working directory. Symlinks are
refused so a fixture directory cannot be used to read arbitrary files. Unchanged
content (same SHA-256 set) yields ``not_modified``.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import ClassVar

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact
from haidr_tix.collectors.feeds import verify_with_config
from haidr_tix.collectors.github_release import _media_type
from haidr_tix.domain import FetchResult, RawArtifact, SourceHealth


def read_local_file(path: Path, max_bytes: int) -> bytes:
    if path.is_symlink():
        raise AdapterError(f"{path} is a symlink (refused)", kind="misconfigured")
    if not path.is_file():
        raise AdapterError(f"{path} does not exist or is not a regular file", kind="misconfigured")
    size = path.stat().st_size
    if size > max_bytes:
        raise AdapterError(f"{path} is {size} bytes (cap {max_bytes})", kind="response_too_large")
    return path.read_bytes()


class LocalFixtureAdapter:
    kind: ClassVar[str] = "local_fixture"

    @staticmethod
    def _resolve(ctx: FetchContext, value: object) -> Path:
        path = Path(str(value))
        return path if path.is_absolute() else ctx.settings.sources_file.parent / path

    def _paths(self, ctx: FetchContext) -> list[Path]:
        if ctx.option("path"):
            return [self._resolve(ctx, ctx.option("path"))]
        directory = ctx.option("directory")
        if directory:
            base = self._resolve(ctx, directory)
            return sorted(p for p in base.glob(str(ctx.option("glob", "*"))) if p.is_file() or p.is_symlink())
        raise AdapterError(
            f"source {ctx.source.id}: options.path or options.directory is required", kind="misconfigured"
        )

    def check(self, ctx: FetchContext) -> SourceHealth:
        try:
            paths = self._paths(ctx)
            missing = [str(p) for p in paths if p.is_symlink() or not p.is_file()]
        except AdapterError as exc:
            return SourceHealth(source_id=ctx.source.id, ok=False, status="misconfigured", detail=str(exc))
        if missing or not paths:
            return SourceHealth(
                source_id=ctx.source.id,
                ok=False,
                status="unreachable",
                detail=f"missing or not a regular file: {missing}",
            )
        return SourceHealth(source_id=ctx.source.id, ok=True, status="ok", detail=f"{len(paths)} file(s)")

    def fetch(self, ctx: FetchContext) -> FetchResult:
        cap = ctx.source.limits.max_bytes or ctx.settings.http_max_bytes
        arts: list[RawArtifact] = []
        for path in self._paths(ctx):
            content = read_local_file(path, cap)
            report = verify_with_config(ctx, path.name, content)
            arts.append(
                artifact(
                    path.name,
                    content,
                    media_type=_media_type(path.name),
                    url=None,  # local paths are never recorded as provenance URLs
                    integrity=report,
                )
            )
        if not arts:
            raise AdapterError("no files matched", kind="misconfigured")
        digest = hashlib.sha256("".join(sorted(a.sha256 for a in arts)).encode()).hexdigest()
        state = {"sha256": digest}
        if digest == ctx.state.get("sha256"):
            return FetchResult(
                source_id=ctx.source.id, not_modified=True, state=state, upstream_version=digest[:16]
            )
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=arts,
            state=state,
            upstream_version=digest[:16],
            complete_snapshot=bool(ctx.option("complete_snapshot", True)),
        )
