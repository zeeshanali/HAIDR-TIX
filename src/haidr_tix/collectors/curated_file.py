"""Analyst-curated files (ADR-017).

Curated YAML files live in the deployment's curated directory
(``settings.resolved_curated_dir``, git-ignored by default) and are named by
``options.file``. Paths may not escape that directory.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact
from haidr_tix.collectors.feeds import verify_with_config
from haidr_tix.collectors.local_fixture import read_local_file
from haidr_tix.domain import FetchResult, SourceHealth


class CuratedFileAdapter:
    kind: ClassVar[str] = "curated_file"

    def _path(self, ctx: FetchContext) -> Path:
        name = ctx.option("file")
        if not name:
            raise AdapterError(f"source {ctx.source.id}: options.file is required", kind="misconfigured")
        # The operator's curated directory wins; transcriptions shipped with the
        # configuration (``<sources file dir>/curated``) are the read-only fallback.
        bases = [
            ctx.settings.resolved_curated_dir.resolve(),
            (Path(ctx.settings.sources_file).parent / "curated").resolve(),
        ]
        candidates: list[Path] = []
        for base in bases:
            path = (base / str(name)).resolve()
            if base not in path.parents:
                raise AdapterError(f"curated file {name!r} escapes {base}", kind="misconfigured")
            candidates.append(path)
        return next((c for c in candidates if c.is_file()), candidates[0])

    def check(self, ctx: FetchContext) -> SourceHealth:
        try:
            path = self._path(ctx)
        except AdapterError as exc:
            return SourceHealth(source_id=ctx.source.id, ok=False, status="misconfigured", detail=str(exc))
        if not path.is_file():
            return SourceHealth(
                source_id=ctx.source.id, ok=False, status="unreachable", detail=f"{path} not found"
            )
        return SourceHealth(source_id=ctx.source.id, ok=True, status="ok", detail=str(path))

    def fetch(self, ctx: FetchContext) -> FetchResult:
        path = self._path(ctx)
        content = read_local_file(path, ctx.source.limits.max_bytes or 10 * 1024 * 1024)
        art = artifact(
            path.name,
            content,
            media_type="application/yaml",
            integrity=verify_with_config(ctx, path.name, content),
        )
        if art.sha256 == ctx.state.get("sha256"):
            return FetchResult(
                source_id=ctx.source.id,
                not_modified=True,
                state=dict(ctx.state),
                upstream_version=art.sha256[:16],
            )
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=[art],
            state={"sha256": art.sha256},
            upstream_version=art.sha256[:16],
            complete_snapshot=True,
        )
