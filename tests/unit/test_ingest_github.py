"""GitHub release and repository adapters against a mocked GitHub API (respx)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from haidr_tix.collectors.base import AdapterError, get_adapter
from haidr_tix.collectors.integrity import IntegrityError, git_blob_sha1
from haidr_tix.config.settings import Settings
from haidr_tix.parsers.registry import parse_artifact
from tests.unit.ingest_helpers import context, make_source

REPO = "example-org/agentic-detections"
API = f"https://api.github.com/repos/{REPO}"
ASSET = "agentic-attack-detections-stix2.1.json"
GH_HOSTS = ["api.github.com", "github.com", "release-assets.githubusercontent.com"]


@pytest.fixture
def bundle(fixtures_dir: Path) -> bytes:
    return (fixtures_dir / "stix" / "agentic-attack-detections-synthetic.json").read_bytes()


def _asset(name: str, content: bytes, *, digest: str | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "size": len(content),
        "digest": digest if digest is not None else f"sha256:{hashlib.sha256(content).hexdigest()}",
        "browser_download_url": f"https://github.com/{REPO}/releases/download/v1.2.0/{name}",
    }


def _release_router(
    files: dict[str, bytes], *, tag: str = "v1.2.0", digests: dict[str, str] | None = None
) -> respx.Router:
    router = respx.Router(assert_all_called=False)
    release = {
        "id": 42,
        "tag_name": tag,
        "name": f"Release {tag}",
        "published_at": "2026-12-11T02:03:41Z",
        "html_url": f"https://github.com/{REPO}/releases/tag/{tag}",
        "prerelease": False,
        "assets": [_asset(n, c, digest=(digests or {}).get(n)) for n, c in files.items()],
    }
    router.get(f"{API}/releases/latest").mock(
        return_value=httpx.Response(200, json=release, headers={"ETag": '"rel-1"'})
    )
    for name, content in files.items():
        blob = f"https://release-assets.githubusercontent.com/blob/{name}"
        router.get(f"https://github.com/{REPO}/releases/download/{tag}/{name}").mock(
            return_value=httpx.Response(302, headers={"Location": blob})
        )
        router.get(blob).mock(return_value=httpx.Response(200, content=content))
    return router


def _release_source(**overrides: Any) -> Any:
    data: dict[str, Any] = {
        "id": "gh-release",
        "adapter": "github_release",
        "format": "stix2.1-bundle",
        "url": f"https://github.com/{REPO}/releases",
        "allowed_hosts": GH_HOSTS,
        "integrity": {"require": True, "sha256sums_asset": "SHA256SUMS.txt", "use_github_digest": True},
        "options": {"repo": REPO, "assets": [ASSET]},
    }
    data.update(overrides)
    return make_source(**data)


def _sums(files: dict[str, bytes]) -> bytes:
    return "".join(f"{hashlib.sha256(c).hexdigest()}  {n}\n" for n, c in files.items()).encode()


# ------------------------------------------------------------------ release: end to end
def test_github_release_end_to_end(settings: Settings, bundle: bytes) -> None:
    files = {ASSET: bundle, "other.rules": b"alert ip any any -> any any (sid:1;)\n"}
    files["SHA256SUMS.txt"] = _sums(files)
    router = _release_router(files)
    adapter = get_adapter("github_release")
    ctx = context(settings, _release_source(), httpx.MockTransport(router.handler))
    try:
        result = adapter.fetch(ctx)
    finally:
        ctx.close()

    assert not result.not_modified
    assert result.upstream_version == "v1.2.0"
    assert [a.name for a in result.artifacts] == [ASSET]  # only the configured asset
    art = result.artifacts[0]
    assert art.content == bundle
    assert art.integrity.verified
    assert art.integrity.method == "sha256sums+github-digest"
    assert result.state["tag"] == "v1.2.0" and result.state["etag"] == '"rel-1"'
    assert result.complete_snapshot

    parsed = parse_artifact("stix2.1-bundle", art.content, source_id="gh-release")
    assert len(parsed.assertions) == 13 and parsed.error_count == 4

    # same tag again -> not modified, nothing downloaded
    calls_before = router.calls.call_count
    ctx2 = context(settings, _release_source(), httpx.MockTransport(router.handler), state=result.state)
    try:
        again = adapter.fetch(ctx2)
    finally:
        ctx2.close()
    assert again.not_modified and again.upstream_version == "v1.2.0"
    assert router.calls.call_count == calls_before + 1  # only the release metadata call


def test_github_release_304_on_release_metadata(settings: Settings) -> None:
    router = respx.Router(assert_all_called=False)
    router.get(f"{API}/releases/latest").mock(return_value=httpx.Response(304))
    state = {"tag": "v1.2.0", "etag": '"rel-1"'}
    ctx = context(settings, _release_source(), httpx.MockTransport(router.handler), state=state)
    try:
        result = get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()
    assert result.not_modified
    assert router.calls.last.request.headers["If-None-Match"] == '"rel-1"'


def test_sha256sums_mismatch_rejects_release(settings: Settings, bundle: bytes) -> None:
    files = {ASSET: bundle}
    files["SHA256SUMS.txt"] = f"{'0' * 64}  {ASSET}\n".encode()
    router = _release_router(files)
    ctx = context(settings, _release_source(), httpx.MockTransport(router.handler))
    try:
        with pytest.raises(IntegrityError):
            get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()


def test_github_digest_mismatch_rejects_release(settings: Settings, bundle: bytes) -> None:
    files = {ASSET: bundle}
    router = _release_router(files, digests={ASSET: f"sha256:{'f' * 64}"})
    src = _release_source(integrity={"require": True, "use_github_digest": True})
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        with pytest.raises(IntegrityError):
            get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()


def test_github_digest_alone_verifies(settings: Settings, bundle: bytes) -> None:
    router = _release_router({ASSET: bundle})
    src = _release_source(integrity={"require": True, "use_github_digest": True})
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        result = get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()
    assert result.artifacts[0].integrity.method == "github-digest"


def test_required_integrity_without_any_data_fails(settings: Settings, bundle: bytes) -> None:
    router = _release_router({ASSET: bundle}, digests={ASSET: ""})
    src = _release_source(integrity={"require": True, "use_github_digest": True})
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        with pytest.raises(IntegrityError, match="required"):
            get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()


def test_missing_asset_is_an_upstream_change(settings: Settings) -> None:
    router = _release_router({"something-else.json": b"{}"})
    ctx = context(settings, _release_source(integrity={}), httpx.MockTransport(router.handler))
    try:
        with pytest.raises(AdapterError) as err:
            get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()
    assert err.value.kind == "upstream_changed"


def test_oversized_asset_is_refused_before_download(settings: Settings) -> None:
    router = _release_router({ASSET: b"x" * 5000})
    src = _release_source(integrity={}, limits={"max_bytes": 1000})
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        with pytest.raises(AdapterError) as err:
            get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()
    assert err.value.kind == "response_too_large"
    assert not any("release-assets" in str(c.request.url) for c in router.calls)


def test_redirect_to_unlisted_asset_host_is_blocked(settings: Settings, bundle: bytes) -> None:
    router = _release_router({ASSET: bundle})
    src = _release_source(integrity={}, allowed_hosts=["api.github.com", "github.com"])
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        with pytest.raises(Exception, match="not in the source allow-list"):
            get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()


def test_archive_members_are_read_safely(settings: Settings, bundle: bytes) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("feeds/stix.json", bundle)
        zf.writestr("feeds/unused.txt", b"ignored")
    archive = buf.getvalue()
    files = {"indicators.zip": archive}
    files["SHA256SUMS.txt"] = _sums(files)
    router = _release_router(files)
    src = _release_source(
        options={
            "repo": REPO,
            "assets": ["indicators.zip"],
            "archive_members": {"indicators.zip": ["feeds/stix.json"]},
        }
    )
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        result = get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()
    assert [a.name for a in result.artifacts] == ["indicators.zip!feeds/stix.json"]
    assert result.artifacts[0].content == bundle
    assert result.artifacts[0].integrity.method.startswith("archive-member:")


def test_monitor_mode_records_metadata_only(settings: Settings, bundle: bytes) -> None:
    router = _release_router({ASSET: bundle})
    src = _release_source(mode="monitor", integrity={}, options={"repo": REPO})
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        result = get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()
    assert [a.name for a in result.artifacts] == ["release.json"]
    meta = json.loads(result.artifacts[0].content)
    assert meta["tag"] == "v1.2.0" and meta["assets"][0]["name"] == ASSET
    assert all("download" not in str(c.request.url) for c in router.calls)


def test_monitor_without_any_release(settings: Settings) -> None:
    router = respx.Router(assert_all_called=False)
    router.get(f"{API}/releases/latest").mock(return_value=httpx.Response(404, json={"message": "Not Found"}))
    src = _release_source(mode="monitor", integrity={}, options={"repo": REPO, "allow_no_release": True})
    adapter = get_adapter("github_release")
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        health = adapter.check(ctx)
        first = adapter.fetch(ctx)
    finally:
        ctx.close()
    assert health.ok and "no published release" in health.detail
    assert first.upstream_version == "(none)"
    ctx2 = context(settings, src, httpx.MockTransport(router.handler), state=first.state)
    try:
        assert adapter.fetch(ctx2).not_modified
    finally:
        ctx2.close()


def test_missing_release_still_fails_in_ingest_mode(settings: Settings) -> None:
    router = respx.Router(assert_all_called=False)
    router.get(f"{API}/releases/latest").mock(return_value=httpx.Response(404))
    src = _release_source(options={"repo": REPO, "assets": [ASSET], "allow_no_release": True})
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        with pytest.raises(Exception, match="404"):
            get_adapter("github_release").fetch(ctx)
        assert not get_adapter("github_release").check(ctx).ok
    finally:
        ctx.close()


@pytest.mark.parametrize("repo", ["../etc", "owner/..", "a/b/c", "owner/", "owner name/x"])
def test_invalid_repo_option_is_misconfigured(settings: Settings, repo: str) -> None:
    src = _release_source(options={"repo": repo, "assets": [ASSET]})
    ctx = context(settings, src, httpx.MockTransport(lambda r: httpx.Response(500)))
    try:
        with pytest.raises(AdapterError) as err:
            get_adapter("github_release").fetch(ctx)
    finally:
        ctx.close()
    assert err.value.kind == "misconfigured"


# ------------------------------------------------------------------ repository
SHA_A = "a" * 40
SHA_B = "b" * 40


def _repo_source(**overrides: Any) -> Any:
    data: dict[str, Any] = {
        "id": "gh-repo",
        "adapter": "github_repo",
        "format": "stix2.1-bundle",
        "url": f"https://github.com/{REPO}",
        "allowed_hosts": ["api.github.com", "raw.githubusercontent.com"],
        "options": {"repo": REPO, "ref": "main", "paths": ["feeds/stix.json"]},
    }
    data.update(overrides)
    return make_source(**data)


def _repo_router(head: str, files: dict[str, bytes], *, blob_override: str | None = None) -> respx.Router:
    router = respx.Router(assert_all_called=False)
    router.get(f"{API}/commits/main").mock(return_value=httpx.Response(200, text=head))
    for path, content in files.items():
        router.get(f"{API}/contents/{path}").mock(
            return_value=httpx.Response(
                200,
                json={
                    "type": "file",
                    "sha": blob_override or git_blob_sha1(content),
                    "html_url": "https://github.com/x",
                },
            )
        )
        router.get(f"https://raw.githubusercontent.com/{REPO}/{head}/{path}").mock(
            return_value=httpx.Response(200, content=content)
        )
    return router


def test_github_repo_ingest_verifies_blob_at_pinned_commit(settings: Settings, bundle: bytes) -> None:
    router = _repo_router(SHA_A, {"feeds/stix.json": bundle})
    ctx = context(settings, _repo_source(), httpx.MockTransport(router.handler))
    try:
        result = get_adapter("github_repo").fetch(ctx)
    finally:
        ctx.close()
    assert result.upstream_version == SHA_A
    assert result.artifacts[0].integrity.method == "git-blob-sha1"
    contents_call = next(c for c in router.calls if "/contents/" in str(c.request.url))
    assert contents_call.request.url.params["ref"] == SHA_A


def test_github_repo_blob_mismatch_rejects(settings: Settings, bundle: bytes) -> None:
    router = _repo_router(SHA_A, {"feeds/stix.json": bundle}, blob_override="c" * 40)
    ctx = context(settings, _repo_source(), httpx.MockTransport(router.handler))
    try:
        with pytest.raises(IntegrityError):
            get_adapter("github_repo").fetch(ctx)
    finally:
        ctx.close()


def test_github_repo_monitor_detects_new_commit(settings: Settings) -> None:
    src = _repo_source(mode="monitor", options={"repo": REPO, "ref": "main"})
    adapter = get_adapter("github_repo")
    ctx = context(settings, src, httpx.MockTransport(_repo_router(SHA_A, {}).handler))
    try:
        first = adapter.fetch(ctx)
    finally:
        ctx.close()
    assert [a.name for a in first.artifacts] == ["commit.json"]
    ctx = context(settings, src, httpx.MockTransport(_repo_router(SHA_A, {}).handler), state=first.state)
    try:
        assert adapter.fetch(ctx).not_modified
    finally:
        ctx.close()
    ctx = context(settings, src, httpx.MockTransport(_repo_router(SHA_B, {}).handler), state=first.state)
    try:
        changed = adapter.fetch(ctx)
    finally:
        ctx.close()
    assert json.loads(changed.artifacts[0].content)["previous"] == SHA_A


@pytest.mark.parametrize("path", ["../secrets.txt", "/etc/passwd", "a/../../b"])
def test_github_repo_unsafe_paths_are_refused(settings: Settings, path: str) -> None:
    router = _repo_router(SHA_A, {})
    src = _repo_source(options={"repo": REPO, "ref": "main", "paths": [path]})
    ctx = context(settings, src, httpx.MockTransport(router.handler))
    try:
        with pytest.raises(AdapterError, match="unsafe"):
            get_adapter("github_repo").fetch(ctx)
    finally:
        ctx.close()


def test_github_repo_rejects_garbage_commit_id(settings: Settings) -> None:
    router = _repo_router("<html>not a sha</html>", {})
    ctx = context(settings, _repo_source(mode="monitor"), httpx.MockTransport(router.handler))
    try:
        with pytest.raises(AdapterError):
            get_adapter("github_repo").fetch(ctx)
    finally:
        ctx.close()
