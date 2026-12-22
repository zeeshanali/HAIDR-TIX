"""Phase-9 upstream rules-update workflow.

``check``    is a new release of an approved upstream available?
``update``   download only the approved assets of that release, verify them against the
             release's SHA256SUMS file, apply the licence policy, parse and diff the rules,
             validate them, and write a Markdown change report. Optionally (and only when
             asked) create a local review branch in a separate git worktree, and open a pull
             request from it.
``promote``  copy reviewed, valid rules from a staged update into ``detections/upstream/``
             with provenance metadata.

Nothing here deploys anything. Licence policy: rule content is copied only when the
upstream licence is permissive, has been reviewed, and its notice is recorded; otherwise
the workflow is reference-only (rule keys, titles, hashes and links, no content).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import subprocess
import uuid
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from haidr_tix.detection_rules.loader import load_and_validate
from haidr_tix.detection_rules.schema import ATTACK_ID, RuleMetadata, SidecarFile
from haidr_tix.detection_rules.validators import kql, suricata, yara
from haidr_tix.detection_rules.validators.base import Findings

#: Licences under which reviewed upstream content may be copied (with attribution).
COPY_LICENSES = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"})
GITHUB_HOSTS = (
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)
RULES_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://haidr.net/haidr-tix/upstream-rules")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_ASSET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")

AssetFormat = Literal["suricata", "yara", "yara_zip", "sentinel_json"]
Mode = Literal["copy", "reference-only"]


class UpdateError(RuntimeError):
    """The update was refused (integrity, policy or configuration problem)."""


# ------------------------------------------------------------------ configuration
class UpstreamLicense(BaseModel):
    model_config = ConfigDict(extra="forbid")

    spdx: str
    reviewed: bool = False
    notice: str = ""
    notes: str = ""


class UpstreamAsset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    format: AssetFormat

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not _ASSET_NAME.match(v):
            raise ValueError(f"invalid asset name {v!r}")
        return v


class Upstream(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    repo: str
    kind: Literal["github-release"] = "github-release"
    homepage: str = ""
    license: UpstreamLicense
    attribution: str
    sha256sums_asset: str
    assets: list[UpstreamAsset] = Field(min_length=1)
    max_asset_bytes: int = Field(default=32 * 1024 * 1024, ge=1024, le=256 * 1024 * 1024)

    @field_validator("name")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not _SLUG.match(v):
            raise ValueError(f"upstream name must be a lowercase slug, got {v!r}")
        return v

    @field_validator("repo")
    @classmethod
    def _repo(cls, v: str) -> str:
        if not _REPO.match(v):
            raise ValueError(f"repo must be 'owner/name', got {v!r}")
        return v

    @property
    def mode(self) -> Mode:
        lic = self.license
        if lic.spdx in COPY_LICENSES and lic.reviewed and lic.notice.strip():
            return "copy"
        return "reference-only"

    @property
    def mode_reason(self) -> str:
        lic = self.license
        if lic.spdx not in COPY_LICENSES:
            return f"licence {lic.spdx!r} is not on the permissive allow-list"
        if not lic.reviewed:
            return "licence has not been reviewed by a maintainer"
        if not lic.notice.strip():
            return "licence notice is not recorded in upstreams.yaml"
        return f"{lic.spdx}, reviewed, notice recorded"


class UpstreamsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = 1
    upstreams: list[Upstream] = Field(default_factory=list)


def load_upstreams(path: Path) -> list[Upstream]:
    doc = UpstreamsFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")) or {})
    names = [u.name for u in doc.upstreams]
    if len(names) != len(set(names)):
        raise UpdateError("duplicate upstream names in upstreams.yaml")
    return doc.upstreams


def get_upstream(path: Path, name: str) -> Upstream:
    for u in load_upstreams(path):
        if u.name == name:
            return u
    raise UpdateError(f"upstream {name!r} is not approved in {path}")


# ----------------------------------------------------------------------- fetching
@dataclass(frozen=True)
class ReleaseAsset:
    name: str
    url: str
    size: int = 0


@dataclass(frozen=True)
class Release:
    tag: str
    published_at: str
    html_url: str
    assets: tuple[ReleaseAsset, ...]

    def asset(self, name: str) -> ReleaseAsset | None:
        return next((a for a in self.assets if a.name == name), None)


class ReleaseFetcher(Protocol):
    def latest_release(self, repo: str) -> Release: ...

    def download(self, asset: ReleaseAsset, *, max_bytes: int) -> bytes: ...


class GitHubReleaseFetcher:
    """Reads GitHub releases through the hardened collector HTTP client.

    HTTPS only, GitHub hosts only (checked on every redirect hop), TLS verified,
    byte-capped. Unauthenticated: the public API allows 60 requests an hour.
    """

    def __init__(self, client: Any) -> None:
        self._client = client

    @classmethod
    def from_settings(cls, settings: Any) -> GitHubReleaseFetcher:
        from haidr_tix.collectors.http import SafeHttpClient

        return cls(
            SafeHttpClient(
                allowed_hosts=list(GITHUB_HOSTS),
                user_agent=settings.http_user_agent,
                connect_timeout=settings.http_connect_timeout_seconds,
                read_timeout=settings.http_read_timeout_seconds,
                total_deadline=settings.http_total_deadline_seconds,
                max_bytes=settings.http_max_bytes,
                max_retries=settings.http_max_retries,
                max_redirects=settings.http_max_redirects,
                ca_bundle=str(settings.http_ca_bundle) if settings.http_ca_bundle else None,
            )
        )

    def latest_release(self, repo: str) -> Release:
        if not _REPO.match(repo):
            raise UpdateError(f"invalid repo {repo!r}")
        resp = self._client.get(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
            max_bytes=4 * 1024 * 1024,
        )
        doc = resp.json()
        assets = tuple(
            ReleaseAsset(
                name=str(a["name"]), url=str(a["browser_download_url"]), size=int(a.get("size") or 0)
            )
            for a in doc.get("assets", [])
        )
        return Release(
            tag=str(doc["tag_name"]),
            published_at=str(doc.get("published_at") or ""),
            html_url=str(doc.get("html_url") or ""),
            assets=assets,
        )

    def download(self, asset: ReleaseAsset, *, max_bytes: int) -> bytes:
        return self._client.get(
            asset.url, headers={"Accept": "application/octet-stream"}, max_bytes=max_bytes
        ).content


# ---------------------------------------------------------------------- integrity
def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse ``sha256sum`` output (``<hex>  <name>`` or ``<hex> *<name>``)."""
    sums: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if not m:
            raise UpdateError(f"malformed checksum line: {line[:80]!r}")
        name = PurePosixPath(m.group(2).strip()).name
        if name in sums and sums[name] != m.group(1).lower():
            raise UpdateError(f"conflicting checksums for {name}")
        sums[name] = m.group(1).lower()
    return sums


def read_zip_members(
    data: bytes,
    *,
    suffixes: tuple[str, ...] = (".yar", ".yara"),
    max_members: int = 2000,
    max_member_bytes: int = 8 * 1024 * 1024,
    max_total_bytes: int = 64 * 1024 * 1024,
) -> dict[str, bytes]:
    """Read matching members of a zip archive in memory, refusing unsafe archives.

    Refuses absolute or parent-relative paths, symlinks, encrypted members, too many
    members and oversized content (sizes are enforced on the bytes actually read).
    Nothing is extracted to disk.
    """
    out: dict[str, bytes] = {}
    total = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise UpdateError(f"not a valid zip archive: {exc}") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            raise UpdateError(f"archive has {len(infos)} members (max {max_members})")
        for info in infos:
            name = info.filename
            parts = PurePosixPath(name).parts
            if name.startswith(("/", "\\")) or "\\" in name or ".." in parts or re.match(r"^[A-Za-z]:", name):
                raise UpdateError(f"unsafe path in archive: {name!r}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise UpdateError(f"symlink in archive: {name!r}")
            if info.flag_bits & 0x1:
                raise UpdateError(f"encrypted member in archive: {name!r}")
            if info.is_dir() or not name.lower().endswith(suffixes):
                continue
            if info.file_size > max_member_bytes:
                raise UpdateError(f"archive member too large: {name!r}")
            with zf.open(info) as fh:
                buf = fh.read(max_member_bytes + 1)
            if len(buf) > max_member_bytes:
                raise UpdateError(f"archive member too large: {name!r}")
            total += len(buf)
            if total > max_total_bytes:
                raise UpdateError("archive content exceeds the total size limit")
            out[name] = buf
    return out


# ------------------------------------------------------------------------ parsing
@dataclass
class UpstreamRule:
    key: str
    fmt: str
    title: str
    asset: str
    sha256: str
    text: str = field(repr=False)
    findings: list[str] = field(default_factory=list)
    member: str | None = None

    @property
    def has_errors(self) -> bool:
        return any(f.startswith("error ") for f in self.findings)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fmt_findings(findings: Findings) -> list[str]:
    return [f"{f.level} {f.code}: {f.message}" for f in findings.items]


def _decode(data: bytes, what: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UpdateError(f"{what} is not UTF-8 text") from exc


def _parse_suricata(asset: str, text: str) -> list[UpstreamRule]:
    rules, findings = suricata.parse_rules(text)
    if findings.errors:
        raise UpdateError(f"{asset}: {findings.errors[0]}")
    out = []
    for r in rules:
        if r.sid is None:
            continue
        single = suricata.validate(r.raw, sid_range=None)
        out.append(
            UpstreamRule(
                key=f"sid:{r.sid}",
                fmt="suricata",
                title=r.msg or f"sid {r.sid}",
                asset=asset,
                sha256=_sha(r.raw),
                text=r.raw,
                findings=_fmt_findings(single),
            )
        )
    return out


def _parse_yara(asset: str, text: str, member: str | None = None) -> list[UpstreamRule]:
    parsed = {r.name: r for r in yara.parse(text)[0]}
    checked = yara.validate(text)
    imports = "".join(f'import "{m}"\n' for m in re.findall(r'^\s*import\s+"([^"]+)"', text, re.M))
    out = []
    # every header becomes a rule, so a rule that fails to parse is reported, never silently dropped
    for name in dict.fromkeys(yara.header_names(text)):
        own = [
            f
            for f in checked.items
            if f.location == name or name in f.message or (f.level == "error" and not f.location)
        ]
        block = yara.rule_block(text, name) or ""
        rule = parsed.get(name)
        out.append(
            UpstreamRule(
                key=f"yara:{name}",
                fmt="yara",
                title=(rule.meta.get("description") if rule else None) or name,
                asset=asset,
                sha256=_sha(block),
                text=(imports + "\n" if imports else "") + block,
                findings=[f"{f.level} {f.code}: {f.message}" for f in own],
                member=member,
            )
        )
    return out


_ARM_TO_OPERATOR = {"GreaterThan": "gt", "LessThan": "lt", "Equal": "eq", "NotEqual": "ne"}
_SEVERITY_MAP = {"Informational": "informational", "Low": "low", "Medium": "medium", "High": "high"}


def _sentinel_items(doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, dict) and isinstance(doc.get("resources"), list):
        items = []
        for res in doc["resources"]:
            if not isinstance(res, dict):
                continue
            props = res.get("properties") or {}
            if isinstance(props, dict) and "query" in props:
                items.append({**props, "_resource_name": str(res.get("name", ""))})
        return items
    if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
        doc = doc["rules"]
    if isinstance(doc, list):
        return [(d.get("properties") or d) if isinstance(d, dict) else {} for d in doc]
    raise UpdateError("unrecognised Sentinel JSON layout (expected ARM template, list or {rules: [...]})")


def to_sentinel_rule(item: dict[str, Any], upstream: str) -> dict[str, Any]:
    """Map an upstream rule object (ARM properties or community YAML-as-JSON) to our rule layout."""
    name = str(item.get("displayName") or item.get("name") or "").strip()
    guid = re.search(
        r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", str(item.get("_resource_name", ""))
    )
    rid = str(item.get("id") or (guid.group(0) if guid else "")).lower()
    if not re.match(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$", rid):
        rid = str(uuid.uuid5(RULES_NAMESPACE, f"{upstream}|{name}"))
    techniques = [
        *(item.get("relevantTechniques") or item.get("techniques") or []),
        *(item.get("subTechniques") or []),
    ]
    op = str(item.get("triggerOperator", "gt"))
    return {
        "id": rid,
        "name": name,
        "description": str(item.get("description") or ""),
        "severity": item.get("severity"),
        "requiredDataConnectors": item.get("requiredDataConnectors", []),
        "queryFrequency": item.get("queryFrequency"),
        "queryPeriod": item.get("queryPeriod"),
        "triggerOperator": _ARM_TO_OPERATOR.get(op, op),
        "triggerThreshold": item.get("triggerThreshold"),
        "tactics": item.get("tactics") or [],
        "relevantTechniques": sorted({str(t) for t in techniques}),
        "query": str(item.get("query") or ""),
        "entityMappings": item.get("entityMappings") or [],
        "version": str(item.get("version") or item.get("templateVersion") or "1.0.0"),
        "kind": str(item.get("kind") or "Scheduled"),
    }


def _parse_sentinel(asset: str, text: str, upstream: str) -> list[UpstreamRule]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise UpdateError(f"{asset}: invalid JSON: {exc}") from exc
    out = []
    for item in _sentinel_items(doc):
        rule = to_sentinel_rule(item, upstream)
        canonical = json.dumps(rule, sort_keys=True, indent=2)
        out.append(
            UpstreamRule(
                key=f"sentinel:{rule['id']}",
                fmt="sentinel",
                title=rule["name"] or rule["id"],
                asset=asset,
                sha256=_sha(canonical),
                text=canonical,
                findings=_fmt_findings(kql.lint_sentinel_rule(rule)),
            )
        )
    return out


def parse_asset(asset: UpstreamAsset, data: bytes, upstream: str) -> list[UpstreamRule]:
    if asset.format == "yara_zip":
        rules: list[UpstreamRule] = []
        for member, raw in sorted(read_zip_members(data).items()):
            rules.extend(_parse_yara(asset.name, _decode(raw, member), member=member))
        return rules
    text = _decode(data, asset.name)
    if asset.format == "suricata":
        return _parse_suricata(asset.name, text)
    if asset.format == "yara":
        return _parse_yara(asset.name, text)
    return _parse_sentinel(asset.name, text, upstream)


# -------------------------------------------------------------------------- state
@dataclass
class RuleChange:
    key: str
    title: str
    asset: str
    change: Literal["added", "changed", "removed", "unchanged"]
    old_sha256: str | None
    new_sha256: str | None
    findings: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(f.startswith("error ") for f in self.findings)


def _state_path(state_dir: Path, upstream: str) -> Path:
    return state_dir / f"{upstream}.json"


def load_state(state_dir: Path, upstream: str) -> dict[str, Any]:
    p = _state_path(state_dir, upstream)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def _save_state(state_dir: Path, upstream: str, state: dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    tmp = _state_path(state_dir, upstream).with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(_state_path(state_dir, upstream))


def diff_rules(previous: dict[str, dict[str, str]], current: Sequence[UpstreamRule]) -> list[RuleChange]:
    changes: list[RuleChange] = []
    seen = set()
    for r in current:
        seen.add(r.key)
        old = previous.get(r.key)
        kind: Literal["added", "changed", "unchanged"]
        if old is None:
            kind = "added"
        elif old.get("sha256") != r.sha256:
            kind = "changed"
        else:
            kind = "unchanged"
        changes.append(
            RuleChange(
                r.key, r.title, r.asset, kind, old.get("sha256") if old else None, r.sha256, list(r.findings)
            )
        )
    for key, old in sorted(previous.items()):
        if key not in seen:
            changes.append(
                RuleChange(
                    key, old.get("title", key), old.get("asset", ""), "removed", old.get("sha256"), None
                )
            )
    order = {"added": 0, "changed": 1, "removed": 2, "unchanged": 3}
    return sorted(changes, key=lambda c: (order[c.change], c.asset, c.key))


# ------------------------------------------------------------------------ results
@dataclass
class CheckResult:
    upstream: str
    previous_tag: str | None
    latest_tag: str
    published_at: str
    release_url: str
    changed: bool
    missing_assets: list[str]


@dataclass
class TestRun:
    command: list[str]
    returncode: int
    output_tail: str


@dataclass
class UpdateResult:
    upstream: str
    previous_tag: str | None
    tag: str
    mode: Mode
    status: Literal["no-change", "updated"]
    changes: list[RuleChange] = field(default_factory=list)
    report_path: Path | None = None
    staging_dir: Path | None = None
    branch: str | None = None
    worktree: Path | None = None
    pr_url: str | None = None
    tests: TestRun | None = None

    def counts(self) -> dict[str, int]:
        out = {"added": 0, "changed": 0, "removed": 0, "unchanged": 0, "invalid": 0}
        for c in self.changes:
            out[c.change] += 1
            if c.change != "removed" and not c.valid:
                out["invalid"] += 1
        return out


Runner = Callable[..., subprocess.CompletedProcess[str]]


def _default_runner(args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), check=True, capture_output=True, text=True, **kwargs)  # noqa: S603


def _run(runner: Runner, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    try:
        return runner(list(args), **kwargs)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()[-500:]
        raise UpdateError(f"{' '.join(args[:3])} failed: {detail or exc}") from exc
    except FileNotFoundError as exc:
        raise UpdateError(f"{args[0]} is not installed") from exc


class _BlockDumper(yaml.SafeDumper):
    """Dump multi-line strings (KQL queries) as literal blocks so reviews stay readable."""


def _str_presenter(dumper: yaml.SafeDumper, value: str) -> yaml.ScalarNode:
    style = "|" if "\n" in value and not any(ch in value for ch in "\t\r") else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


_BlockDumper.add_representer(str, _str_presenter)


def _safe_tag(tag: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "-", tag).strip(".-")
    if not cleaned:
        raise UpdateError(f"unusable release tag {tag!r}")
    return cleaned[:80]


# ------------------------------------------------------------------------- check
def check(upstream: Upstream, *, fetcher: ReleaseFetcher, state_dir: Path) -> CheckResult:
    release = fetcher.latest_release(upstream.repo)
    previous = load_state(state_dir, upstream.name).get("tag")
    wanted = [a.name for a in upstream.assets] + [upstream.sha256sums_asset]
    return CheckResult(
        upstream=upstream.name,
        previous_tag=previous,
        latest_tag=release.tag,
        published_at=release.published_at,
        release_url=release.html_url,
        changed=release.tag != previous,
        missing_assets=[n for n in wanted if release.asset(n) is None],
    )


# ------------------------------------------------------------------------ update
def _download_verified(upstream: Upstream, release: Release, fetcher: ReleaseFetcher) -> dict[str, bytes]:
    missing = [
        n for n in [upstream.sha256sums_asset, *(a.name for a in upstream.assets)] if release.asset(n) is None
    ]
    if missing:
        raise UpdateError(f"release {release.tag} is missing approved assets: {missing}")
    sums_asset = release.asset(upstream.sha256sums_asset)
    assert sums_asset is not None
    sums = parse_sha256sums(_decode(fetcher.download(sums_asset, max_bytes=1024 * 1024), sums_asset.name))
    blobs: dict[str, bytes] = {}
    for spec in upstream.assets:
        asset = release.asset(spec.name)
        assert asset is not None
        expected = sums.get(spec.name)
        if not expected:
            raise UpdateError(
                f"{spec.name} is not listed in {upstream.sha256sums_asset}; refusing unverified content"
            )
        data = fetcher.download(asset, max_bytes=upstream.max_asset_bytes)
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise UpdateError(f"checksum mismatch for {spec.name}: expected {expected}, got {actual}")
        blobs[spec.name] = data
    return blobs


def update(
    upstream: Upstream,
    *,
    fetcher: ReleaseFetcher,
    state_dir: Path,
    out_dir: Path,
    repo_root: Path | None = None,
    force: bool = False,
    create_branch: bool = False,
    create_pr: bool = False,
    test_command: Sequence[str] | None = None,
    runner: Runner = _default_runner,
    now: datetime | None = None,
) -> UpdateResult:
    """Run the update workflow for one approved upstream. Never deploys anything."""
    if create_pr and not create_branch:
        raise UpdateError("--create-pr requires --create-branch")
    now = now or datetime.now(UTC)
    state = load_state(state_dir, upstream.name)
    release = fetcher.latest_release(upstream.repo)
    previous_tag = state.get("tag")
    if release.tag == previous_tag and not force:
        return UpdateResult(upstream.name, previous_tag, release.tag, upstream.mode, "no-change")

    blobs = _download_verified(upstream, release, fetcher)
    rules: list[UpstreamRule] = []
    asset_formats = {a.name: a.format for a in upstream.assets}
    for spec in upstream.assets:
        rules.extend(parse_asset(spec, blobs[spec.name], upstream.name))
    keys = [r.key for r in rules]
    if len(keys) != len(set(keys)):
        dupes = sorted({k for k in keys if keys.count(k) > 1})
        raise UpdateError(f"duplicate rule keys in release {release.tag}: {dupes[:10]}")
    changes = diff_rules(state.get("rules", {}), rules)

    staging = out_dir / f"{upstream.name}-{_safe_tag(release.tag)}"
    if (staging / "worktree").exists():
        raise UpdateError(
            f"a review worktree already exists at {staging / 'worktree'}; "
            "remove it with `git worktree remove` first"
        )
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    manifest = {
        "upstream": upstream.name,
        "repo": upstream.repo,
        "tag": release.tag,
        "previous_tag": previous_tag,
        "release_url": release.html_url,
        "published_at": release.published_at,
        "mode": upstream.mode,
        "mode_reason": upstream.mode_reason,
        "license": upstream.license.spdx,
        "attribution": upstream.attribution,
        "assets": {
            n: {"sha256": hashlib.sha256(b).hexdigest(), "format": asset_formats[n]} for n, b in blobs.items()
        },
        "generated_at": now.isoformat(),
        "changes": [asdict(c) for c in changes],
    }
    if upstream.mode == "copy":
        # Staged content stays outside detections/ until `promote` copies reviewed rules.
        content_dir = staging / "rules"
        content_dir.mkdir()
        staged: dict[str, dict[str, Any]] = {}
        for r in rules:
            name = re.sub(r"[^A-Za-z0-9._-]", "_", r.key) + ".txt"
            (content_dir / name).write_text(r.text + "\n", encoding="utf-8")
            staged[r.key] = {"file": f"rules/{name}", "fmt": r.fmt, "title": r.title}
            staged[r.key].update({"asset": r.asset, "sha256": r.sha256, "member": r.member})
        manifest["staged_rules"] = staged
    (staging / "changes.json").write_text(
        json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8"
    )

    result = UpdateResult(
        upstream.name, previous_tag, release.tag, upstream.mode, "updated", changes, staging_dir=staging
    )
    if create_branch:
        if repo_root is None:
            raise UpdateError("--create-branch needs the repository root")
        _review_branch(upstream, release, manifest, result, repo_root, staging, test_command, runner)
    report = render_report(upstream, release, result, manifest)
    result.report_path = staging / "CHANGE_REPORT.md"
    result.report_path.write_text(report, encoding="utf-8")
    if result.worktree is not None:
        dest = result.worktree / "detections" / "upstream" / upstream.name / "CHANGE_REPORT.md"
        dest.write_text(report, encoding="utf-8")
        _commit_worktree(result.worktree, upstream, release, runner)
        if create_pr:
            result.pr_url = _open_pr(result, upstream, release, runner)

    _save_state(
        state_dir,
        upstream.name,
        {
            "upstream": upstream.name,
            "tag": release.tag,
            "checked_at": now.isoformat(),
            "report": str(result.report_path),
            "assets": manifest["assets"],
            "rules": {r.key: {"sha256": r.sha256, "title": r.title, "asset": r.asset} for r in rules},
        },
    )
    return result


def _review_branch(
    upstream: Upstream,
    release: Release,
    manifest: dict[str, Any],
    result: UpdateResult,
    repo_root: Path,
    staging: Path,
    test_command: Sequence[str] | None,
    runner: Runner,
) -> None:
    """Create ``rules-update/<upstream>-<tag>`` in a separate worktree; never touches the main tree."""
    top = Path(_run(runner, ["git", "-C", str(repo_root), "rev-parse", "--show-toplevel"]).stdout.strip())
    branch = f"rules-update/{upstream.name}-{_safe_tag(release.tag)}"
    worktree = staging / "worktree"
    if worktree.resolve().is_relative_to(top.resolve()) and not _is_ignored(top, worktree, runner):
        raise UpdateError(f"worktree path {worktree} is inside the working tree and not git-ignored")
    _run(runner, ["git", "-C", str(top), "worktree", "add", "-b", branch, str(worktree), "HEAD"])
    result.branch, result.worktree = branch, worktree
    target = worktree / "detections" / "upstream" / upstream.name
    target.mkdir(parents=True, exist_ok=True)
    if upstream.mode == "copy":
        written = write_promoted(upstream, manifest, staging, target, keys=None, actor="rules-update")
        manifest["review_branch_rules"] = written
    else:
        reference = {k: v for k, v in manifest.items() if k not in ("staged_rules",)}
        (target / "REFERENCE.json").write_text(
            json.dumps(reference, indent=2, default=str) + "\n", encoding="utf-8"
        )
    if test_command:
        try:
            proc = subprocess.run(  # noqa: S603 - operator-supplied command, run only on request
                list(test_command), cwd=worktree, capture_output=True, text=True, check=False, timeout=1800
            )
            result.tests = TestRun(list(test_command), proc.returncode, (proc.stdout + proc.stderr)[-4000:])
        except (OSError, subprocess.TimeoutExpired) as exc:
            result.tests = TestRun(list(test_command), -1, str(exc))


def _is_ignored(top: Path, path: Path, runner: Runner) -> bool:
    try:
        runner(["git", "-C", str(top), "check-ignore", "-q", str(path)])
        return True
    except subprocess.CalledProcessError:
        return False


def _commit_worktree(worktree: Path, upstream: Upstream, release: Release, runner: Runner) -> None:
    _run(runner, ["git", "-C", str(worktree), "add", "--", f"detections/upstream/{upstream.name}"])
    identity: list[str] = []
    try:
        runner(["git", "-C", str(worktree), "config", "user.email"])
    except subprocess.CalledProcessError:
        identity = [
            "-c",
            "user.name=haidr-tix rules update",
            "-c",
            "user.email=rules-update@haidr-tix.invalid",
        ]
    subject = f"rules: review {upstream.name} {release.tag}"
    body = f"Upstream: {release.html_url}\nMode: {upstream.mode}\nNot deployed. Review before merging."
    _run(runner, ["git", "-C", str(worktree), *identity, "commit", "-m", subject, "-m", body])


def _open_pr(result: UpdateResult, upstream: Upstream, release: Release, runner: Runner) -> str:
    assert result.worktree is not None and result.branch is not None and result.report_path is not None
    _run(runner, ["git", "-C", str(result.worktree), "push", "-u", "origin", result.branch])
    proc = _run(
        runner,
        ["gh", "pr", "create", "--draft", "--head", result.branch,
         "--title", f"rules: review {upstream.name} {release.tag}", "--body-file", str(result.report_path)],
        cwd=result.worktree,
    )  # fmt: skip
    return proc.stdout.strip()


# ------------------------------------------------------------------------ report
def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")[:160]


def render_report(
    upstream: Upstream, release: Release, result: UpdateResult, manifest: dict[str, Any]
) -> str:
    c = result.counts()
    lines = [
        f"# Rules update: {upstream.name} {release.tag}",
        "",
        f"- Upstream: [{upstream.repo}]({upstream.homepage or 'https://github.com/' + upstream.repo})",
        f"- Release: {release.html_url or release.tag} (published {release.published_at or 'unknown'})",
        f"- Previous release seen: {result.previous_tag or 'none'}",
        f"- Generated: {manifest['generated_at']}",
        f"- Licence: {upstream.license.spdx} (reviewed: {'yes' if upstream.license.reviewed else 'no'})",
        f"- Mode: **{result.mode}** ({upstream.mode_reason})",
        "",
        "Nothing has been deployed. This report is for review only.",
        "",
        "## Integrity",
        "",
        f"Every downloaded asset matched its entry in `{upstream.sha256sums_asset}`:",
        "",
        "| Asset | Format | SHA-256 |",
        "|---|---|---|",
    ]
    for name, meta in sorted(manifest["assets"].items()):
        lines.append(f"| `{name}` | {meta['format']} | `{meta['sha256']}` |")
    lines += [
        "",
        "## Summary",
        "",
        "| Added | Changed | Removed | Unchanged | Failing validation |",
        "|---|---|---|---|---|",
        f"| {c['added']} | {c['changed']} | {c['removed']} | {c['unchanged']} | {c['invalid']} |",
        "",
        "## Validation and tests",
        "",
        "Upstream rules were checked with the HAIDR-TIX structural validators (Suricata options and",
        "actions, YARA structure, Sentinel schema and KQL lint). This is static validation only.",
        "",
    ]
    if result.tests:
        status = "passed" if result.tests.returncode == 0 else f"FAILED (exit {result.tests.returncode})"
        lines += [
            f"Test command `{' '.join(result.tests.command)}` in the review worktree: **{status}**.",
            "",
        ]
    else:
        lines += ["No test command was run (tests run only in a review worktree, with --create-branch).", ""]
    if result.mode == "reference-only":
        lines += [
            "## Reference-only",
            "",
            "Rule content was **not** copied. Only keys, titles and hashes are recorded. To allow copying,",
            "a maintainer must review the licence and set `license.reviewed: true` and `license.notice` in",
            "`detections/upstreams.yaml`.",
            "",
        ]
    lines += ["## Changes", "", "| Change | Key | Title | Asset | Validation |", "|---|---|---|---|---|"]
    for ch in result.changes:
        if ch.change == "unchanged":
            continue
        problems = [f for f in ch.findings if f.startswith("error ")]
        verdict = (
            "n/a" if ch.change == "removed" else ("ok" if not problems else _cell("; ".join(problems[:3])))
        )
        lines.append(f"| {ch.change} | `{_cell(ch.key)}` | {_cell(ch.title)} | `{ch.asset}` | {verdict} |")
    if not any(ch.change != "unchanged" for ch in result.changes):
        lines.append("| - | - | no rule changes | - | - |")
    lines += ["", "## Next steps", ""]
    if result.mode == "copy":
        lines += [
            "1. Review the changes above (and the review branch, if one was created).",
            "2. Promote reviewed rules: `haidr-tix rules promote "
            f"--upstream {upstream.name} --tag {release.tag}"
            " --actor <you> [--rule <key> ...]`.",
            "3. Rules with validation errors are never promoted. Promoted rules stay `experimental`.",
        ]
    else:
        lines += [
            "1. Use the upstream release directly, under its own licence, or complete the licence review."
        ]
    if result.branch:
        lines += ["", f"Review branch: `{result.branch}` (worktree `{result.worktree}`)."]
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------- promote
_FORMAT_DIR = {"suricata": "suricata", "yara": "yara", "sentinel": "sentinel"}


def _upstream_meta(
    upstream: Upstream, manifest: dict[str, Any], key: str, info: dict[str, Any], text: str
) -> dict[str, Any]:
    techniques = sorted({t for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text) if ATTACK_ID.match(t)})
    platform = {"suricata": "suricata", "yara": "yara", "sentinel": "sentinel"}[info["fmt"]]
    fmt = {"suricata": "suricata", "yara": "yara", "sentinel": "kql"}[info["fmt"]]
    rule_id = re.sub(r"[^A-Za-z0-9._:-]", "-", f"{upstream.name}:{key}")[:120]
    return {
        "rule_id": rule_id,
        "version": "1.0.0",
        "title": info["title"],
        "platform": platform,
        "format": fmt,
        "source": upstream.name,
        "source_ref": manifest["tag"],
        "frameworks": [],
        "behavior": info["title"],
        "required_telemetry": ["as declared by the upstream rule"],
        "severity": "medium",
        "confidence": "low",
        "attack_techniques": techniques,
        "false_positives": ["Not documented upstream; review and tune before enabling."],
        "license": upstream.license.spdx,
        "last_update": date.fromisoformat(manifest["generated_at"][:10]).isoformat(),
        "status": "experimental",
        "validation": {
            "method": "static",
            "notes": f"Imported from {upstream.repo} {manifest['tag']}; statically validated only.",
        },
        "references": [manifest.get("release_url") or f"https://github.com/{upstream.repo}"],
    }


def write_promoted(
    upstream: Upstream,
    manifest: dict[str, Any],
    staging: Path,
    target: Path,
    *,
    keys: Sequence[str] | None,
    actor: str,
) -> list[str]:
    """Write staged, valid rules into ``target`` (``detections/upstream/<name>``). Returns promoted keys."""
    if manifest.get("mode") != "copy" or upstream.mode != "copy":
        raise UpdateError(
            f"{upstream.name} is reference-only ({upstream.mode_reason}); nothing can be promoted"
        )
    staged: dict[str, dict[str, Any]] = manifest.get("staged_rules", {})
    by_key = {c["key"]: c for c in manifest["changes"]}

    def failing(key: str) -> bool:
        return any(f.startswith("error ") for f in by_key[key]["findings"])

    if keys is None:
        # default: every added or changed rule that passed validation; failing rules are skipped
        wanted = [k for k, c in by_key.items() if c["change"] in ("added", "changed") and not failing(k)]
    else:
        wanted = list(dict.fromkeys(keys))
        unknown = [k for k in wanted if k not in staged]
        if unknown:
            raise UpdateError(f"unknown or removed rule keys: {unknown[:10]}")
        invalid = [k for k in wanted if failing(k)]
        if invalid:
            raise UpdateError(f"rules failing validation cannot be promoted: {invalid[:10]}")
    groups: dict[str, list[tuple[str, dict[str, Any], str]]] = {}
    for k in wanted:
        info = staged[k]
        text = (staging / info["file"]).read_text(encoding="utf-8").rstrip("\n")
        groups.setdefault(info["fmt"], []).append((k, info, text))

    header = (
        f"{upstream.attribution} - {manifest['tag']} - {upstream.license.spdx}. "
        "Imported by HAIDR-TIX; see PROVENANCE.json."
    )
    for fmt, items in groups.items():
        d = target / _FORMAT_DIR[fmt]
        d.mkdir(parents=True, exist_ok=True)
        if fmt == "suricata":
            path = d / f"{upstream.name}.rules"
            path.write_text(f"# {header}\n" + "\n".join(t for _, _, t in items) + "\n", encoding="utf-8")
            metas = []
            for k, info, text in items:
                m = _upstream_meta(upstream, manifest, k, info, text)
                m["selector"] = {"sid": int(k.split(":", 1)[1])}
                m["sha256"] = _sha(text)
                metas.append(m)
            _write_sidecar(path, metas)
        elif fmt == "yara":
            for k, info, text in items:
                name = k.split(":", 1)[1]
                path = d / f"{name}.yar"
                path.write_text(f"// {header}\n{text}\n", encoding="utf-8")
                m = _upstream_meta(upstream, manifest, k, info, text)
                m["selector"] = {"name": name}
                block = yara.rule_block(path.read_text(encoding="utf-8"), name) or ""
                m["sha256"] = _sha(block)
                _write_sidecar(path, [m])
        else:
            for k, info, text in items:
                rule = json.loads(text)
                meta = _upstream_meta(upstream, manifest, k, info, text)
                tables, lets = kql.table_references(kql.strip_kql(rule.get("query", "")))
                meta["required_telemetry"] = sorted(tables - lets) or meta["required_telemetry"]
                meta["title"] = rule["name"]
                if not re.match(r"^\d+\.\d+\.\d+$", str(rule.get("version"))):
                    rule["version"] = "1.0.0"
                meta["version"] = rule["version"]
                meta["attack_techniques"] = sorted(
                    set(meta["attack_techniques"]) | set(rule["relevantTechniques"])
                )
                meta["severity"] = _SEVERITY_MAP.get(str(rule.get("severity")), "medium")
                RuleMetadata.model_validate(meta)
                doc = {**rule, "haidr": meta}
                (d / f"{rule['id']}.yaml").write_text(
                    f"# {header}\n"
                    + yaml.dump(doc, Dumper=_BlockDumper, sort_keys=False, allow_unicode=True, width=110),
                    encoding="utf-8",
                )
    provenance_path = target / "PROVENANCE.json"
    provenance = (
        json.loads(provenance_path.read_text(encoding="utf-8"))
        if provenance_path.exists()
        else {"imports": []}
    )
    provenance["upstream"] = upstream.name
    provenance["repo"] = upstream.repo
    provenance["license"] = upstream.license.spdx
    provenance["license_notice"] = upstream.license.notice
    provenance["attribution"] = upstream.attribution
    provenance["imports"].append(
        {
            "tag": manifest["tag"],
            "release_url": manifest.get("release_url"),
            "assets": manifest["assets"],
            "rules": {k: staged[k]["sha256"] for k in wanted},
            "promoted_by": actor,
            "promoted_at": datetime.now(UTC).isoformat(),
        }
    )
    provenance_path.write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return wanted


def _write_sidecar(content_path: Path, metas: list[dict[str, Any]]) -> None:
    SidecarFile.model_validate({"rules": metas})
    path = content_path.with_name(content_path.name + ".meta.yaml")
    path.write_text(yaml.safe_dump({"rules": metas}, sort_keys=False, width=110), encoding="utf-8")


def promote(
    upstream: Upstream,
    tag: str,
    *,
    out_dir: Path,
    detections_root: Path,
    actor: str,
    keys: Sequence[str] | None = None,
) -> list[str]:
    """Copy reviewed rules from a staged update into ``detections/upstream/<name>/``.

    Refuses reference-only upstreams and rules with validation errors, re-validates the
    whole upstream directory afterwards, and rolls back if anything fails. Never deploys.
    """
    if not actor.strip():
        raise UpdateError("--actor is required")
    staging = out_dir / f"{upstream.name}-{_safe_tag(tag)}"
    manifest_path = staging / "changes.json"
    if not manifest_path.exists():
        raise UpdateError(f"no staged update for {upstream.name} {tag}; run `haidr-tix rules update` first")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = detections_root / "upstream" / upstream.name
    backup = None
    if target.exists():
        backup = staging / "promote-backup"
        if backup.exists():
            shutil.rmtree(backup)
        shutil.copytree(target, backup)
    try:
        promoted = write_promoted(upstream, manifest, staging, target, keys=keys, actor=actor)
        _, findings = load_and_validate(detections_root)
        errors = [f for f in findings.errors if str(target) in (f.location or "")]
        if errors:
            raise UpdateError("promoted rules fail validation: " + "; ".join(str(e) for e in errors[:5]))
    except Exception:
        if target.exists():
            shutil.rmtree(target)
        if backup is not None:
            shutil.copytree(backup, target)
        raise
    finally:
        if backup is not None and backup.exists():
            shutil.rmtree(backup)
    return promoted


def latest_report(state_dir: Path, upstream: str) -> Path | None:
    report = load_state(state_dir, upstream).get("report")
    return Path(report) if report and Path(report).exists() else None
