"""Upstream rules-update workflow with a fake release fetcher (no network)."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from haidr_tix.detection_rules import update as up
from haidr_tix.detection_rules.loader import load_and_validate

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "detections"
UPSTREAMS = FIX / "upstreams.test.yaml"
REPO_UPSTREAMS = Path(__file__).resolve().parents[2] / "detections" / "upstreams.yaml"
NEEDS_GIT = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def release_assets(**overrides: bytes) -> dict[str, bytes]:
    assets = {
        "agentic-attack-detections.rules": (
            FIX / "upstream" / "agentic-attack-detections.rules"
        ).read_bytes(),
        "agentic-attack-detections-sentinel.json": (
            FIX / "upstream" / "agentic-attack-detections-sentinel.json"
        ).read_bytes(),
        "agentic-attack-detections-yara.zip": _zip(
            {"rules/up-rules.yar": (FIX / "upstream" / "up-rules.yar").read_bytes()}
        ),
        "agentic-attack-detections-waf.zip": b"not approved, must never be downloaded",
    }
    assets.update(overrides)
    sums = "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in assets.items())
    assets["SHA256SUMS.txt"] = sums.encode()
    return assets


class FakeFetcher:
    def __init__(self, tag: str, assets: dict[str, bytes], tamper: dict[str, bytes] | None = None) -> None:
        self.tag, self.assets, self.tamper = tag, assets, tamper or {}
        self.downloads: list[str] = []

    def latest_release(self, repo: str) -> up.Release:
        return up.Release(
            tag=self.tag,
            published_at="2026-12-11T00:00:00Z",
            html_url=f"https://example.org/{repo}/releases/{self.tag}",
            assets=tuple(
                up.ReleaseAsset(n, f"https://example.org/{n}", len(b)) for n, b in self.assets.items()
            ),
        )

    def download(self, asset: up.ReleaseAsset, *, max_bytes: int) -> bytes:
        self.downloads.append(asset.name)
        data = self.tamper.get(asset.name, self.assets[asset.name])
        assert len(data) <= max_bytes
        return data


@pytest.fixture
def unreviewed() -> up.Upstream:
    return up.get_upstream(UPSTREAMS, "example-unreviewed")


@pytest.fixture
def reviewed() -> up.Upstream:
    return up.get_upstream(UPSTREAMS, "example-reviewed")


def run(upstream: up.Upstream, fetcher: FakeFetcher, tmp_path: Path, **kw) -> up.UpdateResult:
    return up.update(upstream, fetcher=fetcher, state_dir=tmp_path / "state", out_dir=tmp_path / "out", **kw)


# ------------------------------------------------------------------- policy
def test_shipped_upstream_is_reference_only_until_reviewed() -> None:
    (td,) = up.load_upstreams(REPO_UPSTREAMS)
    assert td.license.spdx == "MIT" and td.license.reviewed is False
    assert td.mode == "reference-only"
    assert {a.name for a in td.assets} == {
        "agentic-attack-detections.rules",
        "agentic-attack-detections-sentinel.json",
        "agentic-attack-detections-yara.zip",
    }


def test_licence_policy(reviewed: up.Upstream) -> None:
    assert reviewed.mode == "copy"
    no_notice = reviewed.model_copy(update={"license": reviewed.license.model_copy(update={"notice": ""})})
    assert no_notice.mode == "reference-only"
    gpl = reviewed.model_copy(
        update={"license": reviewed.license.model_copy(update={"spdx": "GPL-3.0-only"})}
    )
    assert gpl.mode == "reference-only"
    with pytest.raises(up.UpdateError):
        up.get_upstream(UPSTREAMS, "not-approved")


# ------------------------------------------------------------------- update
def test_reference_only_update_records_metadata_but_no_content(
    unreviewed: up.Upstream, tmp_path: Path
) -> None:
    fetcher = FakeFetcher("v1.0.0", release_assets())
    res = run(unreviewed, fetcher, tmp_path)
    assert res.status == "updated" and res.mode == "reference-only"
    assert "agentic-attack-detections-waf.zip" not in fetcher.downloads
    assert sorted(fetcher.downloads) == [
        "SHA256SUMS.txt",
        "agentic-attack-detections-sentinel.json",
        "agentic-attack-detections-yara.zip",
        "agentic-attack-detections.rules",
    ]
    assert sorted(p.name for p in res.staging_dir.iterdir()) == ["CHANGE_REPORT.md", "changes.json"]
    manifest = json.loads((res.staging_dir / "changes.json").read_text())
    assert "staged_rules" not in manifest
    assert "example-agent/" not in (res.staging_dir / "changes.json").read_text()  # no rule content
    keys = {c.key for c in res.changes}
    assert keys == {
        "sid:2100001",
        "sid:2100002",
        "sid:2100003",
        "yara:Upstream_Test_Marker",
        "sentinel:0f1e2d3c-4b5a-4968-8776-655443322110",
    }
    assert res.counts()["added"] == 5 and res.counts()["invalid"] == 1  # the drop rule
    report = res.report_path.read_text()
    assert "reference-only" in report and "Nothing has been deployed" in report
    assert "suricata-enforcement" in report


def test_second_run_is_no_change_and_changes_are_diffed(unreviewed: up.Upstream, tmp_path: Path) -> None:
    run(unreviewed, FakeFetcher("v1.0.0", release_assets()), tmp_path)
    assert run(unreviewed, FakeFetcher("v1.0.0", release_assets()), tmp_path).status == "no-change"
    rules = (FIX / "upstream" / "agentic-attack-detections.rules").read_text()
    rules = rules.replace(
        'content:"bad.example.org"; sid:2100002; rev:1;', 'content:"bad.example.net"; sid:2100002; rev:2;'
    )
    rules = "\n".join(ln for ln in rules.splitlines() if "2100001" not in ln) + "\n"
    rules += (
        'alert dns any any -> any any (msg:"UPSTREAM new"; dns.query; '
        'content:"x.example.org"; sid:2100004; rev:1;)\n'
    )
    res = run(
        unreviewed,
        FakeFetcher("v1.1.0", release_assets(**{"agentic-attack-detections.rules": rules.encode()})),
        tmp_path,
    )
    by_key = {c.key: c.change for c in res.changes}
    assert by_key["sid:2100001"] == "removed"
    assert by_key["sid:2100002"] == "changed"
    assert by_key["sid:2100004"] == "added"
    assert by_key["yara:Upstream_Test_Marker"] == "unchanged"
    assert res.previous_tag == "v1.0.0"


def test_checksum_mismatch_is_refused_and_state_untouched(unreviewed: up.Upstream, tmp_path: Path) -> None:
    fetcher = FakeFetcher(
        "v1.0.0", release_assets(), tamper={"agentic-attack-detections.rules": b"alert tampered"}
    )
    with pytest.raises(up.UpdateError, match="checksum mismatch"):
        run(unreviewed, fetcher, tmp_path)
    assert up.load_state(tmp_path / "state", unreviewed.name) == {}
    assert not (tmp_path / "out").exists()


def test_asset_missing_from_checksums_is_refused(unreviewed: up.Upstream, tmp_path: Path) -> None:
    assets = release_assets()
    assets["SHA256SUMS.txt"] = b"\n".join(
        ln for ln in assets["SHA256SUMS.txt"].splitlines() if b"yara.zip" not in ln
    )
    with pytest.raises(up.UpdateError, match="not listed"):
        run(unreviewed, FakeFetcher("v1.0.0", assets), tmp_path)


def test_missing_approved_asset_is_refused(unreviewed: up.Upstream, tmp_path: Path) -> None:
    assets = release_assets()
    del assets["agentic-attack-detections-sentinel.json"]
    with pytest.raises(up.UpdateError, match="missing approved assets"):
        run(unreviewed, FakeFetcher("v1.0.0", assets), tmp_path)


def test_check_reports_new_release(unreviewed: up.Upstream, tmp_path: Path) -> None:
    res = up.check(unreviewed, fetcher=FakeFetcher("v1.0.0", release_assets()), state_dir=tmp_path / "state")
    assert res.changed and res.previous_tag is None and res.missing_assets == []
    run(unreviewed, FakeFetcher("v1.0.0", release_assets()), tmp_path)
    assert not up.check(
        unreviewed, fetcher=FakeFetcher("v1.0.0", release_assets()), state_dir=tmp_path / "state"
    ).changed
    assert up.latest_report(tmp_path / "state", unreviewed.name) is not None


def test_create_pr_requires_create_branch(unreviewed: up.Upstream, tmp_path: Path) -> None:
    with pytest.raises(up.UpdateError, match="requires --create-branch"):
        run(unreviewed, FakeFetcher("v1.0.0", release_assets()), tmp_path, create_pr=True)


def test_default_update_never_calls_git(unreviewed: up.Upstream, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(args, **kw):
        calls.append(list(args))
        raise AssertionError("no subprocess expected")

    res = run(unreviewed, FakeFetcher("v1.0.0", release_assets()), tmp_path, runner=runner)
    assert res.branch is None and calls == []


# ----------------------------------------------------------------- archives
@pytest.mark.parametrize(
    "member",
    ["../evil.yar", "/abs/evil.yar", "C:/evil.yar", "rules\\evil.yar"],
)
def test_zip_reader_rejects_unsafe_paths(member: str) -> None:
    with pytest.raises(up.UpdateError):
        up.read_zip_members(_zip({member: b"rule X { condition: true }"}))


def test_zip_reader_limits_and_filters() -> None:
    data = _zip({"a.yar": b"rule A { condition: true }", "README.md": b"ignored", "b.yara": b"x" * 100})
    assert set(up.read_zip_members(data)) == {"a.yar", "b.yara"}
    with pytest.raises(up.UpdateError, match="too large"):
        up.read_zip_members(data, max_member_bytes=50)
    with pytest.raises(up.UpdateError, match="members"):
        up.read_zip_members(data, max_members=2)
    with pytest.raises(up.UpdateError, match="not a valid zip"):
        up.read_zip_members(b"not a zip")
    info = zipfile.ZipInfo("link.yar")
    info.external_attr = 0o120777 << 16
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(info, "target")
    with pytest.raises(up.UpdateError, match="symlink"):
        up.read_zip_members(buf.getvalue())


def test_sha256sums_parser() -> None:
    h = "a" * 64
    assert up.parse_sha256sums(f"{h}  x.rules\n{h} *dir/y.zip\n# comment\n") == {"x.rules": h, "y.zip": h}
    with pytest.raises(up.UpdateError):
        up.parse_sha256sums("nothex  x\n")
    with pytest.raises(up.UpdateError, match="conflicting"):
        up.parse_sha256sums(f"{h}  x\n{'b' * 64}  x\n")


def test_unparseable_yara_rule_is_reported_not_dropped() -> None:
    rules = up._parse_yara(
        "a.zip", 'rule Good { strings: $a = "x" condition: $a }\nrule Bad { strings: $a = "x" }\n'
    )
    assert {r.key: r.has_errors for r in rules} == {"yara:Good": False, "yara:Bad": True}


# ------------------------------------------------------- branch and promote
@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "detections").mkdir(parents=True)
    (repo / "detections" / "README.md").write_text("synthetic\n")
    env = ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), *env, "commit", "-qm", "init"], check=True)
    return repo


@NEEDS_GIT
def test_review_branch_in_separate_worktree(reviewed: up.Upstream, tmp_path: Path, git_repo: Path) -> None:
    res = run(
        reviewed,
        FakeFetcher("v2.0.0", release_assets()),
        tmp_path,
        repo_root=git_repo,
        create_branch=True,
        test_command=[sys.executable, "-c", "print('ok')"],
    )
    assert res.branch == f"rules-update/{reviewed.name}-v2.0.0"
    assert res.tests is not None and res.tests.returncode == 0
    assert res.worktree is not None and not res.worktree.is_relative_to(git_repo)
    # main working tree untouched; the branch carries the staged rules
    assert sorted(p.name for p in (git_repo / "detections").iterdir()) == ["README.md"]
    head = subprocess.run(
        ["git", "-C", str(git_repo), "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True
    )
    assert head.stdout.strip() != res.branch
    files = subprocess.run(
        ["git", "-C", str(git_repo), "ls-tree", "-r", "--name-only", res.branch],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    target = f"detections/upstream/{reviewed.name}"
    assert f"{target}/PROVENANCE.json" in files and f"{target}/CHANGE_REPORT.md" in files
    assert f"{target}/yara/Upstream_Test_Marker.yar" in files
    rules_text = (res.worktree / target / "suricata" / f"{reviewed.name}.rules").read_text()
    assert "2100003" not in rules_text  # enforcement rule failed validation and is not staged
    # an existing review worktree is never silently replaced
    with pytest.raises(up.UpdateError, match="worktree already exists"):
        run(
            reviewed,
            FakeFetcher("v2.0.0", release_assets()),
            tmp_path,
            repo_root=git_repo,
            create_branch=True,
            force=True,
        )


@NEEDS_GIT
def test_reference_only_branch_has_no_content(
    unreviewed: up.Upstream, tmp_path: Path, git_repo: Path
) -> None:
    res = run(
        unreviewed, FakeFetcher("v1.0.0", release_assets()), tmp_path, repo_root=git_repo, create_branch=True
    )
    target = res.worktree / "detections" / "upstream" / unreviewed.name
    assert sorted(p.name for p in target.iterdir()) == ["CHANGE_REPORT.md", "REFERENCE.json"]
    assert "example-agent/" not in (target / "REFERENCE.json").read_text()


def test_open_pr_uses_runner_only_when_asked(reviewed: up.Upstream, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(args, **kw):
        calls.append(list(args))
        out = str(tmp_path) if args[-1] == "--show-toplevel" else "https://example.org/pr/1"
        if args[:2] == ["git", "-C"] and args[3:5] == ["worktree", "add"]:
            Path(args[-2]).mkdir(parents=True)
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")

    res = run(
        reviewed,
        FakeFetcher("v2.0.0", release_assets()),
        tmp_path / "w",
        repo_root=tmp_path,
        create_branch=True,
        create_pr=True,
        runner=runner,
    )
    assert res.pr_url == "https://example.org/pr/1"
    pr = next(c for c in calls if c[0] == "gh")
    assert pr[:4] == ["gh", "pr", "create", "--draft"]
    assert any(c[3:5] == ["push", "-u"] for c in calls if c[0] == "git")


def test_promote_copies_valid_rules_with_provenance(reviewed: up.Upstream, tmp_path: Path) -> None:
    run(reviewed, FakeFetcher("v2.0.0", release_assets()), tmp_path)
    det = tmp_path / "detections"
    det.mkdir()
    with pytest.raises(up.UpdateError, match="failing validation"):
        up.promote(
            reviewed, "v2.0.0", out_dir=tmp_path / "out", detections_root=det, actor="a", keys=["sid:2100003"]
        )
    with pytest.raises(up.UpdateError, match="unknown"):
        up.promote(
            reviewed, "v2.0.0", out_dir=tmp_path / "out", detections_root=det, actor="a", keys=["sid:1"]
        )
    assert not (det / "upstream").exists()  # nothing written, nothing left behind
    promoted = up.promote(reviewed, "v2.0.0", out_dir=tmp_path / "out", detections_root=det, actor="analyst")
    assert sorted(promoted) == sorted(
        [
            "sid:2100001",
            "sid:2100002",
            "yara:Upstream_Test_Marker",
            "sentinel:0f1e2d3c-4b5a-4968-8776-655443322110",
        ]
    )  # the failing enforcement rule (sid 2100003) is skipped by default
    rules, findings = load_and_validate(det)
    assert findings.items == [], [str(f) for f in findings.items]
    assert {r.meta.source for r in rules} == {reviewed.name}
    assert all(r.meta.status == "experimental" and r.meta.source_ref == "v2.0.0" for r in rules)
    assert all(r.meta.sha256 for r in rules if r.meta.format in ("suricata", "yara"))
    prov = json.loads((det / "upstream" / reviewed.name / "PROVENANCE.json").read_text())
    assert prov["license"] == "MIT" and "Permission is hereby granted" in prov["license_notice"]
    assert prov["imports"][0]["promoted_by"] == "analyst"
    sentinel = next(r for r in rules if r.meta.platform == "sentinel")
    assert sentinel.meta.required_telemetry == ["SigninLogs"]
    assert sentinel.sentinel["triggerOperator"] == "gt"


def test_promote_refuses_reference_only_and_unknown(
    unreviewed: up.Upstream, reviewed: up.Upstream, tmp_path: Path
) -> None:
    run(unreviewed, FakeFetcher("v1.0.0", release_assets()), tmp_path)
    with pytest.raises(up.UpdateError, match="reference-only"):
        up.promote(unreviewed, "v1.0.0", out_dir=tmp_path / "out", detections_root=tmp_path, actor="analyst")
    with pytest.raises(up.UpdateError, match="no staged update"):
        up.promote(reviewed, "v9.9.9", out_dir=tmp_path / "out", detections_root=tmp_path, actor="analyst")
    with pytest.raises(up.UpdateError, match="actor"):
        up.promote(reviewed, "v1.0.0", out_dir=tmp_path / "out", detections_root=tmp_path, actor=" ")
