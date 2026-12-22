"""CLI commands: ``detections`` (detection-as-code) and ``rules`` (upstream rule updates).

Nothing here deploys anything. ``detections build`` writes ARM templates with every
rule disabled; ``rules update`` writes a change report and, only when asked, a local
review branch in a separate git worktree and a draft pull request; ``rules promote``
copies reviewed upstream rules into ``detections/upstream/`` with provenance.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any

import typer

from haidr_tix.config.settings import Settings, get_settings

detections_app = typer.Typer(
    help="Detection-as-code: list, validate, build and catalogue detection rules.", no_args_is_help=True
)
rules_app = typer.Typer(
    help="Approved upstream rule sources: check, update, report and promote (never deploys).",
    no_args_is_help=True,
)

DEFAULT_ROOT = Path("detections")
ROOT_OPTION = typer.Option(DEFAULT_ROOT, "--root", help="Detection rules directory.")


def _settings() -> Settings:
    try:
        return get_settings()
    except Exception as exc:  # surface configuration errors cleanly
        typer.echo(f"configuration error: {exc}", err=True)
        raise typer.Exit(2) from exc


def _echo_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, default=str, sort_keys=True))


def _load(root: Path) -> tuple[list[Any], Any]:
    from haidr_tix.detection_rules.loader import load_and_validate

    if not root.is_dir():
        typer.echo(f"error: {root} is not a directory (use --root)", err=True)
        raise typer.Exit(2)
    return load_and_validate(root)


# ------------------------------------------------------------------ detections
@detections_app.command("list")
def list_rules(
    root: Path = ROOT_OPTION,
    platform: str | None = typer.Option(None, help="Only this platform (sentinel, sigma, ...)."),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """List detection rules with version, status and validation state."""
    from haidr_tix.detection_rules.catalog import build_catalog

    rules, _ = _load(root)
    entries = [e for e in build_catalog(rules, root) if platform is None or e["platform"] == platform]
    if as_json:
        _echo_json(entries)
        return
    for e in entries:
        typer.echo(
            f"{e['platform']:<13} {e['rule_id']:<22} {e['version']:<7} {e['status']:<12} "
            f"{e['validation_status']:<8} {e['title']}"
        )
    typer.echo(f"{len(entries)} rule(s)")


@detections_app.command("validate")
def validate(
    root: Path = ROOT_OPTION,
    strict: bool = typer.Option(False, help="Treat warnings as errors."),
) -> None:
    """Validate every rule (schema, syntax, lint, metadata consistency). Exit 1 on errors."""
    rules, findings = _load(root)
    for f in findings.items:
        typer.echo(str(f), err=f.level == "error")
    errors = len(findings.errors)
    warnings = len(findings.items) - errors
    typer.echo(f"{len(rules)} rule(s), {errors} error(s), {warnings} warning(s)")
    if errors or (strict and warnings):
        raise typer.Exit(1)


@detections_app.command("build")
def build(
    platform: str = typer.Option("sentinel", help="Target platform (only 'sentinel' is built)."),
    out: Path = typer.Option(..., "--out", help="Output directory, e.g. deployments/azure/sentinel-content."),
    root: Path = ROOT_OPTION,
    api_version: str | None = typer.Option(None, help="alertRules API version (default: builder default)."),
    check: bool = typer.Option(False, help="Do not write; exit 1 if the output is not up to date."),
) -> None:
    """Build ARM templates for Sentinel analytics rules (every rule is generated disabled)."""
    from haidr_tix.detection_rules.builders.sentinel_arm import DEFAULT_API_VERSION, build_all

    if platform != "sentinel":
        typer.echo("error: only --platform sentinel is supported by build", err=True)
        raise typer.Exit(2)
    rules, _ = _load(root)
    sentinel_rules = [r for r in rules if r.meta.platform == "sentinel"]
    invalid = [r.meta.rule_id for r in sentinel_rules if not r.ok]
    if invalid:
        typer.echo(f"error: invalid rules, run `detections validate`: {', '.join(invalid)}", err=True)
        raise typer.Exit(1)
    built = build_all(sentinel_rules, out, api_version=api_version or DEFAULT_API_VERSION, write=False)
    target_dir = out / "AnalyticsRules"
    existing = {p.name for p in target_dir.glob("*.json")} if target_dir.is_dir() else set()
    stale = sorted(existing - {p.name for p in built})
    if check:
        outdated = [p for p, text in built.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
        for p in outdated:
            typer.echo(f"outdated: {p}", err=True)
        for name in stale:
            typer.echo(f"stale: {target_dir / name}", err=True)
        if outdated or stale:
            typer.echo(f"run: haidr-tix detections build --platform sentinel --out {out}", err=True)
            raise typer.Exit(1)
        typer.echo(f"{len(built)} template(s) up to date")
        return
    target_dir.mkdir(parents=True, exist_ok=True)
    for p, text in built.items():
        p.write_text(text, encoding="utf-8")
    for name in stale:
        (target_dir / name).unlink()
    typer.echo(f"wrote {len(built)} template(s) to {target_dir}; removed {len(stale)} stale")


@detections_app.command("catalog")
def catalog(
    root: Path = ROOT_OPTION,
    out: Path | None = typer.Option(None, "--out", help="Write the catalog JSON here."),
    sync_db: bool = typer.Option(
        False, "--sync-db", help="Upsert the catalog into the detection_rules table."
    ),
) -> None:
    """Build the rule catalog (versions, hashes, validation status, platforms)."""
    from haidr_tix.detection_rules.catalog import build_catalog, write_catalog

    rules, _ = _load(root)
    entries = build_catalog(rules, root)
    if out:
        write_catalog(entries, out)
        typer.echo(f"wrote {len(entries)} catalog entries to {out}")
    if sync_db:
        created, updated = _sync_catalog(entries)
        typer.echo(f"detection_rules: {created} created, {updated} updated")
    if not out and not sync_db:
        _echo_json({"version": 1, "rules": entries})


def _sync_catalog(entries: list[dict[str, Any]]) -> tuple[int, int]:
    from sqlalchemy.exc import OperationalError

    from haidr_tix.detection_rules.catalog import sync_to_db
    from haidr_tix.governance import audit
    from haidr_tix.registry.db import engine_from_settings, make_session_factory, session_scope
    from haidr_tix.registry.lock import EXIT_LOCK_HELD, LockHeld, writer_lock

    settings = _settings()
    engine = engine_from_settings(settings)
    try:
        with writer_lock(engine, settings.lock_file), session_scope(make_session_factory(engine)) as session:
            created, updated = sync_to_db(session, entries)
            audit.append(
                session,
                actor="cli",
                action="detections.catalog.sync",
                entity_type="detection_rule",
                details={"created": created, "updated": updated, "rules": len(entries)},
            )
            return created, updated
    except LockHeld as exc:
        typer.echo(f"skipped: {exc}", err=True)
        raise typer.Exit(EXIT_LOCK_HELD) from exc
    except OperationalError as exc:
        typer.echo(f"database error (run `haidr-tix db upgrade` first?): {exc.orig}", err=True)
        raise typer.Exit(1) from exc
    finally:
        engine.dispose()


@detections_app.command("sentinel-connector")
def sentinel_connector(
    collection: str = typer.Option(
        "haidr-curated-high-confidence", help="HAIDR collection Sentinel should poll."
    ),
    server_url: str | None = typer.Option(
        None, help="Public base URL of your TAXII server, e.g. https://taxii.example.org"
    ),
    username: str = typer.Option("haidr-reader", help="Read-only TAXII account for Sentinel."),
    polling: str = typer.Option("Once an hour", help="Polling frequency shown in the connector."),
    import_from: str = typer.Option("One day", help="Initial import window shown in the connector."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Print the values for Sentinel's "Threat Intelligence - TAXII" data connector."""
    from haidr_tix.adapters.sentinel.taxii_connector import ConnectorConfigError, connector_values
    from haidr_tix.config.loader import ConfigError

    try:
        values = connector_values(
            _settings(),
            collection=collection,
            server_url=server_url,
            username=username,
            polling_frequency=polling,
            import_from=import_from,
        )
    except (ConnectorConfigError, ConfigError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    if as_json:
        _echo_json(values.as_dict())
    else:
        typer.echo(values.render())


@detections_app.command("sentinel-upload")
def sentinel_upload(
    bundle: Path = typer.Option(..., "--bundle", exists=True, dir_okay=False, help="STIX 2.1 bundle JSON."),
    out: Path = typer.Option(..., "--out", help="Directory for the review package."),
    config_file: Path | None = typer.Option(
        None, "--config", exists=True, dir_okay=False, help="Upload config YAML."
    ),
    send_now: bool = typer.Option(
        False, "--send", help="Attempt to send (refused unless enabled and approved)."
    ),
    approve: bool = typer.Option(False, "--approve", help="Explicit approval to send the reviewed package."),
) -> None:
    """Build Sentinel upload-API payloads for review. Optional; the TAXII connector is preferred."""
    import yaml
    from pydantic import ValidationError

    from haidr_tix.adapters.sentinel.upload_api import (
        SentinelUploadConfig,
        UploadRefused,
        build_payloads,
        send,
        write_review_package,
    )

    try:
        raw = yaml.safe_load(config_file.read_text(encoding="utf-8")) if config_file else {}
        config = SentinelUploadConfig.model_validate(raw or {})
        plan = build_payloads(json.loads(bundle.read_text(encoding="utf-8")), config)
        files = write_review_package(plan, out, config)
    except (ValidationError, ValueError, UploadRefused) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"wrote {len(plan.payloads)} payload(s), {len(plan.skipped)} object(s) skipped: {files[-2]}")
    if send_now:
        try:
            # The CLI never injects a transport: sending is refused here even when enabled and approved.
            send(plan, config, approved=approve, transport=None, token_provider=None)
        except UploadRefused as exc:
            typer.echo(f"not sent: {exc}", err=True)
            raise typer.Exit(1) from exc


# ------------------------------------------------------------------------ rules
def _upstreams(root: Path, upstreams_file: Path | None, name: str | None) -> list[Any]:
    from haidr_tix.detection_rules.update import UpdateError, load_upstreams

    path = upstreams_file or root / "upstreams.yaml"
    try:
        ups = load_upstreams(path)
    except (OSError, ValueError, UpdateError) as exc:
        typer.echo(f"error: cannot load {path}: {exc}", err=True)
        raise typer.Exit(2) from exc
    if name:
        ups = [u for u in ups if u.name == name]
        if not ups:
            typer.echo(f"error: upstream {name!r} is not approved in {path}", err=True)
            raise typer.Exit(2)
    return ups


def _fetcher() -> Any:
    from haidr_tix.detection_rules.update import GitHubReleaseFetcher

    return GitHubReleaseFetcher.from_settings(_settings())


def _dirs() -> tuple[Path, Path]:
    s = _settings()
    return s.data_dir / "rules-state", s.data_dir / "rules-updates"


UPSTREAM_OPTION = typer.Option(None, "--upstream", help="Only this upstream (default: all approved).")
UPSTREAMS_FILE_OPTION = typer.Option(
    None, "--upstreams", help="Upstream allow-list (default: <root>/upstreams.yaml)."
)


@rules_app.command("check")
def rules_check(
    upstream: str | None = UPSTREAM_OPTION,
    root: Path = ROOT_OPTION,
    upstreams_file: Path | None = UPSTREAMS_FILE_OPTION,
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Check approved upstreams for a new release. Exit 10 when an update is available."""
    from haidr_tix.collectors.http import HttpError
    from haidr_tix.detection_rules.update import UpdateError, check

    state_dir, _ = _dirs()
    fetcher = _fetcher()
    results, failed, changed = [], False, False
    for u in _upstreams(root, upstreams_file, upstream):
        try:
            res = check(u, fetcher=fetcher, state_dir=state_dir)
        except (HttpError, UpdateError, KeyError, ValueError) as exc:
            typer.echo(f"{u.name}: check failed: {exc}", err=True)
            failed = True
            continue
        changed = changed or res.changed
        results.append(res.__dict__ | {"mode": u.mode})
        if not as_json:
            status = "update available" if res.changed else "up to date"
            typer.echo(
                f"{u.name}: {status} (seen {res.previous_tag or 'none'}, latest {res.latest_tag}; {u.mode})"
            )
            if res.missing_assets:
                typer.echo(f"  missing approved assets in latest release: {', '.join(res.missing_assets)}")
    if as_json:
        _echo_json(results)
    if failed:
        raise typer.Exit(1)
    if changed:
        raise typer.Exit(10)


@rules_app.command("update")
def rules_update(
    upstream: str | None = UPSTREAM_OPTION,
    root: Path = ROOT_OPTION,
    upstreams_file: Path | None = UPSTREAMS_FILE_OPTION,
    force: bool = typer.Option(False, help="Re-process the latest release even if already seen."),
    create_branch: bool = typer.Option(
        False, "--create-branch", help="Create a local review branch in a separate git worktree."
    ),
    create_pr: bool = typer.Option(
        False, "--create-pr", help="Push the review branch and open a draft PR (needs --create-branch)."
    ),
    test_command: str | None = typer.Option(
        None, help="Command to run inside the review worktree, e.g. 'python -m pytest -q tests/unit'."
    ),
    repo: Path = typer.Option(Path("."), help="Git repository for --create-branch."),
) -> None:
    """Download approved assets, verify SHA256SUMS, diff, validate and write a change report."""
    from haidr_tix.collectors.http import HttpError
    from haidr_tix.detection_rules.update import UpdateError, update

    if create_pr and not create_branch:
        typer.echo("error: --create-pr requires --create-branch", err=True)
        raise typer.Exit(2)
    state_dir, out_dir = _dirs()
    fetcher = _fetcher()
    failed = False
    for u in _upstreams(root, upstreams_file, upstream):
        try:
            res = update(
                u,
                fetcher=fetcher,
                state_dir=state_dir,
                out_dir=out_dir,
                repo_root=repo,
                force=force,
                create_branch=create_branch,
                create_pr=create_pr,
                test_command=shlex.split(test_command) if test_command else None,
            )
        except (HttpError, UpdateError) as exc:
            typer.echo(f"{u.name}: update refused: {exc}", err=True)
            failed = True
            continue
        if res.status == "no-change":
            typer.echo(f"{u.name}: no new release ({res.tag})")
            continue
        c = res.counts()
        typer.echo(
            f"{u.name} {res.tag} [{res.mode}]: {c['added']} added, {c['changed']} changed, "
            f"{c['removed']} removed, {c['invalid']} failing validation"
        )
        typer.echo(f"  report: {res.report_path}")
        if res.branch:
            typer.echo(f"  review branch: {res.branch} (worktree {res.worktree})")
        if res.tests:
            typer.echo(f"  tests: exit {res.tests.returncode}")
        if res.pr_url:
            typer.echo(f"  pull request: {res.pr_url}")
    if failed:
        raise typer.Exit(1)


@rules_app.command("report")
def rules_report(
    upstream: str | None = UPSTREAM_OPTION,
    root: Path = ROOT_OPTION,
    upstreams_file: Path | None = UPSTREAMS_FILE_OPTION,
) -> None:
    """Print the latest change report for each upstream."""
    from haidr_tix.detection_rules.update import latest_report

    state_dir, _ = _dirs()
    found = False
    for u in _upstreams(root, upstreams_file, upstream):
        path = latest_report(state_dir, u.name)
        if path is None:
            typer.echo(f"{u.name}: no report yet (run `haidr-tix rules update`)")
            continue
        found = True
        typer.echo(path.read_text(encoding="utf-8"))
    if not found:
        raise typer.Exit(1)


@rules_app.command("promote")
def rules_promote(
    upstream: str = typer.Option(..., "--upstream", help="Approved upstream name."),
    tag: str = typer.Option(..., "--tag", help="Release tag of the staged update."),
    actor: str = typer.Option(..., "--actor", help="Who reviewed and approved the promotion."),
    rule: list[str] | None = typer.Option(
        None, "--rule", help="Rule key to promote (repeatable). Default: all."
    ),
    root: Path = ROOT_OPTION,
    upstreams_file: Path | None = UPSTREAMS_FILE_OPTION,
) -> None:
    """Copy reviewed upstream rules into <root>/upstream/<name>/ with provenance. Never deploys."""
    from haidr_tix.detection_rules.update import UpdateError, promote

    (u,) = _upstreams(root, upstreams_file, upstream)
    _, out_dir = _dirs()
    try:
        keys = promote(u, tag, out_dir=out_dir, detections_root=root, actor=actor, keys=rule or None)
    except UpdateError as exc:
        typer.echo(f"promotion refused: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"promoted {len(keys)} rule(s) into {root / 'upstream' / u.name}; review and commit them")


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.add_typer(detections_app, name="detections")
    app.add_typer(rules_app, name="rules")
