"""CLI commands: ``source list | show | check | validate | add | remove``.

``list``, ``show``, ``check`` and ``validate`` are read-only; ``source check`` makes
small outbound requests to the configured, allow-listed hosts and never writes to the
registry. ``add`` and ``remove`` only create or delete drop-in files in the
``sources.d`` directory; they never edit the main sources file.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import typer
from pydantic import ValidationError
from sqlalchemy import inspect

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.registry.db import engine_from_settings, make_session_factory, session_scope
from haidr_tix.registry.models import Source
from haidr_tix.sources.models import ADAPTER_KINDS, SourceDefinition
from haidr_tix.sources.registry import (
    SourceRegistry,
    load_all_sources,
    load_dropin_file,
    sources_dir_for,
)

source_app = typer.Typer(help="Configured intelligence sources (config/sources.yaml).", no_args_is_help=True)

JsonOpt = typer.Option(False, "--json", help="JSON output.")


# ---------------------------------------------------------------- helpers
def settings_or_exit() -> Settings:
    try:
        return get_settings()
    except Exception as exc:
        typer.echo(f"configuration error: {exc}", err=True)
        raise typer.Exit(2) from exc


def registry_or_exit(settings: Settings, path: Path | None = None) -> SourceRegistry:
    """Main sources file plus drop-ins (``settings.sources_dir`` or ``<dir>/sources.d``)."""
    try:
        if path is None:
            return SourceRegistry.from_settings(settings)
        return SourceRegistry.from_file(path)
    except ConfigError as exc:
        typer.echo(f"sources error: {exc}", err=True)
        raise typer.Exit(2) from exc


def echo_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, default=str, sort_keys=True))


def echo_table(rows: list[dict[str, Any]], cols: list[str], *, width: int = 60) -> None:
    if not rows:
        typer.echo("(none)")
        return
    widths = {
        c: max(len(c), *(len(str(r.get(c, "") if r.get(c) is not None else "-")[:width]) for r in rows))
        for c in cols
    }
    typer.echo("  ".join(c.ljust(widths[c]) for c in cols).rstrip())
    for r in rows:
        cells = [str(r.get(c) if r.get(c) is not None else "-")[:width].ljust(widths[c]) for c in cols]
        typer.echo("  ".join(cells).rstrip())


def display_path(path: Path | None) -> str | None:
    """A path relative to the working directory when possible."""
    if path is None:
        return None
    with contextlib.suppress(ValueError):
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    return str(path)


def source_row(src: SourceDefinition, origin: Path | None = None) -> dict[str, Any]:
    return {
        "id": src.id,
        "adapter": src.adapter,
        "mode": src.mode.value,
        "enabled": "yes" if src.enabled else "no",
        "scope": src.scope,
        "schedule": src.schedule,
        "reliability": src.reliability,
        "license": src.license.spdx or "unknown",
        "license_reviewed": "yes" if src.license.reviewed else "no",
        "tlp": src.tlp.value,
        "origin": display_path(origin),
    }


def database_exists(settings: Settings) -> bool:
    """False for a SQLite file that does not exist yet (read commands must never create it)."""
    url = settings.resolved_database_url
    if url.startswith("sqlite:///"):
        return Path(url.removeprefix("sqlite:///")).exists()
    return True


def db_state(settings: Settings, source_ids: list[str] | None = None) -> dict[str, dict[str, Any]]:
    """Read health/state rows if the database exists; never creates it."""
    if not database_exists(settings):
        return {}
    engine = engine_from_settings(settings)
    try:
        if not inspect(engine).has_table("sources"):
            return {}
        with session_scope(make_session_factory(engine)) as s:
            q = s.query(Source)
            if source_ids:
                q = q.filter(Source.id.in_(source_ids))
            return {
                row.id: {
                    "last_attempt_at": row.last_attempt_at,
                    "last_success_at": row.last_success_at,
                    "last_failure_at": row.last_failure_at,
                    "consecutive_failures": row.consecutive_failures,
                    "last_error": row.last_error,
                    "last_upstream_version": row.last_upstream_version,
                    "last_artifact_sha256": row.last_artifact_sha256,
                }
                for row in q.all()
            }
    except Exception as exc:  # noqa: BLE001 - status display must not crash on a bad DB URL
        typer.echo(f"warning: could not read registry state: {type(exc).__name__}", err=True)
        return {}
    finally:
        engine.dispose()


# ---------------------------------------------------------------- commands
@source_app.command("list")
def source_list(
    enabled_only: bool = typer.Option(False, "--enabled", help="Only enabled sources."),
    as_json: bool = JsonOpt,
) -> None:
    """List configured sources."""
    reg = registry_or_exit(settings_or_exit())
    sources = reg.enabled() if enabled_only else reg.all()
    rows = [source_row(s, reg.origin(s.id)) for s in sources]
    if as_json:
        echo_json(rows)
    else:
        for row, src in zip(rows, sources, strict=True):
            origin = reg.origin(src.id)
            row["origin"] = f"{origin.parent.name}/{origin.name}" if origin else None
        echo_table(
            rows,
            [
                "id",
                "adapter",
                "mode",
                "enabled",
                "scope",
                "schedule",
                "reliability",
                "license",
                "license_reviewed",
                "origin",
            ],
        )


@source_app.command("show")
def source_show(source_id: str, as_json: bool = JsonOpt) -> None:
    """Full definition of one source, plus its last recorded fetch state."""
    settings = settings_or_exit()
    reg = registry_or_exit(settings)
    try:
        src = reg.get(source_id)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    data: dict[str, Any] = {
        "definition": src.model_dump(mode="json"),
        "state": db_state(settings, [src.id]).get(src.id),
    }
    if as_json:
        echo_json(data)
        return
    d = data["definition"]
    for key in (
        "id",
        "name",
        "owner",
        "adapter",
        "mode",
        "enabled",
        "scope",
        "url",
        "format",
        "schedule",
        "tlp",
    ):
        typer.echo(f"{key:>18}: {d.get(key)}")
    typer.echo(
        f"{'reliability':>18}: {d['reliability']} — {d.get('reliability_rationale') or 'no rationale'}"
    )
    lic = d["license"]
    typer.echo(
        f"{'license':>18}: {lic.get('spdx') or 'unknown'} "
        f"(redistribution: {lic.get('redistribution')}, reviewed: {lic.get('reviewed')})"
    )
    typer.echo(f"{'allowed_hosts':>18}: {', '.join(d.get('allowed_hosts') or []) or '-'}")
    integ = {k: v for k, v in (d.get("integrity") or {}).items() if v not in (None, False, "")}
    typer.echo(f"{'integrity':>18}: {integ or 'transport only'}")
    state = data["state"] or {}
    typer.echo(f"{'last_success_at':>18}: {state.get('last_success_at') or 'never'}")
    typer.echo(f"{'failures':>18}: {state.get('consecutive_failures', 0)}")
    if state.get("last_error"):
        typer.echo(f"{'last_error':>18}: {state['last_error'][:300]}")


@source_app.command("check")
def source_check(
    source_id: list[str] = typer.Option(None, "--id", help="Source id (repeatable). Default: all enabled."),
    as_json: bool = JsonOpt,
) -> None:
    """Probe reachability of sources (read-only). Exit 1 if any is unhealthy."""
    from haidr_tix.scheduler.jobs import JobDeps, check_sources

    settings = settings_or_exit()
    reg = registry_or_exit(settings)
    try:
        results = check_sources(settings, JobDeps(registry=reg), source_id or None)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    rows = [h.model_dump(mode="json") for h in results]
    if as_json:
        echo_json(rows)
    else:
        echo_table(rows, ["source_id", "ok", "status", "latency_ms", "upstream_version", "detail"], width=80)
    if any(not h.ok for h in results):
        raise typer.Exit(1)


@source_app.command("validate")
def source_validate(
    file: Path | None = typer.Option(None, "--file", help="Sources file (default: configured)."),
) -> None:
    """Validate the sources file and print a summary (exit 2 when invalid)."""
    settings = settings_or_exit()
    reg = registry_or_exit(settings, file)
    enabled = reg.enabled()
    unreviewed = [s.id for s in enabled if s.mode.value == "ingest" and not s.license.reviewed]
    typer.echo(f"ok: {len(reg)} source(s), {len(enabled)} enabled")
    main_file = (file or settings.sources_file).resolve()
    dropins = sorted({str(o) for s in reg.all() if (o := reg.origin(s.id)) and o.resolve() != main_file})
    if dropins:
        typer.echo(f"drop-in files: {', '.join(display_path(Path(d)) or d for d in dropins)}")
    if unreviewed:
        typer.echo(
            "note: enabled ingest sources without a completed licence review "
            f"(not publishable until reviewed): {', '.join(unreviewed)}"
        )


# ---------------------------------------------------------------- add / remove
_DEFAULT_FORMAT = {
    "taxii21": "taxii2.1-envelope",
    "stix_bundle": "stix2.1-bundle",
    "github_release": "stix2.1-bundle",
    "github_repo": "stix2.1-bundle",
    "csv_feed": "csv",
    "https_feed": "json",
    "vendor_api": "json",
    "curated_file": "curated-yaml",
    "local_fixture": "stix2.1-bundle",
    "web_page": "html",
}
_GITHUB_HOSTS = {
    "github_release": [
        "api.github.com",
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
    ],
    "github_repo": ["api.github.com", "github.com", "raw.githubusercontent.com"],
}
_LOCAL_ADAPTERS = ("curated_file", "local_fixture")
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
_OPTION_KEY = re.compile(r"[a-z_][a-z0-9_]*")
_SECRETISH = re.compile(r"(token|key|secret|passw|pwd|auth|sig|session|credential)", re.IGNORECASE)
_HEADER = """\
# HAIDR-TIX source definition (drop-in file).
# Generated by `haidr-tix source add` on {stamp}. Edit freely, then run
# `haidr-tix source validate`. Never put secrets in this file: authentication
# refers to environment variable names only.
"""


def _fail(message: str, code: int = 2) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(code)


def _env_name(flag: str, value: str | None) -> str | None:
    """Accept an environment variable NAME. Never echo a rejected value: it may be a secret."""
    if value is None:
        return None
    if not _ENV_NAME.fullmatch(value):
        raise _fail(
            f"{flag} expects the NAME of an environment variable (for example MY_FEED_TOKEN), "
            "not a secret value. The value you passed was not saved or printed."
        )
    return value


def _check_url(url: str, adapter: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise _fail(f"--url must be an https:// URL for adapter {adapter}")
    if parts.username or parts.password:
        raise _fail("credentials are not allowed in --url; use --auth-env with an environment variable name")
    if any(_SECRETISH.search(k) for k, _ in parse_qsl(parts.query, keep_blank_values=True)):
        raise _fail(
            "--url has a query parameter that looks like a credential; use --auth-type header "
            "--auth-header NAME --auth-env VAR instead. The URL was not saved."
        )
    return url


def _parse_options(values: list[str]) -> dict[str, Any]:
    import yaml

    out: dict[str, Any] = {}
    for item in values:
        key, sep, raw = item.partition("=")
        key = key.strip()
        if not sep or not _OPTION_KEY.fullmatch(key):
            raise _fail(f"--option expects KEY=VALUE with a lowercase key, got {key or item!r}")
        if key == "headers":
            raise _fail("set request headers through --auth-type header --auth-header NAME --auth-env VAR")
        try:
            out[key] = yaml.safe_load(raw) if raw.strip() else ""
        except yaml.YAMLError as exc:
            raise _fail(f"--option {key}: value is not valid YAML") from exc
    return out


def _auth_block(
    adapter: str,
    auth_type: str | None,
    token_env: str | None,
    username_env: str | None,
    password_env: str | None,
    header: str | None,
) -> dict[str, Any] | None:
    if auth_type is None:
        if username_env or password_env:
            auth_type = "basic"
        elif token_env:
            auth_type = "header" if header else ("github_token" if adapter.startswith("github") else "bearer")
        else:
            auth_type = "none"
    if auth_type == "none":
        if token_env or username_env or password_env or header:
            raise _fail("--auth-type none cannot be combined with --auth-* options")
        return None
    if auth_type == "basic" and not (username_env and password_env):
        raise _fail("--auth-type basic needs --auth-username-env and --auth-password-env")
    if auth_type in ("bearer", "github_token", "header") and not token_env:
        raise _fail(f"--auth-type {auth_type} needs --auth-env NAME")
    if auth_type == "header" and not header:
        raise _fail("--auth-type header needs --auth-header (the HTTP header name)")
    block: dict[str, Any] = {"type": auth_type}
    for key, value in (
        ("token_env", token_env),
        ("username_env", username_env),
        ("password_env", password_env),
        ("header_name", header),
    ):
        if value:
            block[key] = value
    return block


def _atomic_write(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` atomically (temp file + rename), mode 0644."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)  # a public, secret-free config file
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def _render(definition: dict[str, Any]) -> str:
    import yaml

    body = yaml.safe_dump(definition, sort_keys=False, allow_unicode=True, width=100)
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _HEADER.format(stamp=stamp) + body


@source_app.command("add")
def source_add(
    source_id: str = typer.Option(..., "--id", help="Unique id: lowercase letters, digits, '.', '_', '-'."),
    adapter: str = typer.Option(..., "--adapter", help=f"One of: {', '.join(ADAPTER_KINDS)}."),
    url: str | None = typer.Option(None, "--url", help="https URL of the feed (TAXII: the collection URL)."),
    name: str | None = typer.Option(None, "--name", help="Display name (default: the id)."),
    owner: str | None = typer.Option(None, "--owner", help="Who publishes the feed (default: URL host)."),
    homepage: str | None = typer.Option(None, "--homepage", help="Human-readable page about the feed."),
    fmt: str | None = typer.Option(None, "--format", help="Parser format (default depends on adapter)."),
    mode: str = typer.Option("ingest", "--mode", help="ingest | monitor | lead."),
    reliability: str = typer.Option("F", "--reliability", help="Admiralty A-F (F = cannot be judged)."),
    reliability_rationale: str | None = typer.Option(None, "--reliability-rationale"),
    default_confidence: int | None = typer.Option(None, "--default-confidence", min=0, max=100),
    tlp: str = typer.Option("clear", "--tlp", help="clear | green | amber | amber+strict | red."),
    scope: str = typer.Option("public", "--scope", help="public or private:<name>."),
    schedule: str = typer.Option("indicators", "--schedule", help="Scheduler job that runs this source."),
    framework: list[str] = typer.Option(None, "--framework", help="Framework tag (repeatable)."),
    license_spdx: str | None = typer.Option(None, "--license-spdx", help="SPDX id or licence name."),
    redistribution: str = typer.Option(
        "unknown", "--redistribution", help="allowed | attribution_required | non_commercial | prohibited."
    ),
    attribution: str | None = typer.Option(None, "--attribution", help="Attribution notice for exports."),
    license_terms_url: str | None = typer.Option(None, "--license-terms-url"),
    license_reviewed_by: str | None = typer.Option(
        None, "--license-reviewed-by", help="Marks the licence reviewed today (UTC) by this person/team."
    ),
    allowed_host: list[str] = typer.Option(None, "--allowed-host", help="Allowed host (repeatable)."),
    taxii_collection_url: str | None = typer.Option(
        None, "--taxii-collection-url", help="TAXII 2.1 collection URL (default: --url)."
    ),
    taxii_per_request: int | None = typer.Option(None, "--taxii-per-request", min=1, max=10000),
    taxii_added_after: str | None = typer.Option(
        None, "--taxii-added-after", help="Initial checkpoint (RFC 3339 timestamp)."
    ),
    github_repo: str | None = typer.Option(None, "--github-repo", help="owner/name (GitHub adapters)."),
    github_asset: list[str] = typer.Option(None, "--github-asset", help="Release asset name (repeatable)."),
    github_tag: str | None = typer.Option(None, "--github-tag", help="Release tag (default: latest)."),
    sha256sums_asset: str | None = typer.Option(None, "--sha256sums-asset", help="Checksum asset name."),
    require_integrity: bool = typer.Option(False, "--require-integrity", help="Refuse unverifiable data."),
    auth_type: str | None = typer.Option(
        None, "--auth-type", help="none | bearer | basic | header | github_token (default: inferred)."
    ),
    auth_env: str | None = typer.Option(None, "--auth-env", help="NAME of the env var holding the token."),
    auth_username_env: str | None = typer.Option(None, "--auth-username-env", help="Env var NAME."),
    auth_password_env: str | None = typer.Option(None, "--auth-password-env", help="Env var NAME."),
    auth_header: str | None = typer.Option(None, "--auth-header", help="Header name for --auth-type header."),
    option: list[str] = typer.Option(None, "--option", help="Adapter option KEY=VALUE (repeatable)."),
    notes: str | None = typer.Option(None, "--notes"),
    enabled: bool = typer.Option(False, "--enabled/--disabled", help="Default: disabled until checked."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print the YAML; write nothing."),
    force: bool = typer.Option(False, "--force", help="Overwrite this source's existing drop-in file."),
) -> None:
    """Add a feed as a new drop-in file (sources.d/<id>.yaml). Never edits sources.yaml."""
    settings = settings_or_exit()
    if adapter not in ADAPTER_KINDS:
        raise _fail(f"--adapter must be one of: {', '.join(ADAPTER_KINDS)}")
    token_env = _env_name("--auth-env", auth_env)
    username_env = _env_name("--auth-username-env", auth_username_env)
    password_env = _env_name("--auth-password-env", auth_password_env)
    remote = adapter not in _LOCAL_ADAPTERS
    if remote and not url and adapter not in _GITHUB_HOSTS:
        raise _fail(f"--url is required for adapter {adapter}")
    if url:
        _check_url(url, adapter)
    if taxii_collection_url:
        _check_url(taxii_collection_url, adapter)
    if adapter in _GITHUB_HOSTS and not github_repo:
        raise _fail(f"--github-repo owner/name is required for adapter {adapter}")

    options = _parse_options(option or [])
    if taxii_collection_url:
        options["collection_url"] = taxii_collection_url
    if taxii_per_request is not None:
        options["per_request"] = taxii_per_request
    if taxii_added_after:
        options["added_after"] = taxii_added_after
    if github_repo:
        options["repo"] = github_repo
    if github_asset:
        options["assets"] = list(github_asset)
    if github_tag:
        options["tag"] = github_tag

    hosts = [h.strip().lower() for h in (allowed_host or []) if h.strip()]
    if not hosts and remote:
        hosts = list(_GITHUB_HOSTS.get(adapter, []))
        for candidate in (url, taxii_collection_url):
            host = urlsplit(candidate).hostname if candidate else None
            if host and host not in hosts:
                hosts.append(host)
    default_owner = urlsplit(url).hostname if url else (github_repo.split("/")[0] if github_repo else None)

    license_block: dict[str, Any] = {"redistribution": redistribution}
    for key, value in (
        ("spdx", license_spdx),
        ("attribution", attribution),
        ("terms_url", license_terms_url),
    ):
        if value:
            license_block[key] = value
    if license_reviewed_by:
        license_block.update(
            reviewed=True, reviewed_by=license_reviewed_by, reviewed_at=datetime.now(UTC).date()
        )

    integrity: dict[str, Any] = {}
    if sha256sums_asset:
        integrity["sha256sums_asset"] = sha256sums_asset
    if require_integrity:
        integrity["require"] = True

    definition: dict[str, Any] = {
        "id": source_id,
        "name": name or source_id,
        "owner": owner or default_owner or "unknown",
        "adapter": adapter,
        "mode": mode,
        "enabled": enabled,
        "scope": scope,
        "url": url,
        "homepage": homepage,
        "format": fmt or _DEFAULT_FORMAT[adapter],
        "schedule": schedule,
        "allowed_hosts": hosts or None,
        "auth": _auth_block(adapter, auth_type, token_env, username_env, password_env, auth_header),
        "license": license_block,
        "tlp": tlp,
        "reliability": reliability.upper(),
        "reliability_rationale": reliability_rationale,
        "default_confidence": default_confidence,
        "frameworks": list(framework) if framework else None,
        "integrity": integrity or None,
        "options": options or None,
        "notes": notes,
    }
    definition = {k: v for k, v in definition.items() if v is not None}

    # Validate with the real model before anything is written, then round-trip the YAML.
    try:
        SourceDefinition.model_validate(definition)
    except ValidationError as exc:
        lines = [f"  {'.'.join(str(p) for p in e['loc']) or '(root)'}: {e['msg']}" for e in exc.errors()]
        raise _fail("invalid source definition (nothing written):\n" + "\n".join(lines)) from exc
    text = _render(definition)
    import yaml

    SourceDefinition.model_validate(yaml.safe_load(text))

    target_dir = sources_dir_for(settings)
    target = target_dir / f"{source_id}.yaml"
    try:
        _, origins = load_all_sources(settings.sources_file, target_dir)
    except ConfigError as exc:
        raise _fail(f"fix the existing source configuration first:\n{exc}") from exc
    existing = origins.get(source_id)
    if existing is not None and existing.resolve() != target.resolve():
        where = "the main sources file" if existing == settings.sources_file else "another drop-in file"
        raise _fail(f"source id {source_id!r} is already defined in {where}: {existing}", 1)
    if target.exists() or target.is_symlink():
        if not force:
            raise _fail(f"{target} already exists; pass --force to overwrite it", 1)
        others = [s.id for s in load_dropin_file(target) if s.id != source_id]
        if others:
            raise _fail(f"{target} also defines {', '.join(others)}; edit it by hand", 1)

    if dry_run:
        typer.echo(text, nl=False)
        typer.echo(f"(dry run: would write {display_path(target)})", err=True)
        return
    try:
        _atomic_write(target, text)
    except OSError as exc:
        raise _fail(f"could not write {target}: {exc.strerror or exc}", 1) from exc
    state = "enabled" if enabled else "disabled"
    typer.echo(f"wrote {display_path(target)} ({state})")
    typer.echo("next steps:")
    typer.echo(f"  1. haidr-tix source check --id {source_id}")
    flag = "" if enabled else " --include-disabled"
    typer.echo(f"  2. haidr-tix ingest --source {source_id}{flag} --dry-run")
    if not license_reviewed_by:
        typer.echo(
            "  3. review the feed's licence; until license.reviewed is true its indicators "
            "are not published to public collections"
        )
    if not enabled:
        typer.echo(
            f"  {4 if not license_reviewed_by else 3}. enable it: set 'enabled: true' in the file "
            "(or rerun with --enabled --force); the worker then fetches it on schedule"
        )


@source_app.command("remove")
def source_remove(
    source_id: str,
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask for confirmation."),
) -> None:
    """Delete a drop-in source file. Sources in the main sources file are never touched."""
    settings = settings_or_exit()
    reg = registry_or_exit(settings)
    try:
        reg.get(source_id)
    except ConfigError as exc:
        raise _fail(str(exc), 1) from exc
    origin = reg.origin(source_id)
    dropin_dir = sources_dir_for(settings)
    if origin is None or origin.parent.resolve() != dropin_dir.resolve():
        raise _fail(
            f"{source_id!r} is defined in {origin or settings.sources_file}; only drop-in sources "
            f"({display_path(dropin_dir)}) can be removed with this command. Disable it instead.",
            1,
        )
    ids = [s.id for s in load_dropin_file(origin)]
    if ids != [source_id]:
        raise _fail(f"{origin} defines several sources ({', '.join(ids)}); edit it by hand", 1)
    if not yes:
        typer.confirm(f"Delete {display_path(origin)}?", abort=True)
    try:
        origin.unlink()
    except OSError as exc:
        raise _fail(f"could not delete {origin}: {exc.strerror or exc}", 1) from exc
    typer.echo(f"removed {display_path(origin)}")
    typer.echo(
        "note: indicators already ingested from this source stay in the registry until they "
        "expire or are reviewed; it is no longer fetched."
    )


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.add_typer(source_app, name="source")
