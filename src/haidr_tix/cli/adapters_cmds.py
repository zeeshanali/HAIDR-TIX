"""CLI commands: ``haidr-tix adapters ...`` (platform review packages).

Every command writes files for review and never calls a cloud API. Exit codes:
0 success, 1 the package was written but needs attention (a platform limit was
exceeded), 2 usage or configuration error, 75 the single-writer lock is held
(``--collection`` mode only, because the build is recorded in the audit log).
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import typer

MAX_INPUT_BYTES = 512 * 1024 * 1024

adapters_app = typer.Typer(
    help="Build reviewable platform packages (AWS WAF, Azure, Cloud Armor, Wazuh, Splunk...). "
    "Nothing is ever applied to a platform.",
    no_args_is_help=True,
)
assess_app = typer.Typer(
    help="Read-only assessments of exported platform configuration.", no_args_is_help=True
)
adapters_app.add_typer(assess_app, name="assess")


def _fail(msg: str, code: int = 1) -> typer.Exit:
    typer.secho(msg, err=True, fg=typer.colors.RED)
    return typer.Exit(code)


def _read_json(path: Path, what: str) -> Any:
    if not path.is_file():
        raise _fail(f"{what} {path} is not a file", 2)
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise _fail(f"{what} {path} is larger than {MAX_INPUT_BYTES} bytes", 2)
    try:
        return json.loads(path.read_bytes())
    except ValueError as exc:
        raise _fail(f"{what} {path} is not valid JSON: {exc}", 2) from exc


def _load_config(path: Path | None, platform: str) -> dict[str, Any]:
    if path is None:
        return {}
    if path.suffix.lower() in (".yaml", ".yml"):
        from haidr_tix.config.loader import ConfigError, load_yaml

        try:
            data = load_yaml(path)
        except ConfigError as exc:
            raise _fail(f"configuration error: {exc}", 2) from exc
    else:
        data = _read_json(path, "config")
    if not isinstance(data, Mapping):
        raise _fail(f"config {path} must be a mapping", 2)
    for key in (platform, platform.replace("_", "-"), platform.replace("-", "_")):
        section = data.get(key)
        if isinstance(section, Mapping):
            return dict(section)
    return dict(data)


def _adapter_cls(platform: str) -> Any:
    from haidr_tix.adapters.base import AdapterError, get_adapter

    try:
        return get_adapter(platform)
    except AdapterError as exc:
        raise _fail(str(exc), 2) from exc


@contextmanager
def _collection_records(collection: str) -> Iterator[tuple[list[Any], Any]]:
    """Yield (records, session) for a configured collection, holding the writer lock for auditing."""
    from haidr_tix.config.loader import ConfigError, load_yaml
    from haidr_tix.config.settings import get_settings
    from haidr_tix.governance.collections import load_collections
    from haidr_tix.governance.eligibility import select_export_records
    from haidr_tix.governance.policy import load_policy
    from haidr_tix.registry.db import engine_from_settings, make_session_factory
    from haidr_tix.registry.lock import EXIT_LOCK_HELD, LockHeld, writer_lock
    from haidr_tix.sources.models import SourcesFile

    settings = get_settings()
    try:
        policy = load_policy(settings)
        definitions = dict(load_collections(settings))
        sources_file = SourcesFile.model_validate(load_yaml(settings.sources_file))
    except (ConfigError, ValueError) as exc:
        raise _fail(f"configuration error: {exc}", 2) from exc
    if collection not in definitions:
        raise _fail(f"unknown collection {collection!r}; known: {', '.join(sorted(definitions))}", 2)
    sources = {s.id: s for s in sources_file.sources}
    engine = engine_from_settings(settings)
    session = make_session_factory(engine)()
    try:
        with writer_lock(engine, settings.lock_file):
            records = select_export_records(session, definitions[collection], policy=policy, sources=sources)
            yield records, session
            session.commit()
    except LockHeld as exc:
        session.rollback()
        raise _fail(f"skipped: {exc}", EXIT_LOCK_HELD) from exc
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()
        engine.dispose()


@contextmanager
def _records(input_path: Path | None, collection: str | None) -> Iterator[tuple[list[Any], Any]]:
    from haidr_tix.adapters.base import AdapterError, load_records

    if (input_path is None) == (collection is None):
        raise _fail("give exactly one of --input or --collection", 2)
    if input_path is not None:
        try:
            yield load_records(_read_json(input_path, "input")), None
        except AdapterError as exc:
            raise _fail(str(exc), 2) from exc
        return
    assert collection is not None
    with _collection_records(collection) as pair:
        yield pair


def _summary(proposal: Any, out: Path | None) -> dict[str, Any]:
    return {
        "platform": proposal.platform,
        "mode": proposal.mode,
        "adapter_status": proposal.adapter_status,
        "proposal_id": proposal.proposal_id,
        "entries": len(proposal.entries),
        "excluded": dict(Counter(e.reason.split(":")[0] for e in proposal.excluded)),
        "targets": {k: len(v) for k, v in proposal.desired.items()},
        "warnings": proposal.warnings,
        "package": str(out) if out else None,
        "applied": False,
    }


def _print_summary(summary: Mapping[str, Any], as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps(summary, indent=2, sort_keys=True))
        return
    typer.echo(
        f"{summary['platform']} ({summary['mode']}, {summary['adapter_status']}): "
        f"{summary['entries']} entries, {sum(summary['excluded'].values())} excluded"
    )
    for target, n in summary["targets"].items():
        typer.echo(f"  {target}: {n}")
    for reason, n in sorted(summary["excluded"].items()):
        typer.echo(f"  excluded ({n}): {reason}")
    for w in summary["warnings"][:50]:
        typer.echo(f"  warning: {w}")
    if summary.get("package"):
        typer.echo(f"Package written to {summary['package']}. Review REVIEW.md. Nothing has been applied.")


# --------------------------------------------------------------- commands
@adapters_app.command("list")
def list_cmd(as_json: bool = typer.Option(False, "--json", help="Print as JSON.")) -> None:
    """List the available platform adapters."""
    from haidr_tix.adapters.base import available_adapters

    rows = [
        {
            "name": cls.name,
            "title": cls.title,
            "mode": cls.mode,
            "status": cls.status,
            "types": sorted(t.value for t in cls.supported_types),
            "docs": cls.docs_path,
        }
        for cls in available_adapters().values()
    ]
    if as_json:
        typer.echo(json.dumps(rows, indent=2))
        return
    for r in rows:
        typer.echo(f"{r['name']:<16} {r['mode']:<12} {r['status']:<12} {r['title']}")


@adapters_app.command("build")
def build_cmd(
    platform: str = typer.Option(..., "--platform", "-p", help="Adapter name (see `adapters list`)."),
    input_path: Path | None = typer.Option(
        None, "--input", "-i", help="Export JSON (list or {'records': [...]})."
    ),
    collection: str | None = typer.Option(
        None, "--collection", "-c", help="Build from a registry collection."
    ),
    out: Path = typer.Option(..., "--out", "-o", help="Directory for the review package."),
    config: Path | None = typer.Option(None, "--config", help="Adapter config (YAML or JSON)."),
    current: Path | None = typer.Option(None, "--current", help="Exported current state, to add a diff."),
    actor: str = typer.Option("cli", "--actor", help="Recorded in the audit log (--collection only)."),
    as_json: bool = typer.Option(False, "--json", help="Print the summary as JSON."),
) -> None:
    """Build a review package (artifacts, REVIEW.md, proposal.json, SHA256SUMS). Applies nothing."""
    from haidr_tix.adapters.base import AdapterError

    cls = _adapter_cls(platform)
    cfg = _load_config(config, cls.name)
    with _records(input_path, collection) as (records, session):
        try:
            adapter = cls(cfg, session=session, actor=actor)
            proposal = adapter.transform(records)
            changeset = rollback = None
            if current is not None:
                state = adapter.load_current_state(current)
                changeset = adapter.diff(proposal, state)
                rollback = adapter.plan_rollback(changeset, state)
            adapter.write_package(proposal, out, changeset=changeset, rollback=rollback)
        except AdapterError as exc:
            raise _fail(str(exc), 2) from exc
    summary = _summary(proposal, out)
    if changeset is not None:
        summary["changes"] = changeset.totals()
    _print_summary(summary, as_json)
    if any(w.startswith("LIMIT EXCEEDED") for w in proposal.warnings):
        raise _fail("a platform limit is exceeded; see REVIEW.md", 1)


def _proposal_and_adapter(platform: str, proposal_path: Path, config: Path | None) -> tuple[Any, Any]:
    from pydantic import ValidationError

    from haidr_tix.adapters.base import AdapterError, Proposal

    cls = _adapter_cls(platform)
    try:
        proposal = Proposal.model_validate(_read_json(proposal_path, "proposal"))
    except ValidationError as exc:
        raise _fail(f"{proposal_path} is not a proposal.json: {exc}", 2) from exc
    if proposal.platform != cls.name:
        raise _fail(f"{proposal_path} is a {proposal.platform} proposal, not {cls.name}", 2)
    cfg = _load_config(config, cls.name) if config else dict(proposal.config)
    try:
        return proposal, cls(cfg)
    except AdapterError as exc:
        raise _fail(str(exc), 2) from exc


@adapters_app.command("diff")
def diff_cmd(
    platform: str = typer.Option(..., "--platform", "-p"),
    current: Path = typer.Option(..., "--current", help="Exported current platform state (JSON)."),
    proposal_path: Path = typer.Option(
        ..., "--proposal", help="proposal.json from `adapters build` (its config is reused)."
    ),
    config: Path | None = typer.Option(None, "--config", help="Override the proposal's adapter config."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write changeset.json and change files here."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Compare a proposal with the exported current state. Read-only."""
    from haidr_tix.adapters.base import AdapterError, canonical_json

    proposal, adapter = _proposal_and_adapter(platform, proposal_path, config)
    try:
        state = adapter.load_current_state(current)
        cs = adapter.diff(proposal, state)
    except AdapterError as exc:
        raise _fail(str(exc), 2) from exc
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "changeset.json").write_text(cs.model_dump_json(indent=2) + "\n", encoding="utf-8")
        for a in cs.artifacts:
            target = (out / "changeset" / a.path).resolve()
            if not target.is_relative_to(out.resolve()):
                raise _fail(f"refusing to write outside {out}: {a.path}", 1)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(a.content, encoding="utf-8")
    if as_json:
        typer.echo(canonical_json({"totals": cs.totals(), "targets": cs.model_dump(mode="json")["targets"]}))
        return
    typer.echo(f"{cs.platform}: {'no changes' if cs.is_empty else cs.totals()}")
    for target, ch in cs.targets.items():
        typer.echo(
            f"  {target}: +{len(ch.add)} -{len(ch.remove)} expired-{len(ch.expired_removals)} "
            f"={len(ch.unchanged)} kept-unmanaged {len(ch.retained_unmanaged)}"
        )
    for w in cs.warnings:
        typer.echo(f"  warning: {w}")


@adapters_app.command("rollback-plan")
def rollback_cmd(
    platform: str = typer.Option(..., "--platform", "-p"),
    current: Path = typer.Option(..., "--current", help="Current state captured BEFORE the change (JSON)."),
    proposal_path: Path = typer.Option(..., "--proposal", help="proposal.json from `adapters build`."),
    out: Path = typer.Option(..., "--out", "-o", help="Directory for rollback.json and rollback files."),
    config: Path | None = typer.Option(None, "--config"),
) -> None:
    """Write the inverse of a proposal's change set, from a pre-change snapshot. Read-only."""
    from haidr_tix.adapters.base import AdapterError

    proposal, adapter = _proposal_and_adapter(platform, proposal_path, config)
    try:
        state = adapter.load_current_state(current)
        plan = adapter.plan_rollback(adapter.diff(proposal, state), state)
    except AdapterError as exc:
        raise _fail(str(exc), 2) from exc
    out.mkdir(parents=True, exist_ok=True)
    (out / "rollback.json").write_text(plan.model_dump_json(indent=2) + "\n", encoding="utf-8")
    for a in plan.artifacts:
        target = (out / "rollback" / a.path).resolve()
        if not target.is_relative_to(out.resolve()):
            raise _fail(f"refusing to write outside {out}: {a.path}", 1)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(a.content, encoding="utf-8")
    typer.echo(
        f"Rollback plan written to {out / 'rollback.json'} ({plan.inverse.totals()}). Nothing applied."
    )


@assess_app.command("azure-firewall")
def assess_azure_firewall(
    policy: Path = typer.Option(
        ..., "--policy", help="Exported firewall policy JSON (ARM or az CLI output)."
    ),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write the Markdown report to this file."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Assess threat-intel, IDPS, DNS proxy and TLS settings of an exported Azure Firewall policy."""
    from haidr_tix.adapters.azure_firewall import assess_firewall_policy
    from haidr_tix.adapters.base import AdapterError

    try:
        report = assess_firewall_policy(_read_json(policy, "policy"))
    except AdapterError as exc:
        raise _fail(str(exc), 2) from exc
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.to_markdown(), encoding="utf-8")
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(report.to_markdown())


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.add_typer(adapters_app, name="adapters")
