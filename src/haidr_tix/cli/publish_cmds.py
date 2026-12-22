"""CLI commands: validate, export, publish (+ reconcile), keys, verify-release.

Exit codes: 0 success, 1 failure, 2 usage/configuration error, 75 single-writer
lock held (another job is running; retry later).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import typer

FORMAT_CHOICES = ("stix", "csv", "json", "all")
MAX_BUNDLE_BYTES = 512 * 1024 * 1024
PASSPHRASE_ENV = "HAIDR_TIX_SIGNING_KEY_PASSPHRASE"  # noqa: S105 - variable name, not a secret


def _fail(msg: str, code: int = 1) -> typer.Exit:
    typer.secho(msg, err=True, fg=typer.colors.RED)
    return typer.Exit(code)


@dataclass
class _Ctx:
    settings: Any
    session: Any
    policy: Any
    sources: dict[str, Any]
    definitions: dict[str, Any]


@contextmanager
def _registry(*, write: bool) -> Iterator[_Ctx]:
    """Open the registry (and the single-writer lock when ``write``)."""
    from haidr_tix.config.loader import ConfigError, load_yaml
    from haidr_tix.config.settings import get_settings
    from haidr_tix.governance.collections import load_collections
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
    sources = {s.id: s for s in sources_file.sources}
    engine = engine_from_settings(settings)
    factory = make_session_factory(engine)
    session = factory()
    try:
        if write:
            try:
                with writer_lock(engine, settings.lock_file):
                    yield _Ctx(settings, session, policy, sources, definitions)
                    session.commit()
            except LockHeld as exc:
                raise _fail(f"skipped: {exc}", EXIT_LOCK_HELD) from exc
        else:
            yield _Ctx(settings, session, policy, sources, definitions)
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()
        engine.dispose()


def _load_signer(settings: Any, *, required: bool) -> Any:
    from haidr_tix.publishing.signing import Signer, SigningError

    path: Path = settings.resolved_signing_key_file
    if not path.exists():
        if required:
            raise _fail(f"signing key {path} not found; run 'haidr-tix keys generate' or pass --no-sign", 2)
        return None
    passphrase = os.environ.get(PASSPHRASE_ENV)
    try:
        return Signer.from_pem_file(path, passphrase.encode() if passphrase else None)
    except SigningError as exc:
        raise _fail(str(exc), 2) from exc


def _formats(values: list[str]) -> list[str]:
    chosen = set(values or ["all"])
    bad = chosen - set(FORMAT_CHOICES)
    if bad:
        raise _fail(
            f"unknown format(s): {', '.join(sorted(bad))}; choose from {', '.join(FORMAT_CHOICES)}", 2
        )
    return ["stix", "csv", "json"] if "all" in chosen else sorted(chosen)


def _is_local(url: str) -> bool:
    from haidr_tix.taxii.transport import _is_local as is_local

    return is_local(urlsplit(url).hostname or "")


# --------------------------------------------------------------------- commands
def validate(
    bundle: Path | None = typer.Option(None, "--bundle", help="Validate a STIX bundle file."),
    collection: str | None = typer.Option(None, "--collection", help="Build and validate a collection."),
    public: bool = typer.Option(False, "--public", help="Apply public-collection rules to --bundle."),
    strict: bool = typer.Option(False, "--strict", help="Treat stix2-validator warnings as errors."),
    as_json: bool = typer.Option(False, "--json", help="Print the report as JSON."),
) -> None:
    """Validate a STIX 2.1 bundle (file or freshly built collection)."""
    from haidr_tix.publishing.stix import PublicationIntegrityError, build_bundle_report, collect_collection
    from haidr_tix.publishing.validation import validate_stix_bundle

    if (bundle is None) == (collection is None):
        raise _fail("give exactly one of --bundle or --collection", 2)
    warnings: list[str] = []
    if bundle is not None:
        if not bundle.is_file() or bundle.stat().st_size > MAX_BUNDLE_BYTES:
            raise _fail(f"{bundle}: not a file or larger than {MAX_BUNDLE_BYTES} bytes", 2)
        try:
            data = json.loads(bundle.read_bytes())
        except ValueError as exc:
            raise _fail(f"{bundle}: not JSON: {exc}") from exc
        report = validate_stix_bundle(data, public=public, strict=strict)
    else:
        assert collection is not None
        with _registry(write=False) as ctx:
            try:
                definition, records, objects = collect_collection(ctx, collection)
                built = build_bundle_report(records, objects, collection=definition)
            except (KeyError, PublicationIntegrityError) as exc:
                raise _fail(str(exc)) from exc
            warnings = built.warnings
            is_public = str(getattr(definition, "visibility", "public")) == "public"
            report = validate_stix_bundle(built.bundle, public=is_public, strict=strict)
    if as_json:
        typer.echo(json.dumps({**report.model_dump(), "build_warnings": warnings}, indent=2))
    else:
        typer.echo(report.summary())
        for e in report.errors:
            typer.echo(f"  error: {e}")
        for w in [*warnings, *report.warnings][:50]:
            typer.echo(f"  warning: {w}")
    if not report.ok:
        raise typer.Exit(1)


def export(
    fmt: list[str] = typer.Option(["all"], "--format", "-f", help="stix, csv, json or all (repeatable)."),
    collection: list[str] = typer.Option([], "--collection", "-c", help="Collection to export (repeatable)."),
    all_collections: bool = typer.Option(False, "--all", help="Export every configured collection."),
    out: Path | None = typer.Option(
        None, "--out", help="Release root directory (default: <data_dir>/exports)."
    ),
    no_sign: bool = typer.Option(
        False, "--no-sign", help="Do not sign the manifest (not allowed in production)."
    ),
    platforms: bool = typer.Option(False, "--platforms", help="Also build platform review packages."),
    actor: str = typer.Option("cli", "--actor", help="Recorded in the audit log."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Write a versioned, checksummed (and signed) release of one or more collections."""
    from haidr_tix.publishing.exports import ExportError, export_release
    from haidr_tix.publishing.stix import PublicationIntegrityError

    formats = _formats(fmt)
    if not collection and not all_collections:
        raise _fail("choose --collection NAME (repeatable) or --all", 2)
    with _registry(write=True) as ctx:
        if no_sign and ctx.settings.environment == "production":
            raise _fail("--no-sign is not allowed in production", 2)
        signer = (
            None if no_sign else _load_signer(ctx.settings, required=ctx.settings.environment == "production")
        )
        if signer is None and not no_sign:
            typer.secho(
                "warning: no signing key found; release will be unsigned", err=True, fg=typer.colors.YELLOW
            )
        try:
            result = export_release(
                ctx.session,
                ctx.settings,
                None if all_collections else collection,
                policy=ctx.policy,
                sources=ctx.sources,
                definitions=ctx.definitions,
                formats=formats,
                signer=signer,
                platforms=platforms,
                actor=actor,
                out_root=out,
            )
        except (ExportError, PublicationIntegrityError) as exc:
            raise _fail(f"export refused: {exc}") from exc
    payload = {
        "release_id": result.release_id,
        "path": str(result.path),
        "manifest_sha256": result.manifest_sha256,
        "signed": result.signed,
        "key_id": result.key_id,
        "collections": result.collections,
        "warnings": result.warnings,
    }
    if as_json:
        typer.echo(json.dumps(payload, indent=2))
        return
    typer.echo(f"release {result.release_id} written to {result.path}")
    signed = f"signed {result.key_id}" if result.signed else "UNSIGNED"
    typer.echo(f"manifest sha256 {result.manifest_sha256} ({signed})")
    for name, meta in result.collections.items():
        counts = f"{meta['indicators']} indicators ({meta['revoked']} revoked), {meta['objects']} objects"
        typer.echo(f"  {name}: {counts}")
    for w in result.warnings[:50]:
        typer.echo(f"  warning: {w}")


def _publish_args_check(ctx: _Ctx, collection: str) -> Any:
    if collection not in ctx.definitions:
        raise _fail(f"unknown collection {collection!r}; known: {', '.join(sorted(ctx.definitions))}", 2)
    return ctx.definitions[collection]


def _print_outcome(outcome: Any, as_json: bool) -> None:
    r = outcome.result
    data = {
        "collection": outcome.collection,
        "collection_id": outcome.collection_id,
        "publication_id": outcome.publication_id,
        "outcome": r.outcome,
        "total": r.total,
        "skipped_already_published": r.skipped,
        "attempted": r.attempted,
        "published": r.published,
        "failed": r.failed,
        "pending": r.pending,
        "chunks": r.chunks,
        "errors": r.errors[:20],
        "warnings": outcome.warnings[:20],
    }
    if as_json:
        typer.echo(json.dumps(data, indent=2))
        return
    typer.echo(
        f"{outcome.collection} -> {outcome.collection_id}: {r.outcome} "
        f"(total {r.total}, already published {r.skipped}, sent {r.attempted}, ok {r.published}, "
        f"failed {r.failed}, pending {r.pending}, chunks {r.chunks})"
    )
    for e in r.errors[:20]:
        typer.echo(f"  error: {e}")


publish_app = typer.Typer(
    help="Publish a collection to the configured TAXII 2.1 server (staging by default).",
    invoke_without_command=True,
    no_args_is_help=False,
)


@publish_app.callback()
def publish(
    typer_ctx: typer.Context,
    collection: str | None = typer.Option(None, "--collection", "-c", help="Logical collection name."),
    target: str = typer.Option("staging", "--target", help="Target label recorded in checkpoints."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Build, validate and plan; send nothing."),
    collection_id: str | None = typer.Option(None, "--collection-id", help="TAXII collection UUID override."),
    yes: bool = typer.Option(False, "--yes", help="Do not ask before publishing to a non-local server."),
    actor: str = typer.Option("cli", "--actor"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Publish a collection (idempotent; already-confirmed object versions are skipped)."""
    if typer_ctx.invoked_subcommand is not None:
        return
    from haidr_tix.publishing.stix import PublicationIntegrityError
    from haidr_tix.taxii.transport import TaxiiConfigError, TaxiiError, transport_from_settings
    from haidr_tix.taxii.workflow import PublicationRefused, publish_collection

    if not collection:
        raise _fail("--collection is required", 2)
    # A dry run records a Publication row and an audit entry, so it also takes the writer lock.
    with _registry(write=True) as ctx:
        definition = _publish_args_check(ctx, collection)
        try:
            transport = transport_from_settings(ctx.settings)
        except TaxiiConfigError as exc:
            if not dry_run:
                raise _fail(f"TAXII configuration: {exc}", 2) from exc
            transport = None
        if not dry_run and not yes and not _is_local(transport.api_root_url):  # type: ignore[union-attr]
            typer.confirm(
                f"Publish {collection} to {transport.api_root_url} (non-local server)?",  # type: ignore[union-attr]
                abort=True,
            )
        try:
            outcome = publish_collection(
                ctx.session,
                name=collection,
                definition=definition,
                policy=ctx.policy,
                sources=ctx.sources,
                transport=transport,  # type: ignore[arg-type]
                target=target,
                dry_run=dry_run,
                collection_id=collection_id,
                actor=actor,
            )
        except (PublicationRefused, PublicationIntegrityError) as exc:
            raise _fail(f"publication refused: {exc}") from exc
        except TaxiiError as exc:
            raise _fail(f"TAXII error: {exc}") from exc
    _print_outcome(outcome, as_json)
    if outcome.result.outcome in ("failed", "partial", "pending"):
        raise typer.Exit(1)


@publish_app.command("reconcile")
def publish_reconcile(
    collection: str = typer.Option(..., "--collection", "-c"),
    target: str = typer.Option("staging", "--target"),
    collection_id: str | None = typer.Option(None, "--collection-id"),
    actor: str = typer.Option("cli", "--actor"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Settle pending TAXII statuses and re-publish failed or missing object versions."""
    from haidr_tix.taxii.transport import TaxiiConfigError, TaxiiError, transport_from_settings
    from haidr_tix.taxii.workflow import PublicationRefused, reconcile_collection

    with _registry(write=True) as ctx:
        definition = _publish_args_check(ctx, collection)
        try:
            transport = transport_from_settings(ctx.settings)
            settled, outcome = reconcile_collection(
                ctx.session,
                name=collection,
                definition=definition,
                policy=ctx.policy,
                sources=ctx.sources,
                transport=transport,
                target=target,
                collection_id=collection_id,
                actor=actor,
            )
        except TaxiiConfigError as exc:
            raise _fail(f"TAXII configuration: {exc}", 2) from exc
        except (TaxiiError, PublicationRefused) as exc:
            raise _fail(f"reconciliation failed: {exc}") from exc
    typer.echo(f"settled {settled}")
    _print_outcome(outcome, as_json)
    if outcome.result.outcome in ("failed", "partial", "pending"):
        raise typer.Exit(1)


keys_app = typer.Typer(help="Manage the Ed25519 release-signing key (kept outside the repository).")


@keys_app.command("generate")
def keys_generate(force: bool = typer.Option(False, "--force", help="Replace an existing key.")) -> None:
    """Generate a signing key pair under <data_dir>/keys (private key mode 0600)."""
    from haidr_tix.config.settings import get_settings
    from haidr_tix.publishing.signing import SigningError, generate_keypair

    settings = get_settings()
    passphrase = os.environ.get(PASSPHRASE_ENV)
    try:
        key_id = generate_keypair(
            settings.resolved_signing_key_file,
            settings.resolved_signing_public_key_file,
            force=force,
            passphrase=passphrase.encode() if passphrase else None,
        )
    except SigningError as exc:
        raise _fail(str(exc), 2) from exc
    typer.echo(f"generated {key_id}")
    typer.echo(f"  private key: {settings.resolved_signing_key_file} (keep secret; never commit)")
    typer.echo(f"  public key:  {settings.resolved_signing_public_key_file} (publish for verification)")


@keys_app.command("show")
def keys_show() -> None:
    """Print the public key and key id."""
    from haidr_tix.config.settings import get_settings
    from haidr_tix.publishing.signing import SigningError, key_id_for, load_public_key

    settings = get_settings()
    path = settings.resolved_signing_public_key_file
    if not path.is_file():
        raise _fail(f"{path} not found; run 'haidr-tix keys generate'", 2)
    pem = path.read_bytes()
    try:
        typer.echo(key_id_for(load_public_key(pem)))
    except SigningError as exc:
        raise _fail(str(exc), 2) from exc
    typer.echo(pem.decode().strip())


def verify_release_cmd(
    release_dir: Path = typer.Argument(..., help="Release directory to verify."),
    public_key: Path | None = typer.Option(None, "--public-key", help="Ed25519 public key (PEM)."),
    require_signature: bool = typer.Option(False, "--require-signature"),
) -> None:
    """Verify a release directory: SHA256SUMS, manifest hashes and signature."""
    from haidr_tix.publishing.manifest import verify_release

    if not release_dir.is_dir():
        raise _fail(f"{release_dir} is not a directory", 2)
    pem = public_key.read_bytes() if public_key else None
    result = verify_release(release_dir, pem, require_signature=require_signature)
    state = "OK" if result.ok else "FAILED"
    sig = (
        f"signed by {result.key_id}"
        if result.key_id
        else ("signed (not verified)" if result.signed else "unsigned")
    )
    typer.echo(f"{state}: {result.files_checked} files checked; {sig}")
    for e in result.errors:
        typer.echo(f"  error: {e}")
    if not result.ok:
        raise typer.Exit(1)


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.command("validate")(validate)
    app.command("export")(export)
    app.add_typer(publish_app, name="publish")
    app.add_typer(keys_app, name="keys")
    app.command("verify-release")(verify_release_cmd)
