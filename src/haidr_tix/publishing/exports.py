"""Versioned, reproducible release exports (Phase 5).

``write_release`` is a pure function of its inputs (apart from the manifest
timestamp and release id): it renders STIX/CSV/JSON files for each collection,
the manifest, the signature and ``SHA256SUMS`` into a temporary directory and
atomically renames it into place. Releases are immutable: an existing release
directory is never overwritten.

``export_release`` is the registry-aware wrapper used by the CLI: it selects
records through the governance layer, refuses to write invalid bundles, records
one ``Publication`` row per collection (target ``file``) and an audit entry.
"""

from __future__ import annotations

import csv
import io
import os
import re
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from haidr_tix.domain import ExportRecord
from haidr_tix.publishing.manifest import MANIFEST_NAME, SIGNATURE_NAME, build_manifest, write_sha256sums
from haidr_tix.publishing.serialization import canonical_dumps, pretty_dumps, sha256_hex, stix_timestamp
from haidr_tix.publishing.signing import Signer, signature_document
from haidr_tix.publishing.stix import build_bundle_report
from haidr_tix.publishing.validation import validate_stix_bundle

FORMATS = ("stix", "csv", "json")
GENERIC_JSON_SCHEMA = "haidr-tix/export-v1"
_RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_COLLECTION_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,119}$")
_CSV_RISKY = ("=", "+", "-", "@", "\t", "\r")

CSV_COLUMNS = (
    "stix_id",
    "observable_type",
    "value",
    "pattern",
    "name",
    "confidence",
    "tier",
    "severity",
    "tlp",
    "revoked",
    "status",
    "valid_from",
    "valid_until",
    "first_seen",
    "last_seen",
    "modified",
    "frameworks",
    "labels",
    "attack_techniques",
    "flags",
    "sources",
)


class ExportError(RuntimeError):
    """The export cannot be produced; nothing was written."""


@dataclass
class CollectionExport:
    name: str
    records: Sequence[ExportRecord]
    objects: Sequence[Mapping[str, Any]] = ()
    visibility: str = "public"
    definition: Any = None


@dataclass
class ReleaseResult:
    release_id: str
    path: Path
    manifest_sha256: str
    signed: bool
    key_id: str | None
    collections: dict[str, dict[str, Any]]
    files: list[str]
    warnings: list[str] = field(default_factory=list)


# --------------------------------------------------------------------- renderers
def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection (OWASP CSV injection guidance)."""
    return "'" + value if value.startswith(_CSV_RISKY) else value


def _iso(dt: datetime | None) -> str:
    return stix_timestamp(dt) if dt else ""


def render_csv(records: Sequence[ExportRecord]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for r in sorted(records, key=lambda x: x.stix_id):
        row = [
            r.stix_id,
            r.observable_type.value,
            r.value,
            r.pattern,
            r.name,
            str(r.confidence),
            r.tier.value,
            r.severity.value if r.severity else "",
            r.tlp.value,
            "true" if r.revoked else "false",
            r.status.value,
            _iso(r.valid_from),
            _iso(r.valid_until),
            _iso(r.first_seen),
            _iso(r.last_seen),
            _iso(r.modified),
            ";".join(sorted(r.frameworks)),
            ";".join(sorted(r.labels)),
            ";".join(sorted(r.attack_techniques)),
            ";".join(sorted(r.flags)),
            ";".join(sorted(r.sources)),
        ]
        writer.writerow([_csv_safe(c) for c in row])
    return buf.getvalue().encode("utf-8")


def render_generic_json(name: str, records: Sequence[ExportRecord], bundle_id: str) -> bytes:
    payload = {
        "schema": GENERIC_JSON_SCHEMA,
        "collection": name,
        "stix_bundle_id": bundle_id,
        "indicators": [r.model_dump(mode="json") for r in sorted(records, key=lambda x: x.stix_id)],
    }
    return pretty_dumps(payload)


def _platform_packages(records: Sequence[ExportRecord], out_dir: Path, collection: str) -> list[str]:
    """Optional hook into the platform adapters (owned by the adapters package)."""
    try:
        from haidr_tix import adapters
    except ImportError:  # pragma: no cover - package always present
        return ["platform packages: adapters package unavailable"]
    builder = getattr(adapters, "build_platform_packages", None)
    if builder is None:
        return ["platform packages: no build_platform_packages() hook available; skipped"]
    builder(records, out_dir, collection=collection)
    return []


# --------------------------------------------------------------------- release
def _release_id(now: datetime, digest: str) -> str:
    return f"{now.astimezone(UTC):%Y%m%dT%H%M%SZ}-{digest[:12]}"


def write_release(
    exports: Sequence[CollectionExport],
    *,
    out_root: Path,
    formats: Sequence[str] = FORMATS,
    signer: Signer | None = None,
    release_id: str | None = None,
    now: datetime | None = None,
    platforms: bool = False,
    registry_info: dict[str, Any] | None = None,
    strict: bool = False,
) -> ReleaseResult:
    """Render, validate, sign and atomically publish a release directory."""
    if not exports:
        raise ExportError("nothing to export: no collections selected")
    unknown = sorted(set(formats) - set(FORMATS))
    if unknown:
        raise ExportError(f"unknown export format(s): {', '.join(unknown)}")
    now = now or datetime.now(UTC)

    rendered: list[tuple[CollectionExport, dict[str, Any], list[str]]] = []
    warnings: list[str] = []
    for exp in exports:
        if not _COLLECTION_NAME.match(exp.name):
            raise ExportError(f"invalid collection name {exp.name!r}")
        result = build_bundle_report(exp.records, exp.objects, collection=exp.definition or exp.name)
        report = validate_stix_bundle(result.bundle, public=exp.visibility == "public", strict=strict)
        if not report.ok:
            raise ExportError(
                f"collection {exp.name}: bundle failed validation: {'; '.join(report.errors[:5])}"
            )
        warnings.extend(f"{exp.name}: {w}" for w in result.warnings)
        rendered.append((exp, result.bundle, result.skipped))

    digest = sha256_hex(canonical_dumps([b["id"] for _, b, _ in rendered]))
    release_id = release_id or _release_id(now, digest)
    if not _RELEASE_ID.match(release_id):
        raise ExportError(f"invalid release id {release_id!r}")
    out_root.mkdir(parents=True, exist_ok=True)
    final = out_root / release_id
    if final.exists():
        raise ExportError(f"release {release_id} already exists; releases are immutable")

    tmp = Path(tempfile.mkdtemp(prefix=f".tmp-{release_id}-", dir=out_root))
    try:
        collections_meta: dict[str, dict[str, Any]] = {}
        attributions: set[str] = set()
        sources: set[str] = set()
        notes: list[str] = []
        for exp, bundle, skipped in rendered:
            files: list[str] = []
            if "stix" in formats:
                (tmp / "stix").mkdir(exist_ok=True)
                (tmp / "stix" / f"{exp.name}.json").write_bytes(pretty_dumps(bundle))
                files.append(f"stix/{exp.name}.json")
            if "csv" in formats:
                (tmp / "csv").mkdir(exist_ok=True)
                (tmp / "csv" / f"{exp.name}.csv").write_bytes(render_csv(exp.records))
                files.append(f"csv/{exp.name}.csv")
            if "json" in formats:
                (tmp / "json").mkdir(exist_ok=True)
                (tmp / "json" / f"{exp.name}.json").write_bytes(
                    render_generic_json(exp.name, exp.records, bundle["id"])
                )
                files.append(f"json/{exp.name}.json")
            if platforms:
                notes.extend(_platform_packages(exp.records, tmp / "platforms" / exp.name, exp.name))
            for r in exp.records:
                attributions.update(a.strip() for a in r.attributions if a.strip())
                sources.update(r.sources)
            collections_meta[exp.name] = {
                "visibility": exp.visibility,
                "stix_bundle_id": bundle["id"],
                "indicators": sum(1 for o in bundle["objects"] if o["type"] == "indicator"),
                "revoked": sum(1 for o in bundle["objects"] if o["type"] == "indicator" and o.get("revoked")),
                "objects": len(bundle["objects"]),
                "skipped": len(skipped),
                "files": files,
            }

        signing_meta = {"algorithm": "ed25519", "key_id": signer.key_id} if signer else None
        manifest = build_manifest(
            tmp,
            release_id=release_id,
            created=stix_timestamp(now),
            collections=collections_meta,
            attributions=sorted(attributions),
            sources=sorted(sources),
            registry_info=registry_info,
            signing=signing_meta,
            notes=notes,
        )
        (tmp / MANIFEST_NAME).write_bytes(manifest)
        if signer:
            (tmp / SIGNATURE_NAME).write_bytes(signature_document(manifest, signer))
        write_sha256sums(tmp)
        for path in tmp.rglob("*"):
            os.chmod(path, 0o755 if path.is_dir() else 0o644)
        os.chmod(tmp, 0o755)  # noqa: S103 - release directories are meant to be world-readable
        os.rename(tmp, final)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise

    files = sorted(p.relative_to(final).as_posix() for p in final.rglob("*") if p.is_file())
    return ReleaseResult(
        release_id=release_id,
        path=final,
        manifest_sha256=sha256_hex((final / MANIFEST_NAME).read_bytes()),
        signed=signer is not None,
        key_id=signer.key_id if signer else None,
        collections=collections_meta,
        files=files,
        warnings=warnings + notes,
    )


# --------------------------------------------------------------------- registry-aware wrapper
def export_release(
    session: Any,
    settings: Any,
    collection_names: Sequence[str] | None,
    *,
    policy: Any,
    sources: Mapping[str, Any],
    definitions: Mapping[str, Any],
    formats: Sequence[str] = FORMATS,
    signer: Signer | None = None,
    platforms: bool = False,
    actor: str = "system",
    out_root: Path | None = None,
) -> ReleaseResult:
    """Select governed content for each collection, write a release and record it."""
    from sqlalchemy import func, select

    from haidr_tix.governance import audit
    from haidr_tix.governance.eligibility import select_export_records, select_stix_objects
    from haidr_tix.monitoring.metrics import PUBLICATION_TOTAL
    from haidr_tix.registry.models import Indicator, Publication

    names = list(collection_names or sorted(definitions))
    missing = [n for n in names if n not in definitions]
    if missing:
        raise ExportError(f"unknown collection(s): {', '.join(missing)}")

    exports: list[CollectionExport] = []
    for name in names:
        definition = definitions[name]
        records = list(select_export_records(session, definition, policy=policy, sources=sources))
        objects: list[dict[str, Any]] = []
        if getattr(definition, "content", "indicators") in ("objects", "mixed"):
            objects = list(select_stix_objects(session, definition, policy=policy, sources=sources))
        exports.append(
            CollectionExport(
                name=name,
                records=records,
                objects=objects,
                visibility=str(getattr(definition, "visibility", "public")),
                definition=definition,
            )
        )

    total = session.execute(select(func.count()).select_from(Indicator)).scalar_one()
    registry_info = {"indicators_total": int(total), "database": session.get_bind().dialect.name}
    started = datetime.now(UTC)
    result = write_release(
        exports,
        out_root=out_root or settings.exports_dir,
        formats=formats,
        signer=signer,
        platforms=platforms,
        registry_info=registry_info,
    )
    for name, meta in result.collections.items():
        session.add(
            Publication(
                release_id=result.release_id,
                collection=name,
                target="file",
                status="success",
                dry_run=False,
                object_count=meta["objects"],
                published_count=meta["objects"],
                failed_count=0,
                manifest_sha256=result.manifest_sha256,
                actor=actor,
                started_at=started,
                finished_at=datetime.now(UTC),
                details={"path": str(result.path), "files": meta["files"], "signed": result.signed},
            )
        )
        PUBLICATION_TOTAL.labels(target="file", collection=name, outcome="success").inc()
    audit.append(
        session,
        actor=actor,
        action="export.release",
        entity_type="release",
        entity_id=result.release_id,
        details={
            "collections": {k: v["objects"] for k, v in result.collections.items()},
            "manifest_sha256": result.manifest_sha256,
            "signed": result.signed,
            "key_id": result.key_id,
        },
    )
    session.flush()
    return result
