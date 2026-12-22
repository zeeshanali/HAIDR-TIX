"""Generic export package: JSON, CSV and plain-text lists for any consumer.

``indicators.json`` round-trips through :func:`haidr_tix.adapters.base.load_records`.
``indicators.csv`` is for people and spreadsheets (formula-guarded). The plain lists
under ``lists/`` hold only values that pass the enforcement gate (tier high,
confidence >= 80, no enforcement-blocking flag), so they are safe inputs for
firewall external lists after review. Everything else stays context-only.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from pydantic import Field

from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    canonical_json,
    csv_text,
    enforcement_eligible,
    isoformat_z,
    register,
)
from haidr_tix.domain import ExportRecord, ObservableType

CSV_HEADER = (
    "stix_id",
    "observable_type",
    "value",
    "confidence",
    "tier",
    "severity",
    "tlp",
    "flags",
    "frameworks",
    "attack_techniques",
    "labels",
    "valid_from",
    "valid_until",
    "expires_at",
    "sources",
)
LIST_FILES = {
    ObservableType.IPV4: "lists/ipv4.txt",
    ObservableType.IPV6: "lists/ipv6.txt",
    ObservableType.DOMAIN: "lists/domains.txt",
}


class GenericConfig(AdapterConfig):
    list_min_confidence: int = Field(default=80, ge=80, le=100, description="Floor for the plain lists")


@register
class GenericAdapter(PlatformAdapter):
    name: ClassVar[str] = "generic"
    title: ClassVar[str] = "Generic files (JSON, CSV, text lists)"
    mode: ClassVar[AdapterMode] = "export"
    supported_types = frozenset(ObservableType)
    docs_path: ClassVar[str] = "docs/integrations/generic.md"
    config_model = GenericConfig
    config: GenericConfig

    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        entries = [self.make_entry(r) for r in selected]
        expiry = {e.stix_id: e.expires_at for e in entries}
        doc = {
            "format": "haidr-tix.export-records",
            "version": 1,
            "generated_at": isoformat_z(self.now),
            "records": [r.model_dump(mode="json") for r in selected],
        }
        rows = [
            (
                r.stix_id,
                r.observable_type.value,
                r.value,
                r.confidence,
                r.tier.value,
                r.severity.value if r.severity else "",
                r.tlp.value,
                ";".join(r.flags),
                ";".join(r.frameworks),
                ";".join(r.attack_techniques),
                ";".join(r.labels),
                isoformat_z(r.valid_from),
                isoformat_z(r.valid_until) if r.valid_until else "",
                isoformat_z(expiry[r.stix_id]),
                ";".join(r.sources),
            )
            for r in selected
        ]
        lists: dict[str, list[str]] = {path: [] for path in LIST_FILES.values()}
        for r in selected:
            path = LIST_FILES.get(r.observable_type)
            if path and enforcement_eligible(r, self.config.list_min_confidence):
                lists[path].append(r.value.lower() if r.observable_type is ObservableType.DOMAIN else r.value)
        artifacts = [
            Artifact(
                path="indicators.json",
                content=canonical_json(doc),
                media_type="application/json",
                description="Export records (round-trips with load_records)",
            ),
            Artifact(
                path="indicators.csv",
                content=csv_text(CSV_HEADER, rows),
                media_type="text/csv",
                description="All selected records, formula-guarded for spreadsheets",
            ),
            *[
                Artifact(
                    path=path,
                    content="".join(f"{v}\n" for v in sorted(set(values))),
                    description="One value per line; enforcement-eligible records only",
                )
                for path, values in lists.items()
            ],
            Artifact(
                path="CONSUME.md",
                content=self._consume_md(selected),
                media_type="text/markdown",
                description="How to consume this package and the live feeds",
            ),
        ]
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            limits={"list_counts": {p: len(set(v)) for p, v in lists.items()}},
        )

    def _consume_md(self, selected: Sequence[ExportRecord]) -> str:
        attributions = sorted({a for r in selected for a in r.attributions})
        lines = [
            "# Consuming this HAIDR-TIX package",
            "",
            "HAIDR-TIX (https://tix.haidr.net) is part of the HAIDR ecosystem (https://haidr.net).",
            "",
            "| File | Contents |",
            "|---|---|",
            "| `indicators.json` | Every selected record with full provenance (machine-readable). |",
            "| `indicators.csv` | The same records for spreadsheets. Cells that would start a formula are "
            "prefixed with `'`. |",
            "| `lists/ipv4.txt`, `lists/ipv6.txt`, `lists/domains.txt` | Values that pass the enforcement "
            "gate "
            f"(tier high, confidence >= {self.config.list_min_confidence}, no enforcement-blocking flag). |",
            "",
            "## Before you use the lists for blocking",
            "",
            "1. Review `REVIEW.md` and the `expires_at` column. Rebuild the lists at least daily so expired "
            "and revoked values drop out.",
            "2. Use them for alerting first. Move to blocking only after a review period with no false "
            "positives.",
            "3. Keep your own allowlist (partners, CDNs, monitoring) ahead of these lists.",
            "",
            "## Live alternatives to file exports",
            "",
            "- **STIX 2.1 / TAXII 2.1**: point a TAXII client at your deployment's `/taxii2/` API root "
            "(see QUICKSTART.md). A public HAIDR feed at `https://taxii.haidr.net/taxii2/` is *proposed* and "
            "not live.",
            "- **REST**: `GET /api/v1/public/indicators` (approved, public-scope, licence-cleared "
            "intelligence only), or `GET /api/v1/indicators` with an API key on your own deployment.",
            "",
            "## Attribution",
            "",
        ]
        lines += [f"- {a}" for a in attributions] or [
            "- No attribution notices are required for this package."
        ]
        return "\n".join(lines) + "\n"

    def deployment_steps(self) -> list[str]:
        return [
            "Review REVIEW.md, indicators.csv and the lists.",
            "Publish the files to your internal distribution point (web server, file share, SIEM lookup).",
            "Schedule a rebuild at least daily so expired and revoked records drop out.",
        ]

    def rollback_steps(self) -> list[str]:
        return ["Replace the published files with the previous package (see rollback.json for the snapshot)."]
