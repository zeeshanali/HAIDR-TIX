"""OpenCTI package: a TAXII ingestion configuration plus a STIX 2.1 bundle.

The usual integration is OpenCTI pulling the HAIDR-TIX TAXII collection
(``opencti-taxii-ingestion.json``). The configuration is created paused and holds
placeholders only. Keep the API key in OpenCTI, never in a file. ``bundle.json``
is for a one-off manual import. It is built by the same publishing code that serves
TAXII, so the objects are identical.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, ClassVar, Literal

from pydantic import Field

from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    canonical_json,
    isoformat_z,
    register,
)
from haidr_tix.domain import ExportRecord, ObservableType


class OpenCtiConfig(AdapterConfig):
    taxii_api_root: str = Field(default="https://<YOUR_TAXII_HOST>/taxii2/<API_ROOT>/", max_length=300)
    collection_id: str = Field(default="<COLLECTION_ID>", max_length=100)
    authentication_type: Literal["none", "basic", "bearer", "certificate"] = "bearer"
    feed_name: str = Field(default="HAIDR-TIX", min_length=2, max_length=80)


@register
class OpenCtiAdapter(PlatformAdapter):
    name: ClassVar[str] = "opencti"
    title: ClassVar[str] = "OpenCTI"
    mode: ClassVar[AdapterMode] = "export"
    supported_types = frozenset(ObservableType)
    docs_path: ClassVar[str] = "docs/integrations/opencti.md"
    config_model = OpenCtiConfig
    config: OpenCtiConfig

    @classmethod
    def _check_config(cls, cfg: Any) -> list[str]:
        problems = []
        if not (
            cfg.taxii_api_root.startswith("https://") or cfg.taxii_api_root.startswith("http://localhost")
        ):
            problems.append("taxii_api_root must use https:// (http://localhost only for testing)")
        return problems

    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        from haidr_tix.publishing.stix import build_bundle_report

        cfg = self.config
        entries = [self.make_entry(r) for r in selected]
        report = build_bundle_report(list(selected), collection=f"private-opencti-{cfg.feed_name.lower()}")
        ingestion = {
            "name": cfg.feed_name,
            "description": "HAIDR-TIX curated indicators (https://tix.haidr.net). Review before enabling.",
            "uri": cfg.taxii_api_root,
            "version": "v21",
            "collection": cfg.collection_id,
            "authentication_type": cfg.authentication_type,
            "authentication_value": "<SET_IN_OPENCTI_NEVER_IN_GIT>",
            "added_after_start": isoformat_z(self.now),
            "ingestion_running": False,
            "user_id": "<OPENCTI_INGESTION_USER_ID>",
        }
        mutation = (
            "# Run in the OpenCTI GraphQL playground as an administrator. Replace every <PLACEHOLDER> "
            "first.\n"
            "mutation AddHaidrTixFeed($input: IngestionTaxiiAddInput!) {\n"
            "  ingestionTaxiiAdd(input: $input) { id name ingestion_running }\n"
            "}\n"
            "# variables:\n"
            "# " + json.dumps({"input": ingestion}, sort_keys=True) + "\n"
        )
        artifacts = [
            Artifact(
                path="opencti-taxii-ingestion.json",
                content=canonical_json(ingestion),
                media_type="application/json",
                description="TAXII feed settings (created paused)",
            ),
            Artifact(
                path="opencti-taxii-ingestion.graphql",
                content=mutation,
                description="GraphQL mutation equivalent of the settings",
            ),
            Artifact(
                path="bundle.json",
                content=canonical_json(report.bundle),
                media_type="application/json",
                description="STIX 2.1 bundle for manual import (Data > Import)",
            ),
            Artifact(
                path="README.md", content=_README, media_type="text/markdown", description="Integration notes"
            ),
        ]
        warnings = list(report.warnings)
        if "<" in cfg.taxii_api_root or "<" in cfg.collection_id:
            warnings.append(
                "taxii_api_root and collection_id are placeholders. Set them in the adapter config."
            )
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            warnings=warnings,
            limits={"bundle_objects": len(report.bundle.get("objects", [])), "skipped": len(report.skipped)},
        )

    def deployment_steps(self) -> list[str]:
        return [
            "Create a dedicated OpenCTI user (or connector user) for ingestion with the minimum needed "
            "rights.",
            "Data > Ingestion > TAXII feeds > Create, using opencti-taxii-ingestion.json. Enter the API key "
            "in OpenCTI's form, never in files.",
            "Start the feed once a test import of bundle.json (Data > Import) looks right.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Pause or delete the TAXII feed in Data > Ingestion.",
            "Objects already imported stay. Revoked indicators arrive as revoked=true through TAXII.",
        ]


_README = """\
# HAIDR-TIX to OpenCTI

HAIDR-TIX (https://tix.haidr.net) is part of the HAIDR ecosystem (https://haidr.net).

1. **Preferred: TAXII pull.** OpenCTI polls the HAIDR-TIX TAXII 2.1 collection. Revocations and
   updates flow automatically. See `opencti-taxii-ingestion.json` (created paused).
2. **One-off: bundle import.** `bundle.json` is the same STIX 2.1 content as a file.

Confidence: HAIDR-TIX writes its 0-100 confidence into the STIX `confidence` property, which OpenCTI
shows as the indicator confidence. Markings: TLP 2.0 marking definitions are kept.

Never store API keys in this package or in git.
"""
