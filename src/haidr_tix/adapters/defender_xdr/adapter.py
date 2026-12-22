"""Microsoft Defender for Endpoint custom indicators (CSV import files).

Default action is **Audit**, which raises alerts and blocks nothing. Records that also
pass the enforcement gate (tier high, confidence >= 80, no enforcement-blocking
flag) are copied into separate ``block-candidates-*.csv`` files with action ``Block``.
Import those only after the Audit period. Files are split into 500-row imports, the
portal limit. Defender has no CIDR ranges, no MD5 in the indicator API, and no
user-agent indicators. Those records are excluded with a reason.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar, Literal

from pydantic import Field

from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterError,
    AdapterMode,
    Artifact,
    BuildResult,
    ChangeSet,
    CurrentState,
    PlatformAdapter,
    Proposal,
    ProposalEntry,
    chunked,
    csv_text,
    enforcement_eligible,
    register,
)
from haidr_tix.adapters.limits import DEFENDER_IMPORT_BATCH, DEFENDER_INDICATORS_PER_TENANT
from haidr_tix.domain import ExportRecord, ObservableType, Severity, Tier

CSV_HEADER = (
    "IndicatorType",
    "IndicatorValue",
    "ExpirationTime",
    "Action",
    "Severity",
    "Title",
    "Description",
    "RecommendedActions",
    "RbacGroups",
    "Category",
    "MitreTechniques",
    "GenerateAlert",
)
INDICATOR_TYPE = {
    ObservableType.IPV4: "IpAddress",
    ObservableType.IPV6: "IpAddress",
    ObservableType.DOMAIN: "DomainName",
    ObservableType.URL: "Url",
    ObservableType.FILE_SHA1: "FileSha1",
    ObservableType.FILE_SHA256: "FileSha256",
}
_SEVERITY = {
    Severity.CRITICAL: "High",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFORMATIONAL: "Informational",
}
TITLE_PREFIX = "HAIDR-TIX"


class DefenderConfig(AdapterConfig):
    audit_action: Literal["Audit"] = "Audit"
    generate_alert: bool = True
    category: str = Field(default="SuspiciousActivity", pattern=r"^[A-Za-z]{3,40}$")
    rbac_groups: str = Field(
        default="", max_length=400, description="Comma-separated device groups; empty = all"
    )
    batch_size: int = Field(default=DEFENDER_IMPORT_BATCH.value, ge=1, le=DEFENDER_IMPORT_BATCH.value)
    tenant_budget: int = Field(
        default=DEFENDER_INDICATORS_PER_TENANT.value,
        ge=1,
        le=DEFENDER_INDICATORS_PER_TENANT.value,
        description="Indicator slots this package may use (the tenant limit is shared with other sources)",
    )


def defender_expiration(entry: ProposalEntry) -> str:
    return entry.expires_at.strftime("%Y-%m-%dT%H:%M:%S.0Z")


@register
class DefenderXdrAdapter(PlatformAdapter):
    name: ClassVar[str] = "defender_xdr"
    title: ClassVar[str] = "Microsoft Defender XDR (custom indicators)"
    mode: ClassVar[AdapterMode] = "detection"
    supported_types = frozenset(INDICATOR_TYPE)
    docs_path: ClassVar[str] = "docs/integrations/defender-xdr.md"
    config_model = DefenderConfig
    config: DefenderConfig

    def format_value(self, record: ExportRecord) -> str:
        if record.observable_type in (
            ObservableType.DOMAIN,
            ObservableType.FILE_SHA1,
            ObservableType.FILE_SHA256,
        ):
            return record.value.lower()
        return record.value

    def target_for(self, record: ExportRecord) -> str:
        return INDICATOR_TYPE[record.observable_type]

    def normalize_current_value(self, target: str, value: str) -> str:
        v = value.strip()
        return v.lower() if target in ("DomainName", "FileSha1", "FileSha256") else v

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        if record.observable_type in (ObservableType.IPV4, ObservableType.IPV6):
            net = ipaddress.ip_network(record.value, strict=False)
            if net.num_addresses > 1:
                return "Defender IP indicators do not support CIDR ranges"
            if not net.network_address.is_global:
                return "Defender IP indicators must be public addresses"
        return None

    def _limit_checks(self, selected: Sequence[ExportRecord]) -> tuple[list[str], list[str]]:
        n = len(selected)
        budget = self.config.tenant_budget
        if n > budget:
            return [], [
                f"{n} indicators exceed the budget of {budget} "
                f"({DEFENDER_INDICATORS_PER_TENANT.description}: "
                f"{DEFENDER_INDICATORS_PER_TENANT.value}; verify: {DEFENDER_INDICATORS_PER_TENANT.verify})"
            ]
        if n > 0.8 * budget:
            return [f"{n} indicators use more than 80% of the {budget}-indicator budget"], []
        return [], []

    # --------------------------------------------------------------- build
    def _row(self, r: ExportRecord, e: ProposalEntry, action: str) -> tuple[str, ...]:
        cfg = self.config
        severity = _SEVERITY[r.severity] if r.severity else ("Medium" if r.tier is Tier.HIGH else "Low")
        desc = (r.description or r.name).replace("\n", " ")
        desc = f"{desc} | confidence {r.confidence} ({r.tier.value}); {r.stix_id}"
        return (
            INDICATOR_TYPE[r.observable_type],
            e.platform_value,
            defender_expiration(e),
            action,
            severity,
            f"{TITLE_PREFIX}: {r.observable_type.value} {e.platform_value}"[:250],
            desc[:1000],
            "Investigate the device and the process that contacted this indicator. See the HAIDR-TIX record.",
            cfg.rbac_groups,
            cfg.category,
            ",".join(r.attack_techniques),
            "TRUE" if cfg.generate_alert else "FALSE",
        )

    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        cfg = self.config
        entries = [self.make_entry(r) for r in selected]
        audit_rows = [self._row(r, e, cfg.audit_action) for r, e in zip(selected, entries, strict=True)]
        block_rows = [
            self._row(r, e, "Block")
            for r, e in zip(selected, entries, strict=True)
            if enforcement_eligible(r)
        ]
        artifacts: list[Artifact] = []
        for prefix, rows, desc in (
            ("indicators-audit", audit_rows, "Audit action (alert only)"),
            ("block-candidates", block_rows, "Block action: import only after the Audit period"),
        ):
            for i, chunk in enumerate(chunked(sorted(rows), cfg.batch_size), 1):
                artifacts.append(
                    Artifact(
                        path=f"{prefix}-{i:03d}.csv",
                        content=csv_text(CSV_HEADER, chunk),
                        media_type="text/csv",
                        description=f"{desc}; {len(chunk)} rows",
                    )
                )
        warnings = [
            "Import indicators-audit-*.csv first. Block candidates replace the Audit entries for the same "
            "values when imported, so only import them after reviewing Audit alerts.",
        ]
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            warnings=warnings,
            limits={
                "indicators": len(audit_rows),
                "block_candidates": len(block_rows),
                "tenant_budget": cfg.tenant_budget,
                "batch_size": cfg.batch_size,
            },
        )

    # ---------------------------------------------------------- current state
    def parse_current_state(self, data: Any) -> CurrentState:
        """Accept ``GET /api/indicators`` output (``{"value": [...]}``), a list of indicators or the
        default ``{"targets": ...}`` format. Only indicators titled ``HAIDR-TIX...`` count as managed."""
        if isinstance(data, Mapping) and "value" in data:
            data = data["value"]
        if not isinstance(data, list):
            return super().parse_current_state(data)
        targets: dict[str, set[str]] = {}
        ids: dict[str, str] = {}
        unmanaged = 0
        for item in data:
            if not isinstance(item, Mapping):
                raise AdapterError("defender_xdr: indicator entries must be objects")
            itype, value = item.get("indicatorType"), item.get("indicatorValue")
            if not isinstance(itype, str) or not isinstance(value, str):
                raise AdapterError("defender_xdr: indicator entries need indicatorType and indicatorValue")
            if not str(item.get("title", "")).startswith(TITLE_PREFIX):
                unmanaged += 1
                continue
            norm = self.normalize_current_value(itype, value)
            targets.setdefault(itype, set()).add(norm)
            if item.get("id") is not None:
                ids[f"{itype}|{norm}"] = str(item["id"])
        return CurrentState(
            targets={k: sorted(v) for k, v in sorted(targets.items())},
            metadata={"indicator_ids": ids, "unmanaged_ignored": unmanaged},
        )

    def changeset_artifacts(self, proposal: Proposal, current: CurrentState, cs: ChangeSet) -> list[Artifact]:
        ids: Mapping[str, str] = current.metadata.get("indicator_ids", {})
        rows = []
        for target, change in cs.targets.items():
            for value in [*change.remove, *change.expired_removals]:
                rows.append((target, value, ids.get(f"{target}|{value}", "")))
        if not rows:
            return []
        return [
            Artifact(
                path="removals.csv",
                content=csv_text(("IndicatorType", "IndicatorValue", "IndicatorId"), sorted(rows)),
                media_type="text/csv",
                description="Indicators to delete in the portal (CSV import cannot delete)",
            )
        ]

    def deployment_steps(self) -> list[str]:
        return [
            "Defender portal > Settings > Endpoints > Indicators > Import: import each "
            "indicators-audit-*.csv.",
            "Watch the resulting alerts for at least a week. Tune or remove noisy indicators.",
            "Only then import block-candidates-*.csv, after change approval.",
            "Delete anything listed in removals.csv (from `adapters diff`) by hand.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Delete the HAIDR-TIX indicators (filter by title prefix 'HAIDR-TIX') in the portal, or "
            "re-import "
            "the previous package. To undo a Block import, re-import the same values with action Audit.",
        ]
