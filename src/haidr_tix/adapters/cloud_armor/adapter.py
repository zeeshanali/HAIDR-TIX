"""Google Cloud Armor candidates (review-only).

Generates address-group candidates (separate IPv4 and IPv6 groups, purpose
``CLOUD_ARMOR``) and a security-policy rule proposal that matches them with
``evaluateAddressGroup`` in **preview mode**. Preview rules log what they would have
done without enforcing; promote to enforcement only after reviewing the
``previewSecurityPolicy`` log fields. For projects without Cloud Armor Enterprise
(address groups require it), a fallback of basic ``srcIpRanges`` rules (10 ranges per
rule) can be generated instead.

Reference: https://docs.cloud.google.com/armor/docs/address-groups-overview
"""

from __future__ import annotations

import ipaddress
import math
import re
import shlex
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar, Literal

from pydantic import Field, field_validator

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
    RollbackPlan,
    canonical_json,
    chunked,
    host_cidr,
    is_ipv6_value,
    register,
)
from haidr_tix.adapters.limits import (
    CLOUD_ARMOR_ADD_ITEMS_IPV4_PER_CALL,
    CLOUD_ARMOR_ADD_ITEMS_IPV6_PER_CALL,
    CLOUD_ARMOR_ADDRESS_GROUP_IPV4_MAX,
    CLOUD_ARMOR_ADDRESS_GROUP_IPV6_MAX,
    CLOUD_ARMOR_BASIC_RULE_MAX_RANGES,
)
from haidr_tix.domain import ExportRecord, ObservableType

#: Items per gcloud add-items invocation in generated scripts (keeps command lines short).
SCRIPT_ITEMS_PER_COMMAND = 500
_ACTIONS = {"deny(403)": "deny-403", "deny(404)": "deny-404", "deny(502)": "deny-502"}


class CloudArmorConfig(AdapterConfig):
    project: str = Field(default="REPLACE_WITH_PROJECT_ID", pattern=r"^[A-Za-z0-9_-]{1,64}$")
    location: str = Field(default="global", pattern=r"^[a-z0-9-]{1,40}$")
    security_policy: str = Field(default="REPLACE_WITH_SECURITY_POLICY", pattern=r"^[A-Za-z0-9_-]{1,63}$")
    rule_priority: int = Field(default=1000, ge=0, le=2147483646)
    action: Literal["deny(403)", "deny(404)", "deny(502)"] = "deny(403)"
    use_address_groups: bool = Field(
        default=True,
        description="Address groups need Cloud Armor Enterprise; false = basic srcIpRanges rules",
    )
    capacity_headroom: float = Field(
        default=1.5, ge=1.0, le=10.0, description="Capacity is fixed at creation"
    )
    protected_networks: list[str] = Field(
        default_factory=list, description="Operator-owned ranges that must never appear (re-checked here)"
    )

    @field_validator("protected_networks")
    @classmethod
    def _valid_networks(cls, v: list[str]) -> list[str]:
        for n in v:
            ipaddress.ip_network(n, strict=False)
        return v


@register
class CloudArmorAdapter(PlatformAdapter):
    name: ClassVar[str] = "cloud_armor"
    title: ClassVar[str] = "Google Cloud Armor"
    mode: ClassVar[AdapterMode] = "enforcement"
    supported_types = frozenset({ObservableType.IPV4, ObservableType.IPV6})
    docs_path: ClassVar[str] = "docs/integrations/cloud-armor.md"
    config_model = CloudArmorConfig
    config: CloudArmorConfig

    def format_value(self, record: ExportRecord) -> str:
        return host_cidr(record.value)

    def normalize_current_value(self, target: str, value: str) -> str:
        return host_cidr(value.strip().lower())

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        if record.observable_type not in self.supported_types:
            return None
        net = ipaddress.ip_network(record.value, strict=False)
        for p in self.config.protected_networks:
            pn = ipaddress.ip_network(p, strict=False)
            if pn.version == net.version and net.overlaps(pn):
                return f"overlaps operator-protected network {p}"
        return None

    def group_name(self, version: str, index: int) -> str:
        base = f"{self.config.name_prefix}-{version}"
        return base if index == 0 else f"{base}-{index + 1:02d}"

    def _max(self, version: str) -> int:
        return (
            CLOUD_ARMOR_ADDRESS_GROUP_IPV6_MAX if version == "ipv6" else CLOUD_ARMOR_ADDRESS_GROUP_IPV4_MAX
        ).value

    def _limit_checks(self, selected: Sequence[ExportRecord]) -> tuple[list[str], list[str]]:
        warnings: list[str] = []
        if not self.config.use_address_groups:
            rules = math.ceil(len(selected) / CLOUD_ARMOR_BASIC_RULE_MAX_RANGES.value)
            if rules > 20:
                warnings.append(
                    f"{rules} basic rules needed ({CLOUD_ARMOR_BASIC_RULE_MAX_RANGES.value} ranges each); "
                    "consider address groups (Cloud Armor Enterprise)"
                )
        return warnings, []

    # --------------------------------------------------------------- build
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        if self.config.use_address_groups:
            return self._build_address_groups(selected)
        return self._build_basic_rules(selected)

    def _build_address_groups(self, selected: Sequence[ExportRecord]) -> BuildResult:
        cfg = self.config
        entries, artifacts, groups = [], [], []
        for version in ("ipv4", "ipv6"):
            records = sorted(
                (r for r in selected if is_ipv6_value(r.value) == (version == "ipv6")), key=self.format_value
            )
            for index, chunk in enumerate(chunked(records, self._max(version))):
                name = self.group_name(version, index)
                items = []
                for r in chunk:
                    e = self.make_entry(r)
                    e.target = name
                    entries.append(e)
                    items.append(e.platform_value)
                capacity = min(
                    self._max(version), max(len(items), math.ceil(len(items) * cfg.capacity_headroom))
                )
                groups.append((name, version, capacity, sorted(items)))
                parent = f"projects/{cfg.project}/locations/{cfg.location}"
                artifacts.append(
                    Artifact(
                        path=f"address-groups/{name}.json",
                        content=canonical_json(
                            {
                                "name": f"{parent}/addressGroups/{name}",
                                "type": version.upper(),
                                "capacity": capacity,
                                "items": sorted(items),
                                "purpose": ["CLOUD_ARMOR"],
                                "description": "HAIDR-TIX reviewed threat-intelligence candidates",
                                "labels": {"managed-by": "haidr-tix"},
                            }
                        ),
                        description=f"Address group {name}: {len(items)} {version.upper()} ranges, capacity "
                        f"{capacity}",
                        media_type="application/json",
                    )
                )
        if groups:
            expression = " || ".join(f"evaluateAddressGroup('{g[0]}', origin.ip)" for g in groups)
            for preview, suffix in ((True, "preview"), (False, "enforce")):
                artifacts.append(
                    Artifact(
                        path=f"security-policy-rule.{suffix}.json",
                        content=canonical_json(
                            {
                                "priority": cfg.rule_priority,
                                "action": cfg.action,
                                "preview": preview,
                                "description": "HAIDR-TIX threat-intelligence address groups"
                                + ("" if preview else " (ENFORCING: promote only after preview review)"),
                                "match": {"expr": {"expression": expression}},
                            }
                        ),
                        description="Rule proposal in preview mode (logs only)"
                        if preview
                        else "Same rule enforcing: use ONLY after reviewing preview logs",
                        media_type="application/json",
                    )
                )
            artifacts.append(self._script_address_groups(groups, expression))
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            limits={
                "ipv4_ranges_per_address_group": f"{CLOUD_ARMOR_ADDRESS_GROUP_IPV4_MAX.value} "
                f"(verify: {CLOUD_ARMOR_ADDRESS_GROUP_IPV4_MAX.verify})",
                "ipv6_ranges_per_address_group": str(CLOUD_ARMOR_ADDRESS_GROUP_IPV6_MAX.value),
                "capacity": "fixed at creation; IPv6 ranges cost 3x quota",
            },
            warnings=["Address groups require Cloud Armor Enterprise enrolment for the project."],
        )

    def _build_basic_rules(self, selected: Sequence[ExportRecord]) -> BuildResult:
        cfg = self.config
        per_rule = CLOUD_ARMOR_BASIC_RULE_MAX_RANGES.value
        entries = []
        rules: list[dict[str, Any]] = []
        records = sorted(selected, key=self.format_value)
        for index, chunk in enumerate(chunked(records, per_rule)):
            target = f"rule-{cfg.rule_priority + index}"
            ranges = []
            for r in chunk:
                e = self.make_entry(r)
                e.target = target
                entries.append(e)
                ranges.append(e.platform_value)
            rules.append(
                {
                    "priority": cfg.rule_priority + index,
                    "action": cfg.action,
                    "preview": True,
                    "description": f"HAIDR-TIX threat intelligence ({index + 1})",
                    "match": {"versionedExpr": "SRC_IPS_V1", "config": {"srcIpRanges": sorted(ranges)}},
                }
            )
        artifacts = []
        if rules:
            artifacts.append(
                Artifact(
                    path="security-policy-rules.basic.preview.json",
                    content=canonical_json(rules),
                    description=f"{len(rules)} basic rules (≤{per_rule} ranges each) in preview mode",
                    media_type="application/json",
                )
            )
            lines = self._script_header()
            for rule in rules:
                joined = ",".join(rule["match"]["config"]["srcIpRanges"])
                lines.append(
                    f"gcloud compute security-policies rules create {rule['priority']} "
                    f"--security-policy={shlex.quote(cfg.security_policy)} "
                    f"--project={shlex.quote(cfg.project)} "
                    f"--src-ip-ranges={shlex.quote(joined)} --action={_ACTIONS[cfg.action]} --preview "
                    f"--description={shlex.quote(rule['description'])}"
                )
            artifacts.append(
                Artifact(path="commands.sh", content="\n".join(lines) + "\n", description="gcloud steps")
            )
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            limits={
                "ranges_per_basic_rule": f"{per_rule} (verify: {CLOUD_ARMOR_BASIC_RULE_MAX_RANGES.verify})"
            },
        )

    def _script_header(self) -> list[str]:
        return [
            "#!/usr/bin/env bash",
            "# HAIDR-TIX Cloud Armor package: REVIEW BEFORE RUNNING. Nothing here runs automatically.",
            "set -euo pipefail",
            '[[ "${HAIDR_TIX_REVIEWED:-}" == "yes" ]] || { echo "Set HAIDR_TIX_REVIEWED=yes after review." '
            ">&2; exit 1; }",
            "",
        ]

    def _add_items_lines(self, verb: str, name: str, version: str, items: Sequence[str]) -> list[str]:
        cfg = self.config
        per_call = min(
            SCRIPT_ITEMS_PER_COMMAND,
            (
                CLOUD_ARMOR_ADD_ITEMS_IPV6_PER_CALL
                if version == "ipv6"
                else CLOUD_ARMOR_ADD_ITEMS_IPV4_PER_CALL
            ).value,
        )
        return [
            f"gcloud network-security address-groups {verb} {shlex.quote(name)} --location={cfg.location} "
            f"--project={shlex.quote(cfg.project)} --items={shlex.quote(','.join(chunk))}"
            for chunk in chunked(list(items), per_call)
        ]

    def _script_address_groups(
        self, groups: list[tuple[str, str, int, list[str]]], expression: str
    ) -> Artifact:
        cfg = self.config
        lines = self._script_header()
        lines.append("# 1. Create address groups (type and capacity cannot be changed later).")
        for name, version, capacity, items in groups:
            lines.append(
                f"gcloud network-security address-groups create {shlex.quote(name)} "
                f"--location={cfg.location} "
                f"--project={shlex.quote(cfg.project)} --type={version.upper()} --capacity={capacity} "
                f"--purpose=CLOUD_ARMOR --description='HAIDR-TIX reviewed threat-intelligence candidates'"
            )
            lines += self._add_items_lines("add-items", name, version, items)
        lines += [
            "",
            "# 2. Add the rule in PREVIEW mode; review previewSecurityPolicy fields in request logs first.",
            f"gcloud compute security-policies rules create {cfg.rule_priority} "
            f"--security-policy={shlex.quote(cfg.security_policy)} --project={shlex.quote(cfg.project)} "
            f"--expression={shlex.quote(expression)} --action={_ACTIONS[cfg.action]} --preview "
            "--description='HAIDR-TIX threat-intelligence address groups'",
            "",
            "# 3. After review only: gcloud compute security-policies rules update "
            f"{cfg.rule_priority} --security-policy={cfg.security_policy} --no-preview",
        ]
        return Artifact(
            path="commands.sh", content="\n".join(lines) + "\n", description="Reviewed gcloud steps"
        )

    def deployment_steps(self) -> list[str]:
        return [
            "Confirm the project is enrolled in Cloud Armor Enterprise (address groups require it), "
            "or rebuild with use_address_groups=false.",
            "Review address-groups/*.json; capacity and type are fixed at creation.",
            "Run commands.sh with HAIDR_TIX_REVIEWED=yes to create groups and add the rule in preview mode.",
            "Review request logs (jsonPayload.previewSecurityPolicy) for false positives for at least 24 "
            "hours.",
            "Promote with `rules update <priority> --no-preview` only after review.",
            "For updates, export `gcloud network-security address-groups describe NAME --location=global "
            "--format=json` and run `haidr-tix adapters diff`.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Immediate: `gcloud compute security-policies rules update <priority> "
            "--security-policy=<policy> --preview` "
            "(stops enforcement) or delete the rule.",
            "Run rollback/commands.sh to remove added items and restore removed ones.",
            "Address groups created by this package can be deleted after the rule no longer references them.",
        ]

    # -------------------------------------------------------- current state
    def parse_current_state(self, data: Any) -> CurrentState:
        """Accept ``address-groups describe --format=json`` output (one or a list)."""
        docs: list[Mapping[str, Any]]
        if isinstance(data, Mapping) and "items" in data and "name" in data:
            docs = [data]
        elif isinstance(data, list) and all(isinstance(d, Mapping) and "name" in d for d in data):
            docs = data
        else:
            return super().parse_current_state(data)
        targets: dict[str, list[str]] = {}
        metadata: dict[str, Any] = {}
        for d in docs:
            name = str(d["name"]).rsplit("/", 1)[-1]
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", name):
                raise AdapterError(f"cloud_armor: unexpected address group name {d['name']!r}")
            items = d.get("items", [])
            if not isinstance(items, list):
                raise AdapterError(f"cloud_armor: address group {name} items must be a list")
            targets[name] = sorted({self.normalize_current_value(name, str(i)) for i in items})
            metadata[name] = {"capacity": d.get("capacity"), "type": d.get("type")}
        return CurrentState(targets=targets, metadata=metadata)

    def changeset_artifacts(self, proposal: Proposal, current: CurrentState, cs: ChangeSet) -> list[Artifact]:
        lines = self._script_header()
        warnings = []
        for name, change in cs.targets.items():
            version = "ipv6" if name.startswith(f"{self.config.name_prefix}-ipv6") else "ipv4"
            capacity = current.metadata.get(name, {}).get("capacity")
            if capacity is not None and len(change.final) > int(capacity):
                warnings.append(
                    f"address group {name} capacity {capacity} < {len(change.final)} entries; create a new "
                    "group"
                )
            removals = sorted(set(change.remove) | set(change.expired_removals))
            if removals:
                lines += self._add_items_lines("remove-items", name, version, removals)
            if change.add and name in current.targets:
                lines += self._add_items_lines("add-items", name, version, change.add)
        cs.warnings.extend(warnings)
        return [
            Artifact(path="commands.sh", content="\n".join(lines) + "\n", description="Apply the change set")
        ]

    def rollback_artifacts(
        self, changeset: ChangeSet, current: CurrentState, plan: RollbackPlan
    ) -> list[Artifact]:
        lines = self._script_header()
        for name, inv in plan.inverse.targets.items():
            version = "ipv6" if name.startswith(f"{self.config.name_prefix}-ipv6") else "ipv4"
            if inv.remove:
                lines += self._add_items_lines("remove-items", name, version, inv.remove)
            if inv.add:
                lines += self._add_items_lines("add-items", name, version, inv.add)
        return [
            Artifact(path="commands.sh", content="\n".join(lines) + "\n", description="Undo the change set")
        ]
