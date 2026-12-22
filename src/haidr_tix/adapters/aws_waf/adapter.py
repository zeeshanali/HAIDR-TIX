"""AWS WAFv2 IP set candidates (review-only).

Produces separate IPv4 and IPv6 IP sets (``CreateIPSet`` request bodies), a web ACL
rule that *counts* matching requests for validation, and a separate Block variant
to promote only after the Count metrics have been reviewed.

Updating an existing IP set uses optimistic locking: ``UpdateIPSet`` replaces the
whole address list and needs the ``LockToken`` from ``aws wafv2 get-ip-set``. The
diff step therefore requires the operator's exported ``get-ip-set`` output and
refuses to build an update payload without its ``LockToken``.

Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_IPSet.html
"""

from __future__ import annotations

import re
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
    RollbackPlan,
    canonical_json,
    chunked,
    host_cidr,
    is_ipv6_value,
    register,
)
from haidr_tix.adapters.limits import AWS_WAF_IPSET_MAX_ADDRESSES, AWS_WAF_IPSETS_PER_REGION
from haidr_tix.domain import ExportRecord, ObservableType

_REGION = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")


class AwsWafConfig(AdapterConfig):
    scope: Literal["REGIONAL", "CLOUDFRONT"] = "REGIONAL"
    region: str = "us-east-1"
    web_acl_name: str = Field(default="REPLACE_WITH_WEB_ACL_NAME", max_length=128)
    rule_name: str = Field(default="HaidrTixThreatIntel", pattern=r"^[A-Za-z0-9_-]{1,128}$")
    rule_priority: int = Field(default=10, ge=0)
    max_addresses_per_set: int = Field(
        default=AWS_WAF_IPSET_MAX_ADDRESSES.value, ge=1, le=AWS_WAF_IPSET_MAX_ADDRESSES.value
    )


@register
class AwsWafAdapter(PlatformAdapter):
    name: ClassVar[str] = "aws_waf"
    title: ClassVar[str] = "AWS WAFv2"
    mode: ClassVar[AdapterMode] = "enforcement"
    supported_types = frozenset({ObservableType.IPV4, ObservableType.IPV6})
    docs_path: ClassVar[str] = "docs/integrations/aws-waf.md"
    config_model = AwsWafConfig
    config: AwsWafConfig

    @classmethod
    def _check_config(cls, cfg: Any) -> list[str]:
        problems: list[str] = []
        if not _REGION.match(cfg.region):
            problems.append(f"region {cfg.region!r} is not a valid AWS Region name")
        if cfg.scope == "CLOUDFRONT" and cfg.region != "us-east-1":
            problems.append("CLOUDFRONT scope IP sets must be created in us-east-1")
        return problems

    # ------------------------------------------------------------ helpers
    def format_value(self, record: ExportRecord) -> str:
        cidr = host_cidr(record.value)
        if cidr.endswith("/0"):
            raise AdapterError("AWS WAF does not accept /0 ranges")
        return cidr

    def set_name(self, version: str, index: int) -> str:
        base = f"{self.config.name_prefix}-{version.lower()}"
        return base if index == 0 else f"{base}-{index + 1:02d}"

    def _ip_set_arn(self, name: str) -> str:
        kind = "global" if self.config.scope == "CLOUDFRONT" else "regional"
        account, ipset_id = "REPLACE_WITH_ACCOUNT_ID", "REPLACE_WITH_IPSET_ID"
        return f"arn:aws:wafv2:{self.config.region}:{account}:{kind}/ipset/{name}/{ipset_id}"

    def normalize_current_value(self, target: str, value: str) -> str:
        return host_cidr(value.strip().lower())

    # -------------------------------------------------------------- limits
    def _limit_checks(self, selected: Sequence[ExportRecord]) -> tuple[list[str], list[str]]:
        warnings: list[str] = []
        per_set = self.config.max_addresses_per_set
        v4 = sum(1 for r in selected if not is_ipv6_value(r.value))
        v6 = len(selected) - v4
        sets = -(-v4 // per_set) + -(-v6 // per_set)
        if v4 > per_set or v6 > per_set:
            warnings.append(f"addresses exceed {per_set} per IP set; split across {sets} IP sets")
        if sets > AWS_WAF_IPSETS_PER_REGION.value:
            return warnings, [
                f"{sets} IP sets needed; default quota is {AWS_WAF_IPSETS_PER_REGION.value} per Region "
                f"({AWS_WAF_IPSETS_PER_REGION.verify})"
            ]
        return warnings, []

    # --------------------------------------------------------------- build
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        cfg = self.config
        entries = []
        artifacts: list[Artifact] = []
        set_names: list[str] = []
        for version in ("IPV4", "IPV6"):
            records = sorted(
                (r for r in selected if is_ipv6_value(r.value) == (version == "IPV6")),
                key=lambda r: self.format_value(r),
            )
            for index, chunk in enumerate(chunked(records, cfg.max_addresses_per_set)):
                name = self.set_name(version, index)
                set_names.append(name)
                addresses = []
                for r in chunk:
                    e = self.make_entry(r)
                    e.target = name
                    entries.append(e)
                    addresses.append(e.platform_value)
                request = {
                    "Name": name,
                    "Scope": cfg.scope,
                    "Description": "HAIDR-TIX reviewed threat-intelligence candidates (managed by HAIDR-TIX)",
                    "IPAddressVersion": version,
                    "Addresses": sorted(addresses),
                    "Tags": [{"Key": "managed-by", "Value": "haidr-tix"}],
                }
                artifacts.append(
                    Artifact(
                        path=f"ipsets/{name}.create.json",
                        content=canonical_json(request),
                        description=f"CreateIPSet request body for {name} ({len(addresses)} {version} "
                        "addresses)",
                        media_type="application/json",
                    )
                )
        if set_names:
            artifacts += self._rule_artifacts(set_names)
            artifacts.append(self._commands(set_names))
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            limits={
                "max_addresses_per_ip_set": f"{cfg.max_addresses_per_set} (verify: "
                "{AWS_WAF_IPSET_MAX_ADDRESSES.verify})",
                "ip_sets_per_region_default": f"{AWS_WAF_IPSETS_PER_REGION.value} (adjustable)",
                "scope": cfg.scope,
            },
            warnings=(
                ["CLOUDFRONT scope: create and update IP sets in us-east-1 (global resources)."]
                if cfg.scope == "CLOUDFRONT"
                else []
            ),
        )

    def _rule(self, set_names: list[str], action: str) -> dict[str, Any]:
        refs = [{"IPSetReferenceStatement": {"ARN": self._ip_set_arn(n)}} for n in set_names]
        statement = refs[0] if len(refs) == 1 else {"OrStatement": {"Statements": refs}}
        return {
            "Name": self.config.rule_name,
            "Priority": self.config.rule_priority,
            "Statement": statement,
            "Action": {action: {}},
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": self.config.rule_name,
            },
        }

    def _rule_artifacts(self, set_names: list[str]) -> list[Artifact]:
        return [
            Artifact(
                path="rules/count-mode-rule.json",
                content=canonical_json(self._rule(set_names, "Count")),
                description="Web ACL rule in Count mode: deploy first and review the CloudWatch metrics",
                media_type="application/json",
            ),
            Artifact(
                path="rules/block-mode-rule.json",
                content=canonical_json(self._rule(set_names, "Block")),
                description="Same rule with Block action: promote ONLY after Count-mode validation",
                media_type="application/json",
            ),
        ]

    def _commands(self, set_names: list[str]) -> Artifact:
        cfg = self.config
        lines = [
            "#!/usr/bin/env bash",
            "# HAIDR-TIX AWS WAFv2 package: REVIEW BEFORE RUNNING. Nothing here runs automatically.",
            "set -euo pipefail",
            '[[ "${HAIDR_TIX_REVIEWED:-}" == "yes" ]] || { echo "Set HAIDR_TIX_REVIEWED=yes after review." '
            ">&2; exit 1; }",
            f"REGION={cfg.region}",
            f"SCOPE={cfg.scope}",
            "",
            "# 1. Create the IP sets (new deployments only; for updates use the changeset/ payloads).",
        ]
        for n in set_names:
            lines.append(
                f'aws wafv2 create-ip-set --region "$REGION" --cli-input-json "file://ipsets/{n}.create.json"'
            )
        lines += [
            "",
            "# 2. Add rules/count-mode-rule.json to the web ACL (replace ARN placeholders), e.g. via",
            f'#    aws wafv2 get-web-acl --name {cfg.web_acl_name} --scope "$SCOPE" --id <id> --region '
            '"$REGION"',
            "#    then update-web-acl with the full rule list and the web ACL LockToken.",
            "# 3. Review Count metrics/sampled requests; only then swap in rules/block-mode-rule.json.",
        ]
        return Artifact(
            path="commands.sh", content="\n".join(lines) + "\n", description="Reviewed AWS CLI steps"
        )

    def deployment_steps(self) -> list[str]:
        return [
            "Review proposal.json and every address in ipsets/*.create.json.",
            "Create the IP sets (commands.sh) in the right Region; CLOUDFRONT scope uses us-east-1.",
            "Attach rules/count-mode-rule.json to the web ACL in Count mode and watch metrics for at least "
            "24 hours.",
            "Only after reviewing false positives, replace it with rules/block-mode-rule.json.",
            "For later updates, export `aws wafv2 get-ip-set` and run `haidr-tix adapters diff` to get "
            "UpdateIPSet payloads with the current LockToken.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Set the web ACL rule action back to Count (or remove the rule) to stop blocking immediately.",
            "Restore previous addresses with rollback/<ip-set>.update.json after refreshing its LockToken "
            "(`aws wafv2 get-ip-set`); a LockToken changes after every update.",
            "For IP sets created by this package: remove the rule reference, then `aws wafv2 delete-ip-set`.",
        ]

    # -------------------------------------------------------- current state
    def parse_current_state(self, data: Any) -> CurrentState:
        """Accept ``get-ip-set`` output, a list of them, or ``{name: get-ip-set output}``."""
        outputs: list[Mapping[str, Any]]
        if isinstance(data, Mapping) and "IPSet" in data:
            outputs = [data]
        elif isinstance(data, list):
            outputs = data
        elif isinstance(data, Mapping) and all(
            isinstance(v, Mapping) and "IPSet" in v for v in data.values()
        ):
            outputs = list(data.values())
        else:
            return super().parse_current_state(data)
        targets: dict[str, list[str]] = {}
        metadata: dict[str, Any] = {}
        for out in outputs:
            ipset = out.get("IPSet") if isinstance(out, Mapping) else None
            if not isinstance(ipset, Mapping) or "Name" not in ipset:
                raise AdapterError("aws_waf: current state entries must be `aws wafv2 get-ip-set` output")
            name = str(ipset["Name"])
            addresses = ipset.get("Addresses", [])
            if not isinstance(addresses, list):
                raise AdapterError(f"aws_waf: IPSet {name} Addresses must be a list")
            targets[name] = sorted({self.normalize_current_value(name, str(a)) for a in addresses})
            metadata[name] = {
                "Id": ipset.get("Id"),
                "ARN": ipset.get("ARN"),
                "IPAddressVersion": ipset.get("IPAddressVersion"),
                "Description": ipset.get("Description"),
                "LockToken": out.get("LockToken"),
            }
        return CurrentState(targets=targets, metadata=metadata)

    def _update_payload(self, name: str, meta: Mapping[str, Any], addresses: list[str], lock: str) -> str:
        return canonical_json(
            {
                "Name": name,
                "Scope": self.config.scope,
                "Id": meta.get("Id") or "REPLACE_WITH_IPSET_ID",
                "Description": meta.get("Description") or "HAIDR-TIX reviewed threat-intelligence candidates",
                "Addresses": addresses,
                "LockToken": lock,
            }
        )

    def changeset_artifacts(self, proposal: Proposal, current: CurrentState, cs: ChangeSet) -> list[Artifact]:
        out: list[Artifact] = []
        for name, change in cs.targets.items():
            if name not in current.targets:
                continue  # new IP set: use the CreateIPSet body from the proposal
            meta = current.metadata.get(name, {})
            lock = meta.get("LockToken")
            if not lock:
                raise AdapterError(
                    f"aws_waf: optimistic locking requires the LockToken for IP set {name}; export it with "
                    "`aws wafv2 get-ip-set --name ... --scope ... --id ...`"
                )
            final = change.final
            if len(final) > self.config.max_addresses_per_set:
                raise AdapterError(
                    f"aws_waf: IP set {name} would hold {len(final)} addresses (limit exceeded)"
                )
            out.append(
                Artifact(
                    path=f"{name}.update.json",
                    content=self._update_payload(name, meta, final, str(lock)),
                    description=f"UpdateIPSet body for {name}: +{len(change.add)} "
                    f"-{len(change.remove) + len(change.expired_removals)}",
                    media_type="application/json",
                )
            )
        return out

    def rollback_artifacts(
        self, changeset: ChangeSet, current: CurrentState, plan: RollbackPlan
    ) -> list[Artifact]:
        out: list[Artifact] = []
        for name in changeset.targets:
            if name not in current.targets:
                out.append(
                    Artifact(
                        path=f"{name}.delete.txt",
                        content=f"IP set {name} was created by this change: remove its web ACL rule "
                        "reference, "
                        f"then run `aws wafv2 delete-ip-set --name {name} --scope {self.config.scope} "
                        "--id <id> --lock-token <token>`.\n",
                        description=f"How to remove the new IP set {name}",
                    )
                )
                continue
            out.append(
                Artifact(
                    path=f"{name}.update.json",
                    content=self._update_payload(
                        name,
                        current.metadata.get(name, {}),
                        current.targets[name],
                        "REFRESH_WITH_aws_wafv2_get-ip-set",
                    ),
                    description=f"UpdateIPSet body restoring the previous {len(current.targets[name])} "
                    "addresses",
                    media_type="application/json",
                )
            )
        return out
