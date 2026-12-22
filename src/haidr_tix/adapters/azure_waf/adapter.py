"""Azure WAF custom-rule candidates (review-only).

Targets Application Gateway WAF policies and Azure Front Door WAF policies.
Generated rules use the **Log** action by default. A separate Block variant is
written for promotion after review.

When the operator supplies an exported policy (``--current policy.json``), the
HAIDR-TIX rules are merged into it:

* every existing managed rule set, exclusion, policy setting and non-HAIDR custom
  rule is preserved unchanged (verified with a SHA-256 of the preserved parts);
* earlier HAIDR-TIX rules (names starting with ``rule_name_prefix``) are replaced;
* priorities are allocated around the priorities already in use.

User-agent indicators belong here (and in Sentinel detections): Azure Firewall cannot
match HTTP headers.
"""

from __future__ import annotations

import copy
import hashlib
import json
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
    canonical_json,
    chunked,
    register,
)
from haidr_tix.adapters.limits import (
    AZURE_WAF_CUSTOM_RULES_PER_POLICY,
    AZURE_WAF_IP_VALUES_PER_CONDITION,
    AZURE_WAF_STRING_VALUES_PER_CONDITION,
)
from haidr_tix.domain import ExportRecord, ObservableType

APPGW_MAX_PRIORITY = 100
TARGETS = ("ipv4", "ipv6", "ua-exact", "ua-prefix")


class AzureWafConfig(AdapterConfig):
    target: Literal["application_gateway", "front_door"] = "application_gateway"
    rule_name_prefix: str = Field(default="HaidrTix", pattern=r"^[A-Za-z][A-Za-z0-9]{1,40}$")
    priority_start: int = Field(default=10, ge=1, le=10000)
    action: Literal["Log", "Block"] = "Log"
    front_door_ip_variable: Literal["RemoteAddr", "SocketAddr"] = "RemoteAddr"
    max_ip_values_per_condition: int = Field(
        default=AZURE_WAF_IP_VALUES_PER_CONDITION.value, ge=1, le=AZURE_WAF_IP_VALUES_PER_CONDITION.value
    )
    max_string_values_per_condition: int = Field(
        default=AZURE_WAF_STRING_VALUES_PER_CONDITION.value,
        ge=1,
        le=AZURE_WAF_STRING_VALUES_PER_CONDITION.value,
    )


@register
class AzureWafAdapter(PlatformAdapter):
    name: ClassVar[str] = "azure_waf"
    title: ClassVar[str] = "Azure WAF (Application Gateway / Front Door)"
    mode: ClassVar[AdapterMode] = "enforcement"
    supported_types = frozenset({ObservableType.IPV4, ObservableType.IPV6, ObservableType.USER_AGENT})
    docs_path: ClassVar[str] = "docs/integrations/azure-waf.md"
    config_model = AzureWafConfig
    config: AzureWafConfig

    @classmethod
    def _check_config(cls, cfg: Any) -> list[str]:
        if cfg.target == "application_gateway" and cfg.priority_start > APPGW_MAX_PRIORITY:
            return [f"Application Gateway custom rule priorities must be 1-{APPGW_MAX_PRIORITY}"]
        return []

    # ------------------------------------------------------------ helpers
    def target_for(self, record: ExportRecord) -> str:
        if record.observable_type is ObservableType.USER_AGENT:
            return "ua-prefix" if record.value.endswith("*") else "ua-exact"
        return "ipv6" if record.observable_type is ObservableType.IPV6 else "ipv4"

    def format_value(self, record: ExportRecord) -> str:
        if record.observable_type is ObservableType.USER_AGENT:
            return record.value.rstrip("*").lower()  # matched with the Lowercase transform
        return record.value

    def _per_condition(self, target: str) -> int:
        if target.startswith("ua"):
            return self.config.max_string_values_per_condition
        return self.config.max_ip_values_per_condition

    def _rules_needed(self, groups: Mapping[str, Sequence[str]]) -> int:
        return sum(-(-len(v) // self._per_condition(t)) for t, v in groups.items() if v)

    def _limit_checks(self, selected: Sequence[ExportRecord]) -> tuple[list[str], list[str]]:
        groups: dict[str, list[str]] = {t: [] for t in TARGETS}
        for r in selected:
            groups[self.target_for(r)].append(r.value)
        needed = self._rules_needed(groups)
        if needed > AZURE_WAF_CUSTOM_RULES_PER_POLICY.value:
            return [], [
                f"{needed} custom rules needed; limit is {AZURE_WAF_CUSTOM_RULES_PER_POLICY.value} per policy"
            ]
        return ([f"{needed} custom rules will be generated"] if needed > 20 else []), []

    # ------------------------------------------------------------- rules
    def _condition(self, target: str, values: list[str]) -> dict[str, Any]:
        is_ua = target.startswith("ua")
        operator = "IPMatch" if not is_ua else ("BeginsWith" if target == "ua-prefix" else "Equal")
        if self.config.target == "application_gateway":
            variable: dict[str, Any] = (
                {"variableName": "RequestHeaders", "selector": "User-Agent"}
                if is_ua
                else {"variableName": "RemoteAddr"}
            )
            return {
                "matchVariables": [variable],
                "operator": operator,
                "negationConditon": False,  # sic: the ARM property name is spelled this way
                "matchValues": values,
                "transforms": ["Lowercase"] if is_ua else [],
            }
        cond: dict[str, Any] = {
            "matchVariable": "RequestHeader" if is_ua else self.config.front_door_ip_variable,
            "operator": operator,
            "negateCondition": False,
            "matchValue": values,
            "transforms": ["Lowercase"] if is_ua else [],
        }
        if is_ua:
            cond["selector"] = "User-Agent"
        return cond

    def _rule(self, name: str, priority: int, action: str, condition: dict[str, Any]) -> dict[str, Any]:
        if self.config.target == "application_gateway":
            return {
                "name": name,
                "priority": priority,
                "ruleType": "MatchRule",
                "action": action,
                "state": "Enabled",
                "matchConditions": [condition],
            }
        return {
            "name": name,
            "priority": priority,
            "enabledState": "Enabled",
            "ruleType": "MatchRule",
            "action": action,
            "matchConditions": [condition],
        }

    def generate_rules(
        self, desired: Mapping[str, Sequence[str]], action: str, used_priorities: set[int] | None = None
    ) -> list[dict[str, Any]]:
        """Build HAIDR-TIX custom rules, allocating priorities around ``used_priorities``."""
        used = set(used_priorities or ())
        suffix = {"ipv4": "Ip4", "ipv6": "Ip6", "ua-exact": "UaEq", "ua-prefix": "UaPre"}
        rules: list[dict[str, Any]] = []
        priority = self.config.priority_start
        for target in TARGETS:
            values = sorted(set(desired.get(target, [])))
            for n, chunk in enumerate(chunked(values, self._per_condition(target)), 1):
                while priority in used:
                    priority += 1
                if self.config.target == "application_gateway" and priority > APPGW_MAX_PRIORITY:
                    raise AdapterError(
                        f"azure_waf: no free Application Gateway priority (1-{APPGW_MAX_PRIORITY}) left"
                    )
                name = f"{self.config.rule_name_prefix}{suffix[target]}{n:02d}"
                rules.append(self._rule(name, priority, action, self._condition(target, chunk)))
                used.add(priority)
                priority += 1
        return rules

    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        entries = [self.make_entry(r) for r in selected]
        desired: dict[str, list[str]] = {t: [] for t in TARGETS}
        for e in entries:
            desired[e.target].append(e.platform_value)
        artifacts: list[Artifact] = []
        if entries:
            for action in sorted({self.config.action, "Block"}):
                rules = self.generate_rules(desired, action)
                artifacts.append(
                    Artifact(
                        path=f"custom-rules.{action.lower()}.json",
                        content=canonical_json(rules),
                        description=f"{len(rules)} custom rules ({self.config.target}) with {action} action"
                        + (" (promote only after Log-mode review)" if action == "Block" else ""),
                        media_type="application/json",
                    )
                )
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            limits={
                "ip_values_per_condition": f"{self.config.max_ip_values_per_condition} "
                f"(540 with CRS 3.1 or lower; verify: {AZURE_WAF_IP_VALUES_PER_CONDITION.verify})",
                "string_values_per_condition": str(self.config.max_string_values_per_condition),
                "custom_rules_per_policy": str(AZURE_WAF_CUSTOM_RULES_PER_POLICY.value),
            },
        )

    # -------------------------------------------------------- policy merge
    def _custom_rules_ref(self, policy: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Return (container, key) holding the custom rule list in an exported policy."""
        props = policy.get("properties")
        container: dict[str, Any] = props if isinstance(props, dict) else policy
        if self.config.target == "application_gateway":
            container.setdefault("customRules", [])
            if not isinstance(container["customRules"], list):
                raise AdapterError("azure_waf: customRules must be a list in an Application Gateway policy")
            return container, "customRules"
        cr = container.setdefault("customRules", {})
        if not isinstance(cr, dict):
            raise AdapterError("azure_waf: customRules must be an object with 'rules' in a Front Door policy")
        cr.setdefault("rules", [])
        if not isinstance(cr["rules"], list):
            raise AdapterError("azure_waf: customRules.rules must be a list")
        return cr, "rules"

    def _is_haidr(self, rule: Mapping[str, Any]) -> bool:
        return str(rule.get("name", "")).startswith(self.config.rule_name_prefix)

    def _preserved_digest(self, policy: dict[str, Any]) -> str:
        """SHA-256 over everything except the HAIDR-TIX custom rules."""
        clone = copy.deepcopy(policy)
        container, key = self._custom_rules_ref(clone)
        container[key] = [r for r in container[key] if not self._is_haidr(r)]
        return hashlib.sha256(json.dumps(clone, sort_keys=True).encode()).hexdigest()

    def merge_into_policy(
        self, policy: Mapping[str, Any], desired: Mapping[str, Sequence[str]], action: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Merge HAIDR-TIX rules into an exported policy; returns (merged policy, report)."""
        if not isinstance(policy, Mapping):
            raise AdapterError("azure_waf: the policy export must be a JSON object")
        original = copy.deepcopy(dict(policy))
        before = self._preserved_digest(original)
        merged = copy.deepcopy(original)
        container, key = self._custom_rules_ref(merged)
        kept = [r for r in container[key] if not self._is_haidr(r)]
        replaced = [r.get("name") for r in container[key] if self._is_haidr(r)]
        used = {int(r["priority"]) for r in kept if isinstance(r.get("priority"), int)}
        new_rules = self.generate_rules(desired, action, used)
        if len(kept) + len(new_rules) > AZURE_WAF_CUSTOM_RULES_PER_POLICY.value:
            raise AdapterError(
                f"azure_waf: {len(kept) + len(new_rules)} custom rules exceed the "
                f"{AZURE_WAF_CUSTOM_RULES_PER_POLICY.value}-rule policy limit"
            )
        container[key] = kept + new_rules
        after = self._preserved_digest(merged)
        if before != after:  # pragma: no cover - defensive: merge must never alter other settings
            raise AdapterError("azure_waf: merge would alter managed rules or other settings; aborted")
        report = {
            "action": action,
            "preserved_sha256": after,
            "preserved_custom_rules": [r.get("name") for r in kept],
            "replaced_haidr_rules": replaced,
            "new_haidr_rules": [r["name"] for r in new_rules],
            "priorities_in_use_before": sorted(used),
        }
        return merged, report

    # -------------------------------------------------------- current state
    def parse_current_state(self, data: Any) -> CurrentState:
        """Accept an exported WAF policy; current values come from existing HAIDR-TIX rules."""
        if not isinstance(data, Mapping) or ("properties" not in data and "customRules" not in data):
            return super().parse_current_state(data)
        policy = copy.deepcopy(dict(data))
        container, key = self._custom_rules_ref(copy.deepcopy(policy))
        targets: dict[str, set[str]] = {t: set() for t in TARGETS}
        for rule in container[key]:
            if not self._is_haidr(rule):
                continue
            for cond in rule.get("matchConditions", []):
                values = cond.get("matchValues", cond.get("matchValue", []))
                op = cond.get("operator")
                variable = cond.get("matchVariable") or (cond.get("matchVariables") or [{}])[0].get(
                    "variableName"
                )
                if op == "IPMatch":
                    for v in values:
                        targets["ipv6" if ":" in str(v) else "ipv4"].add(str(v))
                elif variable in ("RequestHeader", "RequestHeaders"):
                    targets["ua-prefix" if op == "BeginsWith" else "ua-exact"].update(
                        str(v).lower() for v in values
                    )
        return CurrentState(
            targets={t: sorted(v) for t, v in targets.items() if v},
            metadata={"policy": policy},
        )

    def changeset_artifacts(self, proposal: Proposal, current: CurrentState, cs: ChangeSet) -> list[Artifact]:
        policy = current.metadata.get("policy")
        if not isinstance(policy, Mapping):
            return []
        desired = {t: c.final for t, c in cs.targets.items()}
        out = []
        for action in sorted({self.config.action, "Block"}):
            merged, report = self.merge_into_policy(policy, desired, action)
            out.append(
                Artifact(
                    path=f"policy.merged.{action.lower()}.json",
                    content=canonical_json(merged),
                    description=f"Exported policy with HAIDR-TIX rules ({action}); all other settings "
                    "preserved",
                    media_type="application/json",
                )
            )
            out.append(
                Artifact(
                    path=f"merge-report.{action.lower()}.json",
                    content=canonical_json(report),
                    description="What was preserved/replaced and the digest of preserved settings",
                    media_type="application/json",
                )
            )
        return out

    def deployment_steps(self) -> list[str]:
        return [
            "Export the WAF policy (`az network application-gateway waf-policy show` or "
            "`az network front-door waf-policy show`) and run `haidr-tix adapters build --platform azure_waf "
            "--current policy.json` to merge without touching managed rules.",
            "Deploy changeset/policy.merged.log.json first (Log action) to a staging policy.",
            "Review WAF logs (AGWFirewallLogs / FrontDoor WebApplicationFirewallLog) for matches and false "
            "positives.",
            "Promote to policy.merged.block.json only after review; managed rule sets are unchanged in both "
            "files.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Redeploy the exported policy saved in rollback.json (snapshot) to restore the previous rules.",
            "Quick mitigation: set the HaidrTix* custom rules to Disabled (state / enabledState).",
        ]
