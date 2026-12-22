"""Azure Firewall candidates and policy assessment (review-only).

What Azure Firewall can and cannot do with this intelligence:

* **IP addresses** go into IP Group candidates (ARM and Bicep), referenced by a
  reviewed network-rule collection that denies *outbound/east-west* traffic to them.
  Inbound internet traffic reaches workloads through DNAT rules, which are processed
  first: to keep these sources out of DNAT, restrict the DNAT rules' source addresses
  or use Azure WAF / NSGs instead.
* **Domains** become reviewed application-rule FQDN deny proposals.
* **URLs** need Azure Firewall Premium with TLS inspection (``targetUrls``); off by default.
* **User agents cannot be matched** by Azure Firewall. Use Azure WAF custom rules
  or Microsoft Sentinel detections for those.
* **IPv6** is not proposed (Azure Firewall IP Groups and rules are IPv4-only).
* **Premium IDPS** uses Microsoft-managed signatures. It does not import arbitrary
  third-party Suricata rules, so HAIDR-TIX does not generate IDPS signatures for it.

``assess_firewall_policy`` reviews an exported policy
(``az network firewall policy show``) for threat-intelligence and IDPS settings.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, ClassVar, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterError,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    canonical_json,
    chunked,
    register,
)
from haidr_tix.adapters.limits import AZURE_FW_IP_GROUP_MAX_ENTRIES, AZURE_FW_IP_GROUPS_PER_POLICY
from haidr_tix.domain import ExportRecord, ObservableType

ARM_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"


class AzureFirewallConfig(AdapterConfig):
    firewall_policy_name: str = Field(
        default="REPLACE_WITH_FIREWALL_POLICY", pattern=r"^[A-Za-z0-9_.-]{1,80}$"
    )
    rule_collection_group: str = Field(default="HaidrTix-ThreatIntel", pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    rule_collection_group_priority: int = Field(default=300, ge=100, le=65000)
    network_rule_collection_priority: int = Field(default=100, ge=100, le=65000)
    application_rule_collection_priority: int = Field(default=110, ge=100, le=65000)
    api_version: str = Field(default="2023-09-01", pattern=r"^\d{4}-\d{2}-\d{2}(-preview)?$")
    max_entries_per_ip_group: int = Field(
        default=AZURE_FW_IP_GROUP_MAX_ENTRIES.value, ge=1, le=AZURE_FW_IP_GROUP_MAX_ENTRIES.value
    )
    premium_url_filtering: bool = Field(
        default=False, description="Propose targetUrls (requires Premium SKU with TLS inspection)"
    )


@register
class AzureFirewallAdapter(PlatformAdapter):
    name: ClassVar[str] = "azure_firewall"
    title: ClassVar[str] = "Azure Firewall"
    mode: ClassVar[AdapterMode] = "enforcement"
    supported_types = frozenset({ObservableType.IPV4, ObservableType.DOMAIN, ObservableType.URL})
    docs_path: ClassVar[str] = "docs/integrations/azure-firewall.md"
    config_model = AzureFirewallConfig
    config: AzureFirewallConfig

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        if record.observable_type is ObservableType.URL and not self.config.premium_url_filtering:
            return (
                "URL filtering needs Azure Firewall Premium with TLS inspection (premium_url_filtering=false)"
            )
        return None

    def format_value(self, record: ExportRecord) -> str:
        if record.observable_type is ObservableType.URL:
            parts = urlsplit(record.value)
            path = parts.path + (f"?{parts.query}" if parts.query else "")
            return f"{parts.netloc}{path}"
        return record.value

    def target_for(self, record: ExportRecord) -> str:
        return {
            ObservableType.DOMAIN: "application-rule-fqdns",
            ObservableType.URL: "application-rule-urls",
        }.get(record.observable_type, "ip-groups")

    def _limit_checks(self, selected: Sequence[ExportRecord]) -> tuple[list[str], list[str]]:
        ips = sum(1 for r in selected if r.observable_type is ObservableType.IPV4)
        groups = -(-ips // self.config.max_entries_per_ip_group)
        if groups > AZURE_FW_IP_GROUPS_PER_POLICY.value:
            return [], [
                f"{groups} IP Groups needed; limit is {AZURE_FW_IP_GROUPS_PER_POLICY.value} per policy"
            ]
        warn = [f"{ips} IPs split across {groups} IP Groups"] if groups > 1 else []
        return warn, []

    def ip_group_name(self, index: int) -> str:
        return f"{self.config.name_prefix}-ipgroup-{index + 1:02d}"

    # --------------------------------------------------------------- build
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        cfg = self.config
        entries = []
        ip_records = sorted(
            (r for r in selected if r.observable_type is ObservableType.IPV4), key=lambda r: r.value
        )
        groups: list[tuple[str, list[str]]] = []
        for index, chunk in enumerate(chunked(ip_records, cfg.max_entries_per_ip_group)):
            name = self.ip_group_name(index)
            values = []
            for r in chunk:
                e = self.make_entry(r)
                e.target = name
                entries.append(e)
                values.append(e.platform_value)
            groups.append((name, sorted(values)))
        fqdns, urls = [], []
        for r in selected:
            if r.observable_type is ObservableType.DOMAIN:
                e = self.make_entry(r)
                entries.append(e)
                fqdns.append(e.platform_value)
            elif r.observable_type is ObservableType.URL:
                e = self.make_entry(r, note="Premium TLS inspection required")
                entries.append(e)
                urls.append(e.platform_value)
        artifacts: list[Artifact] = []
        if groups:
            artifacts.append(self._ip_groups_arm(groups))
            artifacts.append(self._ip_groups_bicep(groups))
        if groups or fqdns or urls:
            artifacts.append(self._rule_collection_group(groups, sorted(fqdns), sorted(urls)))
        artifacts.append(
            Artifact(
                path="correlation.kql",
                content=CORRELATION_KQL,
                description="KQL correlating Azure Firewall logs with Sentinel ThreatIntelIndicators "
                "(untested)",
            )
        )
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            limits={
                "entries_per_ip_group": f"{cfg.max_entries_per_ip_group} (verify: "
                "{AZURE_FW_IP_GROUP_MAX_ENTRIES.verify})",
                "ip_groups_per_policy": str(AZURE_FW_IP_GROUPS_PER_POLICY.value),
            },
            warnings=[
                "Network-rule denies apply to traffic traversing the firewall (outbound/east-west). DNAT "
                "rules "
                "are processed first: restrict DNAT source addresses separately for inbound blocking.",
                "User-agent indicators cannot be enforced by Azure Firewall; see the azure_waf adapter.",
            ],
        )

    def _ip_groups_arm(self, groups: list[tuple[str, list[str]]]) -> Artifact:
        template = {
            "$schema": ARM_SCHEMA,
            "contentVersion": "1.0.0.0",
            "parameters": {"location": {"type": "string", "defaultValue": "[resourceGroup().location]"}},
            "resources": [
                {
                    "type": "Microsoft.Network/ipGroups",
                    "apiVersion": self.config.api_version,
                    "name": name,
                    "location": "[parameters('location')]",
                    "tags": {"managed-by": "haidr-tix"},
                    "properties": {"ipAddresses": values},
                }
                for name, values in groups
            ],
        }
        return Artifact(
            path="ip-groups.json",
            content=canonical_json(template),
            description=f"ARM template: {len(groups)} IP Group(s) (verify apiVersion "
            f"{self.config.api_version})",
            media_type="application/json",
        )

    def _ip_groups_bicep(self, groups: list[tuple[str, list[str]]]) -> Artifact:
        lines = [
            "// HAIDR-TIX IP Group candidates: REVIEW BEFORE DEPLOYING",
            "param location string = resourceGroup().location",
            "",
        ]
        for i, (name, values) in enumerate(groups):
            lines += [
                f"resource ipGroup{i + 1} 'Microsoft.Network/ipGroups@{self.config.api_version}' = {{",
                f"  name: '{name}'",
                "  location: location",
                "  tags: { 'managed-by': 'haidr-tix' }",
                "  properties: {",
                "    ipAddresses: [",
                *[f"      '{v}'" for v in values],
                "    ]",
                "  }",
                "}",
                "",
            ]
        return Artifact(
            path="ip-groups.bicep", content="\n".join(lines), description="Bicep equivalent of ip-groups.json"
        )

    def _rule_collection_group(
        self, groups: list[tuple[str, list[str]]], fqdns: list[str], urls: list[str]
    ) -> Artifact:
        cfg = self.config
        group_refs = [f"[resourceId('Microsoft.Network/ipGroups', '{name}')]" for name, _ in groups]
        collections: list[dict[str, Any]] = []
        if group_refs:
            collections.append(
                {
                    "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                    "name": "HaidrTix-Deny-Network",
                    "priority": cfg.network_rule_collection_priority,
                    "action": {"type": "Deny"},
                    "rules": [
                        {
                            "ruleType": "NetworkRule",
                            "name": "deny-to-threat-intel-ips",
                            "ipProtocols": ["Any"],
                            "sourceAddresses": ["*"],
                            "destinationIpGroups": group_refs,
                            "destinationPorts": ["*"],
                        }
                    ],
                }
            )
        app_rules: list[dict[str, Any]] = []
        protocols = [{"protocolType": "Http", "port": 80}, {"protocolType": "Https", "port": 443}]
        if fqdns:
            app_rules.append(
                {
                    "ruleType": "ApplicationRule",
                    "name": "deny-threat-intel-fqdns",
                    "sourceAddresses": ["*"],
                    "protocols": protocols,
                    "targetFqdns": fqdns,
                }
            )
        if urls:
            app_rules.append(
                {
                    "ruleType": "ApplicationRule",
                    "name": "deny-threat-intel-urls",
                    "sourceAddresses": ["*"],
                    "protocols": [{"protocolType": "Https", "port": 443}],
                    "targetUrls": urls,
                    "terminateTLS": True,
                }
            )
        if app_rules:
            collections.append(
                {
                    "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                    "name": "HaidrTix-Deny-Application",
                    "priority": cfg.application_rule_collection_priority,
                    "action": {"type": "Deny"},
                    "rules": app_rules,
                }
            )
        template = {
            "$schema": ARM_SCHEMA,
            "contentVersion": "1.0.0.0",
            "resources": [
                {
                    "type": "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
                    "apiVersion": cfg.api_version,
                    "name": f"{cfg.firewall_policy_name}/{cfg.rule_collection_group}",
                    "dependsOn": group_refs,
                    "properties": {
                        "priority": cfg.rule_collection_group_priority,
                        "ruleCollections": collections,
                    },
                }
            ],
        }
        return Artifact(
            path="rule-collection-group.json",
            content=canonical_json(template),
            description="Reviewed deny rule collection group (network + application rules)",
            media_type="application/json",
        )

    def deployment_steps(self) -> list[str]:
        return [
            "Review ip-groups.json / ip-groups.bicep and rule-collection-group.json.",
            "Run `haidr-tix adapters assess azure-firewall --policy policy.json` on an export of the policy "
            "(`az network firewall policy show -g <rg> -n <policy> > policy.json`) and fix findings first.",
            "Deploy the IP Groups, then the rule collection group, to a staging firewall policy.",
            "Monitor AZFWNetworkRule / AZFWApplicationRule deny hits with correlation.kql before production.",
            "Re-run diff daily; IP Groups have no native expiry.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Delete or disable the HaidrTix rule collection group (fast, stops all HAIDR-TIX denies).",
            "Restore IP Group contents from rollback.json (redeploy the previous ipAddresses).",
            "Remove IP Groups created by this package once no rule references them.",
        ]


# -------------------------------------------------------------- assessment
class Finding(BaseModel):
    id: str
    severity: Literal["high", "medium", "low", "info"]
    title: str
    detail: str
    recommendation: str


class FirewallAssessment(BaseModel):
    policy_name: str | None = None
    sku_tier: str | None = None
    threat_intel_mode: str | None = None
    threat_intel_allowlist: dict[str, list[str]] = Field(default_factory=dict)
    idps_mode: str | None = None
    dns_proxy_enabled: bool | None = None
    tls_inspection_configured: bool = False
    findings: list[Finding] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    def to_markdown(self) -> str:
        lines = [
            "# Azure Firewall policy assessment (HAIDR-TIX)",
            "",
            f"- Policy: {_shown(self.policy_name)}",
            f"- SKU tier: {_shown(self.sku_tier)}",
            f"- Threat-intelligence mode: {_shown(self.threat_intel_mode)}",
            f"- IDPS mode: {_shown(self.idps_mode)}",
            f"- DNS proxy enabled: {_shown(self.dns_proxy_enabled)}",
            f"- TLS inspection configured: {_shown(self.tls_inspection_configured)}",
            "",
            "## Findings",
            "",
        ]
        for f in self.findings:
            lines += [
                f"### [{f.severity.upper()}] {f.id}: {f.title}",
                "",
                f.detail,
                "",
                f"**Recommendation:** {f.recommendation}",
                "",
            ]
        if not self.findings:
            lines.append("No findings.\n")
        lines += ["## Notes", "", *[f"- {n}" for n in self.notes], ""]
        return "\n".join(lines)


def _shown(value: Any) -> str:
    return "not set in the export" if value is None else str(value)


def _get(doc: Mapping[str, Any], *keys: str) -> Any:
    """Look a key up at top level or under ``properties`` (ARM vs az CLI output)."""
    raw = doc.get("properties")
    props: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    for k in keys:
        if k in doc:
            return doc[k]
        if k in props:
            return props[k]
    return None


def assess_firewall_policy(policy: Any) -> FirewallAssessment:
    """Assess an exported Azure Firewall policy document. Pure function: no API calls."""
    if not isinstance(policy, Mapping):
        raise AdapterError("azure_firewall: the policy export must be a JSON object")
    sku = _get(policy, "sku")
    tier = sku.get("tier") if isinstance(sku, Mapping) else None
    ti_mode = _get(policy, "threatIntelMode")
    allow = _get(policy, "threatIntelWhitelist", "threatIntelAllowlist") or {}
    idps = _get(policy, "intrusionDetection") or {}
    idps_mode = idps.get("mode") if isinstance(idps, Mapping) else None
    dns = _get(policy, "dnsSettings") or {}
    dns_proxy = dns.get("enableProxy") if isinstance(dns, Mapping) else None
    tls = _get(policy, "transportSecurity")
    a = FirewallAssessment(
        policy_name=_get(policy, "name"),
        sku_tier=tier,
        threat_intel_mode=ti_mode,
        threat_intel_allowlist={
            "ipAddresses": list(allow.get("ipAddresses") or []) if isinstance(allow, Mapping) else [],
            "fqdns": list(allow.get("fqdns") or []) if isinstance(allow, Mapping) else [],
        },
        idps_mode=idps_mode,
        dns_proxy_enabled=dns_proxy,
        tls_inspection_configured=bool(tls),
    )
    f = a.findings
    mode = (ti_mode or "").lower()
    if mode in ("", "off"):
        f.append(
            Finding(
                id="AZFW-TI-01",
                severity="high",
                title="Threat-intelligence filtering is off",
                detail=f"threatIntelMode is {ti_mode!r}.",
                recommendation="Set threatIntelMode to Alert, then Deny after reviewing AZFWThreatIntel.",
            )
        )
    elif mode == "alert":
        f.append(
            Finding(
                id="AZFW-TI-02",
                severity="medium",
                title="Threat-intelligence mode is Alert only",
                detail="Microsoft threat-intelligence matches are logged but not blocked.",
                recommendation="Review AZFWThreatIntel hits and move to Alert and deny (Deny).",
            )
        )
    if a.threat_intel_allowlist["ipAddresses"] or a.threat_intel_allowlist["fqdns"]:
        n = len(a.threat_intel_allowlist["ipAddresses"]) + len(a.threat_intel_allowlist["fqdns"])
        f.append(
            Finding(
                id="AZFW-TI-03",
                severity="low",
                title="Threat-intelligence allowlist is in use",
                detail=f"{n} allowlisted entries bypass threat-intelligence filtering.",
                recommendation="Review each allowlisted entry and remove stale ones.",
            )
        )
    if (tier or "").lower() != "premium":
        f.append(
            Finding(
                id="AZFW-IDPS-01",
                severity="medium",
                title="IDPS is unavailable (not Premium SKU)",
                detail=f"SKU tier is {tier!r}; IDPS and TLS inspection require Azure Firewall Premium.",
                recommendation="Evaluate Premium for IDPS on east-west and outbound traffic.",
            )
        )
    elif (idps_mode or "off").lower() == "off":
        f.append(
            Finding(
                id="AZFW-IDPS-02",
                severity="medium",
                title="IDPS is off",
                detail="Premium SKU without intrusion detection enabled.",
                recommendation="Enable IDPS in Alert mode, then Alert and deny after tuning.",
            )
        )
    elif (idps_mode or "").lower() == "alert":
        f.append(
            Finding(
                id="AZFW-IDPS-03",
                severity="low",
                title="IDPS is Alert only",
                detail="Signature matches are logged but not blocked.",
                recommendation="Move to Alert and deny (Deny) after reviewing AZFWIdpsSignature.",
            )
        )
    if dns_proxy is not True:
        f.append(
            Finding(
                id="AZFW-DNS-01",
                severity="low",
                title="DNS proxy is not enabled",
                detail="FQDNs in network rules and DNS query logging (AZFWDnsQuery) need DNS proxy.",
                recommendation="Enable DNS proxy and point workloads at the firewall for DNS.",
            )
        )
    if (tier or "").lower() == "premium" and not tls:
        f.append(
            Finding(
                id="AZFW-TLS-01",
                severity="info",
                title="TLS inspection is not configured",
                detail="URL filtering and IDPS on encrypted traffic need TLS inspection.",
                recommendation="Configure transportSecurity with a Key Vault CA certificate if appropriate.",
            )
        )
    a.notes = [
        "Premium IDPS uses Microsoft-managed signatures; arbitrary third-party Suricata signatures cannot be "
        "imported. Use HAIDR-TIX Suricata/Sentinel packages on other sensors instead.",
        "Azure Firewall cannot match HTTP User-Agent values; apply user-agent indicators with Azure WAF "
        "custom rules and Sentinel detections.",
        "Microsoft's built-in threat-intelligence feed is separate from HAIDR-TIX intelligence; use both.",
        "This assessment reads an exported document only. It makes no API calls and changes nothing.",
    ]
    return a


_TI_LET = """let ti = ThreatIntelIndicators
    | summarize arg_max(TimeGenerated, *) by Id
    | where IsActive == true and Revoked == false and IsDeleted == false
    | where isnull(ValidUntil) or ValidUntil > now()
    | where Confidence >= 50
    | project Id, ObservableKey, ObservableValue, Confidence, Tags;"""

_QUERIES = {
    "Network rule traffic to or from threat-intelligence IPs": """let lookback = 1d;
{ti}
let ti_ip = ti | where ObservableKey in ("ipv4-addr:value", "ipv6-addr:value");
union
    (AZFWNetworkRule | where TimeGenerated > ago(lookback) | extend Ip = DestinationIp, Direction = "to"),
    (AZFWNetworkRule | where TimeGenerated > ago(lookback) | extend Ip = SourceIp, Direction = "from")
| join kind=inner (ti_ip) on $left.Ip == $right.ObservableValue
| project TimeGenerated, Direction, SourceIp, DestinationIp, DestinationPort, Protocol, Action, Policy,
    RuleCollection, Rule, TiId = Id, Confidence""",
    "Application rule requests to threat-intelligence domains": """let lookback = 1d;
{ti}
let ti_domain = ti | where ObservableKey == "domain-name:value";
AZFWApplicationRule
| where TimeGenerated > ago(lookback)
| extend FqdnNorm = tolower(Fqdn)
| join kind=inner (ti_domain) on $left.FqdnNorm == $right.ObservableValue
| project TimeGenerated, SourceIp, Fqdn, TargetUrl, Action, Policy, RuleCollection, Rule,
    TiId = Id, Confidence""",
    "DNS queries for threat-intelligence domains (needs DNS proxy)": """let lookback = 1d;
{ti}
let ti_domain = ti | where ObservableKey == "domain-name:value";
AZFWDnsQuery
| where TimeGenerated > ago(lookback)
| extend QueryNameNorm = trim_end(@"\\.", tolower(QueryName))
| join kind=inner (ti_domain) on $left.QueryNameNorm == $right.ObservableValue
| project TimeGenerated, SourceIp, QueryName, QueryType, ResponseCode, TiId = Id, Confidence""",
    "Microsoft TI and IDPS hits, flagged when the source is also in HAIDR-TIX": """let lookback = 1d;
{ti}
let ti_ip = ti | where ObservableKey in ("ipv4-addr:value", "ipv6-addr:value");
union AZFWThreatIntel, AZFWIdpsSignature
| where TimeGenerated > ago(lookback)
| summarize Hits = count(), Actions = make_set(Action, 5) by SourceIp, DestinationIp, Type
| join kind=leftouter (ti_ip) on $left.SourceIp == $right.ObservableValue
| extend AlsoInHaidrTix = isnotempty(Id)""",
}

CORRELATION_KQL = (
    "// HAIDR-TIX: correlate Azure Firewall resource-specific logs with threat intelligence.\n"
    "// Requires Azure Firewall diagnostic settings in resource-specific mode (AZFW* tables) and the\n"
    "// Threat Intelligence - TAXII connector populating ThreatIntelIndicators.\n"
    "// Each block below is a separate query: run them one at a time.\n"
    "// STATUS: statically written, not yet validated against live telemetry.\n\n"
    + "\n\n".join(
        f"// ---- Query {i}: {title}\n" + body.replace("{ti}", _TI_LET)
        for i, (title, body) in enumerate(_QUERIES.items(), 1)
    )
    + "\n"
)
