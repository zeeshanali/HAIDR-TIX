"""Platform limits used by the adapters.

Every value cites the vendor page it was checked against (2026-12-22). Vendors change
limits; re-verify before relying on a value (tracked as ROADMAP open item OI-8).
Adapters chunk their output to stay within these limits and warn when a deployment
would exceed a hard ceiling.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Limit:
    value: int
    description: str
    verify: str
    adjustable: bool = False


# ---------------------------------------------------------------- AWS WAFv2
AWS_WAF_IPSET_MAX_ADDRESSES = Limit(
    10_000,
    "Maximum IP addresses in CIDR notation per IP set",
    "https://docs.aws.amazon.com/waf/latest/developerguide/limits.html",
)
AWS_WAF_IPSETS_PER_REGION = Limit(
    100,
    "IP sets per account per Region (default quota)",
    "https://docs.aws.amazon.com/general/latest/gr/waf.html",
    adjustable=True,
)

# ------------------------------------------------------------ Azure Firewall
AZURE_FW_IP_GROUP_MAX_ENTRIES = Limit(
    5_000,
    "IP addresses or prefixes per IP Group",
    "https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits",
)
AZURE_FW_IP_GROUPS_PER_POLICY = Limit(
    600,
    "Unique IP Groups per firewall policy",
    "https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits",
)

# ------------------------------------------------------------------ Azure WAF
AZURE_WAF_IP_VALUES_PER_CONDITION = Limit(
    600,
    "IP address ranges per match condition (540 with CRS 3.1 or lower on Application Gateway)",
    "https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits",
)
AZURE_WAF_STRING_VALUES_PER_CONDITION = Limit(
    10,
    "String match values per match condition",
    "https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits",
)
AZURE_WAF_CUSTOM_RULES_PER_POLICY = Limit(
    100,
    "Custom rules per WAF policy",
    "https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits",
)

# ----------------------------------------------------------- Google Cloud Armor
CLOUD_ARMOR_ADDRESS_GROUP_IPV4_MAX = Limit(
    150_000,
    "IPv4 ranges per address group (purpose CLOUD_ARMOR; requires Cloud Armor Enterprise)",
    "https://docs.cloud.google.com/armor/docs/address-groups-overview",
)
CLOUD_ARMOR_ADDRESS_GROUP_IPV6_MAX = Limit(
    50_000,
    "IPv6 ranges per address group (purpose CLOUD_ARMOR; requires Cloud Armor Enterprise)",
    "https://docs.cloud.google.com/armor/docs/address-groups-overview",
)
CLOUD_ARMOR_ADD_ITEMS_IPV4_PER_CALL = Limit(
    50_000,
    "IPv4 ranges per add-items/remove-items command",
    "https://docs.cloud.google.com/armor/docs/address-groups-overview",
)
CLOUD_ARMOR_ADD_ITEMS_IPV6_PER_CALL = Limit(
    20_000,
    "IPv6 ranges per add-items/remove-items command",
    "https://docs.cloud.google.com/armor/docs/address-groups-overview",
)
CLOUD_ARMOR_BASIC_RULE_MAX_RANGES = Limit(
    10,
    "IP addresses or ranges per basic match condition (--src-ip-ranges)",
    "https://docs.cloud.google.com/armor/quotas",
)

# ------------------------------------------------------ Microsoft Defender XDR
DEFENDER_INDICATORS_PER_TENANT = Limit(
    15_000,
    "Active custom indicators per tenant",
    "https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators",
)
DEFENDER_IMPORT_BATCH = Limit(
    500,
    "Indicators per portal CSV import / API import call",
    "https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage",
)

ALL_LIMITS: dict[str, Limit] = {name: value for name, value in globals().items() if isinstance(value, Limit)}
