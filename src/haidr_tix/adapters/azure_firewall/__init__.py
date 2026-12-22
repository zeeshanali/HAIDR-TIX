"""Azure Firewall adapter and policy assessment (review-only)."""

from haidr_tix.adapters.azure_firewall.adapter import (
    AzureFirewallAdapter,
    AzureFirewallConfig,
    FirewallAssessment,
    assess_firewall_policy,
)

__all__ = ["AzureFirewallAdapter", "AzureFirewallConfig", "FirewallAssessment", "assess_firewall_policy"]
