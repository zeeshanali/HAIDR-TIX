# Azure Firewall adapter (and policy assessment)

> **Status: mock-tested** (ARM, Bicep and rule-collection JSON are checked by unit
> tests). **The KQL correlation queries are untested** against live telemetry.
> HAIDR-TIX never calls Azure APIs.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

```bash
haidr-tix adapters build --platform azure-firewall --input export.json --out ./pkg/azure-firewall
```

| File | Purpose |
| --- | --- |
| `ip-groups.json`, `ip-groups.bicep` | IP Groups (`haidr-tix-ipgroup-01`...) of at most 5,000 entries each. |
| `rule-collection-group.json` | Network rules denying traffic **to** the IP Groups (outbound and east-west), plus application rules for domains (`targetFqdns`) and, with Premium, URLs (`targetUrls`). |
| `correlation.kql` | Four standalone Log Analytics queries joining the `AZFW*` resource-specific tables with `ThreatIntelIndicators`. Run them one at a time. |

Inbound deny rules are **not** proposed. DNAT rules are processed before network
rules, so an inbound deny rule would not take effect. Block inbound sources at the WAF
or edge instead (see the Azure WAF and Cloud Armor adapters).

## Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `firewall_policy_name` | placeholder | |
| `rule_collection_group`, `rule_collection_group_priority` | `HaidrTix-ThreatIntel`, `300` | |
| `network_rule_collection_priority`, `application_rule_collection_priority` | `100`, `110` | |
| `api_version` | `2023-09-01` | Check this against the API versions available in your environment. |
| `max_entries_per_ip_group` | `5000` | |
| `premium_url_filtering` | `false` | URL rules need Premium with TLS inspection. |

## Deploy

1. Review `REVIEW.md`.
2. Deploy the IP Groups (`az deployment group create --template-file ip-groups.json`).
3. Add the rule collection group to the firewall policy through your normal change
   process. Start with `correlation.kql` and the firewall logs to see what would match.

## Policy assessment

```bash
az network firewall policy show --name <POLICY> --resource-group <RG> > firewall-policy.json
haidr-tix adapters assess azure-firewall --policy firewall-policy.json --out assessment.md
```

The assessment is read-only. Findings:

| ID | Severity | Check |
| --- | --- | --- |
| AZFW-TI-01 | high | Threat-intelligence filtering is off. |
| AZFW-TI-02 | medium | Threat intelligence is in Alert-only mode. |
| AZFW-TI-03 | low | A threat-intelligence allowlist is present (review it). |
| AZFW-IDPS-01 | medium | Not the Premium SKU: no IDPS or TLS inspection. |
| AZFW-IDPS-02 | medium | IDPS is off. |
| AZFW-IDPS-03 | low | IDPS is in Alert-only mode. |
| AZFW-DNS-01 | low | DNS proxy is off (FQDNs in network rules and DNS logs need it). |
| AZFW-TLS-01 | info | Premium without TLS inspection. |

## Not supported

- HTTP User-Agent matching (Azure Firewall cannot match headers).
- IPv6 in IP Groups (not proposed).
- Importing third-party Suricata signatures into Premium IDPS (Microsoft-managed
  signatures only). Run the HAIDR-TIX Suricata package on another sensor.
