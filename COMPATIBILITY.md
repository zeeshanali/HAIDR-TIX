# Platform compatibility

HAIDR-TIX turns governed threat intelligence into **review packages** for security
platforms. An adapter writes files (rules, lists, templates, a `REVIEW.md`, a
`proposal.json` and `SHA256SUMS`). It never calls a platform API and never changes a
platform. A person reviews each package and deploys it through their own change control.
Write mode is off, and `apply` refuses even when someone turns it on.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>).

## Test status labels

| Label | Meaning |
| --- | --- |
| **mock-tested** | Automated tests check the generated files against synthetic data and the vendor's documented formats. Nobody has deployed them to a live platform yet. |
| **untested** | Written from vendor documentation; only checked to render. |
| **live-validated** | Deployed and observed on a live platform. **No adapter has this label yet.** |

Report a live result (good or bad) through an issue so the label can change. See
[ROADMAP.md](ROADMAP.md).

## Adapters

| Adapter (`--platform`) | Mode | Output | Status | Guide |
| --- | --- | --- | --- | --- |
| `aws-waf` | enforcement | CreateIPSet / UpdateIPSet JSON, Count and Block rule JSON, `aws` CLI script | mock-tested | [aws-waf.md](docs/integrations/aws-waf.md) |
| `azure-firewall` | enforcement | IP Groups (ARM + Bicep), rule collection group, KQL correlation; policy assessment | mock-tested (KQL: untested) | [azure-firewall.md](docs/integrations/azure-firewall.md) |
| `azure-waf` | enforcement | Custom rules (Log and Block), exported policy merged with managed rules preserved | mock-tested | [azure-waf.md](docs/integrations/azure-waf.md) |
| `cloud-armor` | enforcement | Address groups, preview and enforce rules, `gcloud` script; basic-rule fallback | mock-tested | [cloud-armor.md](docs/integrations/cloud-armor.md) |
| `defender-xdr` | detection | Custom-indicator CSV imports (Audit), separate Block-candidate CSVs | mock-tested | [defender-xdr.md](docs/integrations/defender-xdr.md) |
| `elastic` | detection | ECS `threat.indicator` NDJSON, index template, indicator-match rules (disabled) | mock-tested | [elastic.md](docs/integrations/elastic.md) |
| `generic` | export | JSON, CSV, plain-text lists (enforcement-eligible only) | mock-tested | [generic.md](docs/integrations/generic.md) |
| `misp` | export | MISP event JSON and a static MISP feed | mock-tested | [misp.md](docs/integrations/misp.md) |
| `opencti` | export | TAXII ingestion settings (paused) and a STIX 2.1 bundle | mock-tested | [opencti.md](docs/integrations/opencti.md) |
| `splunk` | detection | Splunk app: lookups, transforms, macros, CIM searches (disabled) | mock-tested | [splunk.md](docs/integrations/splunk.md) |
| `suricata` | detection | Alert rules, datasets, hash lists, `suricata.yaml` snippet | mock-tested | [suricata.md](docs/integrations/suricata.md) |
| `wazuh` | detection | CDB lists, custom rules (alert only), `ossec.conf` snippet, log simulation | mock-tested | [wazuh.md](docs/integrations/wazuh.md) |

Microsoft Sentinel has its own adapter and guide: [docs/integrations/SENTINEL.md](docs/integrations/SENTINEL.md).

## Observable support

✓ supported · — not supported (excluded with a reason in `REVIEW.md`)

| Adapter | IPv4 | IPv6 | CIDR | Domain | URL | File hashes | User agent | STIX pattern |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| aws-waf | ✓ | ✓ | ✓ | — | — | — | — | — |
| azure-firewall | ✓ | — | ✓ | ✓ (application rules) | Premium only (`premium_url_filtering`) | — | — | — |
| azure-waf | ✓ | ✓ | ✓ | — | — | — | ✓ exact and prefix | — |
| cloud-armor | ✓ | ✓ | ✓ | — | — | — | — | — |
| defender-xdr | ✓ public only | ✓ public only | — | ✓ | ✓ | SHA-1, SHA-256 | — | — |
| elastic | ✓ | ✓ | up to 256 addresses (expanded) | ✓ | ✓ | MD5, SHA-1, SHA-256, SHA-512 | — | — |
| generic | ✓ | ✓ | ✓ | ✓ | ✓ | all | ✓ | ✓ |
| misp | ✓ | ✓ | ✓ | ✓ | ✓ | all | ✓ | ✓ |
| opencti | ✓ | ✓ | ✓ | ✓ | ✓ | all | ✓ | ✓ |
| splunk | ✓ | ✓ | ✓ (CIDR lookup) | ✓ | ✓ | all | ✓ exact and prefix | — |
| suricata | ✓ | ✓ | ✓ | ✓ exact name | `http://` only | MD5, SHA-1, SHA-256 | ✓ exact and prefix | — |
| wazuh | ✓ | ✓ | up to 256 addresses (expanded) | ✓ (Sysmon DNS) | — | MD5, SHA-1, SHA-256 | — | — |

## Selection gates

Every adapter applies these checks in order. Each excluded record is listed in
`REVIEW.md` with its reason.

1. Revoked, expired, or not `active` → excluded and proposed for **removal**.
2. Not approved → excluded. Approval comes from an analyst or from the auto-approval policy ([SOURCE_GOVERNANCE.md](docs/SOURCE_GOVERNANCE.md#automatic-approval)); the package itself is still reviewed by a person before deployment. Rejected and false-positive records are also proposed for removal.
3. TLP above `max_tlp` (default `amber+strict`) → excluded. TLP:RED needs an explicit opt-in.
4. Observable type the platform cannot express → excluded.
5. Mode gate:

| Mode | Minimum confidence | Tier | Flags excluded |
| --- | --- | --- | --- |
| enforcement | 80 | `high` only | every enforcement-blocking flag (`non_routable`, `documentation_address`, `reserved_name`, `cidr_requires_review`, `protected`, `shared_infrastructure`, `generic_user_agent`, `legitimate_scanner`, `complex_pattern`) |
| detection | 50 | any | `protected`, `non_routable`, `documentation_address`, `reserved_name`, `generic_user_agent`, `legitimate_scanner` |
| export | 0 | any | none (flags travel with the record) |

Each entry expires at the indicator's `valid_until`, capped at `max_ttl_days` (default
180). Records with no `valid_until` get `default_ttl_days` (default 30).

Note: `cidr_requires_review` blocks enforcement until the governance workflow clears the
flag after an analyst reviews the range.

## Platform limits

Values were checked against vendor documentation on 2026-12-22. Vendors change limits,
so re-verify before you rely on one (ROADMAP open item **OI-8**). All values live in
one module: [`src/haidr_tix/adapters/limits.py`](src/haidr_tix/adapters/limits.py).
Adapters split output to fit these limits and report an error when a hard ceiling
would be exceeded.

| Platform | Limit | Value | Verify |
| --- | --- | --- | --- |
| AWS WAF | Addresses per IP set | 10,000 | [AWS WAF quotas](https://docs.aws.amazon.com/waf/latest/developerguide/limits.html) |
| AWS WAF | IP sets per account per Region | 100 (adjustable) | [AWS service quotas](https://docs.aws.amazon.com/general/latest/gr/waf.html) |
| Azure Firewall | Entries per IP Group | 5,000 | [Azure limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) |
| Azure Firewall | IP Groups per firewall policy | 600 | [Azure limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) |
| Azure WAF | IP ranges per match condition | 600 (540 with CRS 3.1 or lower) | [Azure limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) |
| Azure WAF | String values per match condition | 10 | [Azure limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) |
| Azure WAF | Custom rules per policy | 100 | [Azure limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) |
| Cloud Armor | IPv4 / IPv6 ranges per address group | 150,000 / 50,000 (Cloud Armor Enterprise) | [Address groups](https://docs.cloud.google.com/armor/docs/address-groups-overview) |
| Cloud Armor | Ranges per `add-items` call (IPv4 / IPv6) | 50,000 / 20,000 | [Address groups](https://docs.cloud.google.com/armor/docs/address-groups-overview) |
| Cloud Armor | Ranges per basic `srcIpRanges` condition | 10 | [Cloud Armor quotas](https://docs.cloud.google.com/armor/quotas) |
| Defender XDR | Active custom indicators per tenant | 15,000 | [Import indicators API](https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators) |
| Defender XDR | Indicators per CSV import | 500 | [Manage indicators](https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage) |

## Known unsupported features

- **Live deployment.** No adapter writes to a platform. `write_enabled` exists only so
  operators can see it is off. `apply` raises with guidance in every case.
- **Azure Firewall:** no HTTP User-Agent matching. IPv6 is not proposed. Inbound
  deny rules are not proposed, because DNAT rules are processed first. Premium IDPS
  cannot import third-party Suricata signatures. Use the Suricata package on another
  sensor instead.
- **Azure WAF:** no domain or URL indicators. Application Gateway custom-rule
  priorities must fit in 1-100.
- **AWS WAF / Cloud Armor:** IP indicators only. Cloud Armor address groups need
  Cloud Armor Enterprise; otherwise set `use_address_groups: false` to get basic rules.
- **Defender XDR:** no CIDR ranges, no MD5, no user agents, public IPs only.
- **Wazuh:** CDB `match_key` lookups are exact and case-sensitive (keys are lowercase).
  CIDRs are expanded, which is not practical for large ranges.
- **Suricata:** domain datasets match exact names (no subdomains). HTTPS URL paths are
  invisible without decryption.
- **Elastic:** user-agent indicators are not supported (ECS has no indicator field for them).

## CLI

```bash
haidr-tix adapters list
haidr-tix adapters build --platform aws-waf --input export.json --out ./pkg/aws-waf [--config adapters.yaml]
haidr-tix adapters build --platform wazuh --collection haidr-curated-high-confidence --out ./pkg/wazuh
haidr-tix adapters diff --platform aws-waf --proposal ./pkg/aws-waf/proposal.json --current current.json
haidr-tix adapters rollback-plan --platform aws-waf --proposal ./pkg/aws-waf/proposal.json \
  --current snapshot.json --out ./rollback
haidr-tix adapters assess azure-firewall --policy firewall-policy.json --out assessment.md
```

`--config` takes YAML or JSON. Pass the adapter's options directly, or put them under
a key named after the platform (`aws-waf:` / `aws_waf:`), which lets one file cover
every adapter. `--collection` reads the registry and records the build in the audit
log. `--input` works on a file and touches no database.
