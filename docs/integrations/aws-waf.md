# AWS WAF (WAFv2) adapter

> **Status: mock-tested.** Unit tests check the generated JSON against synthetic data and
> the documented WAFv2 request shapes. It has not been deployed to a live account yet.
> HAIDR-TIX never calls AWS: it writes files that you review and deploy.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour (gates, expiry,
limits) is described in [COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

```bash
haidr-tix adapters build --platform aws-waf --input export.json --out ./pkg/aws-waf --config adapters.yaml
```

| File | Purpose |
| --- | --- |
| `ipsets/haidr-tix-ipv4.create.json`, `ipsets/haidr-tix-ipv6.create.json` (`-02`, `-03`... when split) | `CreateIPSet` request bodies. IPv4 and IPv6 are always separate sets. |
| `rules/count-mode-rule.json` | Web ACL rule in **Count** mode, to deploy first. |
| `rules/block-mode-rule.json` | The same rule in Block mode, for after the review period. |
| `commands.sh` | `aws wafv2` commands. They refuse to run unless `HAIDR_TIX_REVIEWED=yes` is set. |
| `REVIEW.md`, `proposal.json`, `SHA256SUMS` | Review summary, machine-readable proposal, checksums. |

ARNs and IDs in the rule files are placeholders (`REPLACE_WITH_ACCOUNT_ID`,
`REPLACE_WITH_IPSET_ID`). Fill them in from your own account.

## Selection

Enforcement mode: tier `high`, confidence ≥ 80, no enforcement-blocking flag, approved,
not expired or revoked. Only IPv4 and IPv6 values (single addresses or CIDR) are used.
Single addresses become `/32` or `/128`.

## Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `scope` | `REGIONAL` | `CLOUDFRONT` requires `region: us-east-1`. |
| `region` | `us-east-1` | |
| `web_acl_name` | placeholder | Used in the commands only. |
| `rule_name`, `rule_priority` | `HaidrTixThreatIntel`, `10` | |
| `max_addresses_per_set` | `10000` | The AWS maximum. Lower it to split sets earlier. |

Shared options (`min_confidence`, `default_ttl_days`, `max_ttl_days`,
`managed_exclusively`, `include_types`, `max_tlp`) are listed in COMPATIBILITY.md.

## Deploy

1. Read `REVIEW.md`. Check the excluded records and every warning.
2. Create the IP sets (`commands.sh`, or the console with the `.create.json` bodies).
3. Add `rules/count-mode-rule.json` to the web ACL and watch the sampled requests and
   CloudWatch metrics for at least a week.
4. Switch to `rules/block-mode-rule.json` only after change approval.

## Updates, diff and rollback

Export each IP set with `aws wafv2 get-ip-set --name ... --scope ... --id ...` and pass
the output (one object, a list, or `{name: output}`) as `--current`:

```bash
haidr-tix adapters diff --platform aws-waf --proposal ./pkg/aws-waf/proposal.json --current ipsets.json --out ./diff
```

The diff writes `UpdateIPSet` bodies containing the full final address list.
**`LockToken` is required.** The diff refuses to run without it, so a concurrent change
is never silently overwritten. Expired, revoked and false-positive entries are proposed
for removal. With `managed_exclusively: false`, addresses HAIDR-TIX did not add are kept.
`adapters rollback-plan` writes the inverse: update bodies that restore the previous
addresses (refresh the lock token first), and deletion steps for sets the change created.

## Limits

10,000 addresses per IP set and 100 IP sets per Region (adjustable). See the limits
table in COMPATIBILITY.md for verify links.

## Not supported

Domains, URLs, hashes and user agents. WAF string-match rules for user agents are not
generated: use the Azure WAF, Suricata or SIEM packages for those.
