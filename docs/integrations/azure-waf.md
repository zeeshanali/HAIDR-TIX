# Azure WAF adapter (Application Gateway and Front Door)

> **Status: mock-tested.** Unit tests check the custom rules and the policy merge
> against synthetic policies. It has not been deployed to a live policy yet. HAIDR-TIX
> never calls Azure APIs.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

```bash
haidr-tix adapters build --platform azure-waf --input export.json --out ./pkg/azure-waf --config adapters.yaml
```

| File | Purpose |
| --- | --- |
| `custom-rules.log.json` | Custom rules with action **Log** (the default action), to deploy first. |
| `custom-rules.block.json` | The same rules with action Block. |

Rules are named `HaidrTix...` and match on:

- client IP (`IPMatch` on `RemoteAddr` or, for Front Door, `SocketAddr` if configured),
  with IPv4 and IPv6 in separate rules of at most 600 values each;
- user agent: exact values with `Equal`, prefixes with `BeginsWith`. Both use the
  `Lowercase` transform, with at most 10 values per condition.

## Merging into an exported policy (recommended)

Export the policy and pass it as `--current`:

```bash
az network application-gateway waf-policy show --name <POLICY> --resource-group <RG> > waf-policy.json
haidr-tix adapters build --platform azure-waf --input export.json --out ./pkg/azure-waf --current waf-policy.json
```

The diff writes `changeset/policy.merged.log.json` and `changeset/policy.merged.block.json`.
Only rules whose name starts with `rule_name_prefix` are replaced. Everything else is
preserved: managed rule sets, exclusions, policy settings and your own custom rules.
The adapter compares a SHA-256 digest of the preserved settings before and after the
merge, and aborts if they differ. `merge-report.*.json` lists the digest and every
preserved, replaced and new rule. New rules take free priorities around your existing
ones.

## Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `target` | `application_gateway` | or `front_door` |
| `rule_name_prefix` | `HaidrTix` | |
| `priority_start` | `10` | Application Gateway priorities must fit in 1-100. |
| `action` | `Log` | `Log` or `Block` |
| `front_door_ip_variable` | `RemoteAddr` | `SocketAddr` matches the TCP peer instead of the client IP. |
| `max_ip_values_per_condition` | `600` | Use 540 on Application Gateway with CRS 3.1 or lower. |
| `max_string_values_per_condition` | `10` | |

## Deploy

1. Review `REVIEW.md` and `merge-report.log.json`.
2. Deploy `policy.merged.log.json` (or add the Log rules by hand) and watch the WAF
   logs for at least a week.
3. Deploy the Block variant after change approval.

## Limits

100 custom rules per policy. 600 IP ranges (540 with CRS ≤ 3.1) and 10 string values
per match condition. See COMPATIBILITY.md for verify links.

## Not supported

Domains, URLs and hashes.
