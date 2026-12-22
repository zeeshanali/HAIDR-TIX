# Google Cloud Armor adapter

> **Status: mock-tested.** Unit tests check the generated JSON and commands against
> synthetic data. It has not been deployed to a live project yet. HAIDR-TIX never calls
> Google Cloud APIs.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

```bash
haidr-tix adapters build --platform cloud-armor --input export.json --out ./pkg/cloud-armor --config adapters.yaml
```

With address groups (the default; requires **Cloud Armor Enterprise**):

| File | Purpose |
| --- | --- |
| `address-groups/haidr-tix-ipv4.json`, `address-groups/haidr-tix-ipv6.json` | Address groups with `purpose: CLOUD_ARMOR`. Capacity is set with headroom, because it cannot change after creation. |
| `security-policy-rule.preview.json` | Rule using `evaluateAddressGroup('haidr-tix-ipv4', origin.ip)`, with `preview: true`. |
| `security-policy-rule.enforce.json` | The same rule with `preview: false`, for after the review period. |
| `commands.sh` | `gcloud` commands (create, `add-items` in chunks, rule creation with `--preview`). Refuses to run unless `HAIDR_TIX_REVIEWED=yes`. |

With `use_address_groups: false` you get `security-policy-rules.basic.preview.json`:
basic rules of at most 10 `srcIpRanges` each, all in preview. More than 20 rules
triggers a warning, because large rule counts are hard to operate. Use address
groups instead.

## Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `project` | `REPLACE_WITH_PROJECT_ID` | Validated to a safe character set. |
| `location` | `global` | |
| `security_policy` | placeholder | |
| `rule_priority` | `1000` | Basic rules use consecutive priorities. |
| `action` | `deny(403)` | `deny(403)`, `deny(404)` or `deny(502)`. |
| `use_address_groups` | `true` | |
| `capacity_headroom` | `1.5` | Capacity = entries × headroom, capped at the group maximum. |
| `protected_networks` | `[]` | Your own ranges. Any indicator overlapping them is excluded. |

## Deploy

1. Review `REVIEW.md`.
2. Run the address-group part of `commands.sh` (or create the groups from the JSON).
3. Create the rule **in preview** and watch the preview results in Cloud Logging
   (`jsonPayload.previewSecurityPolicy`) for at least a week.
4. Apply `security-policy-rule.enforce.json` after change approval.

## Diff and rollback

Pass `gcloud network-security address-groups describe NAME --location=global --format=json`
output (one object or a list) as `--current`. The diff writes `add-items` and
`remove-items` scripts and warns when an update would exceed a group's fixed capacity.
`adapters rollback-plan` writes the inverse script.

## Limits

Per address group: 150,000 IPv4 or 50,000 IPv6 ranges. Per `add-items` call: 50,000
IPv4 or 20,000 IPv6. Basic rules hold 10 ranges each. See COMPATIBILITY.md for verify
links.

## Not supported

Domains, URLs, hashes, user agents. IP indicators only.
