# Wazuh adapter

> **Status: mock-tested.** Unit tests check the CDB lists and rules, and run the
> built-in simulator against synthetic logs. Not yet loaded on a live manager.
> HAIDR-TIX never connects to Wazuh.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

```bash
haidr-tix adapters build --platform wazuh --input export.json --out ./pkg/wazuh
```

| File | Purpose |
| --- | --- |
| `etc/lists/haidr-tix-ip` | CDB list of IP addresses. CIDRs are expanded to one key per address, up to `max_cidr_expand`. IPv6 keys are quoted. |
| `etc/lists/haidr-tix-domain` | Lowercase domain names. |
| `etc/lists/haidr-tix-hash` | Lowercase MD5, SHA-1 and SHA-256 values. |
| `etc/rules/haidr_tix_rules.xml` | Seven alert-only rules (ids 100500-100506 by default, inside the 100000-120000 custom range). |
| `ossec.conf.snippet.xml` | The `<list>` lines for the manager's `<ruleset>`. |

Each CDB value is `haidr-tix_<tier>_<confidence>`, so analysts can see why a key is there.

| Rule | Group | Field | Lookup |
| --- | --- | --- | --- |
| +0 | `web` | `srcip` | `address_match_key` |
| +1 | `firewall` | `srcip` | `address_match_key` |
| +2 | `firewall` | `dstip` | `address_match_key` |
| +3 / +4 / +5 | `syscheck` | `sha256_after` / `sha1_after` / `md5_after` | `match_key` |
| +6 | `sysmon_event_22` | `win.eventdata.queryName` | `match_key` |

The rules never trigger active response.

## Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `rule_id_start` | `100500` | Must leave room for seven ids below 120000. |
| `rule_level`, `hash_rule_level` | `10`, `12` | |
| `max_cidr_expand` | `256` | Larger ranges are excluded with a reason. |

Detection mode: confidence ≥ 50, contextual tier allowed, noisy flags excluded.

## Deploy

1. Copy the lists to `/var/ossec/etc/lists/` and the rules to `/var/ossec/etc/rules/`
   (owner `wazuh:wazuh`).
2. Add the `<list>` lines from `ossec.conf.snippet.xml`. The default `<rule_dir>etc/rules</rule_dir>`
   already loads the rule file. Do **not** add a `<rule_include>` as well, or the rule
   ids will be loaded twice.
3. Test with `/var/ossec/bin/wazuh-logtest`, then restart the manager.

## Synthetic validation

`haidr_tix.adapters.wazuh.simulate(proposal, events)` runs the generated rules and
lists against synthetic events (`{"groups": [...], "fields": {...}}`).
`parse_access_log()` turns combined-format access-log lines into such events. This
checks the wiring between rules and lists. It does not replace `wazuh-logtest`, because
real decoders decide which fields exist.

## Not supported

URLs and user agents (no reliable decoded fields across log sources). `match_key` is
exact and case-sensitive, so DNS names logged in uppercase will not match.
