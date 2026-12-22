# HAIDR-TIX detection rules

Detection-as-code content for [HAIDR-TIX](https://tix.haidr.net), part of the [HAIDR ecosystem](https://haidr.net).
This is a separate distribution channel from the STIX/TAXII indicator feed: rules describe
**behaviour**, indicators describe **observables**. See [docs/DETECTIONS.md](../docs/DETECTIONS.md)
for the metadata schema, the upstream update workflow and the licensing policy.

| Directory | Format | Metadata |
|---|---|---|
| `sentinel/` | Microsoft Sentinel scheduled analytics rules (YAML) | embedded `haidr:` block |
| `defender_xdr/` | Defender XDR advanced hunting queries (`.kql`) | `<file>.meta.yaml` |
| `sigma/` | Sigma rules | `<file>.meta.yaml` |
| `suricata/` | Suricata rules, alert-only, SIDs 9100000-9199999 | `<file>.meta.yaml`, one entry per SID |
| `zeek/` | Zeek scripts (notices only) | `<file>.meta.yaml` |
| `yara/` | YARA rules | `<file>.meta.yaml`, one entry per rule |
| `azure_waf/` | Application Gateway / Front Door WAF custom rules, **Log** action | `<file>.meta.yaml`, one entry per rule |
| `wazuh/` | Wazuh rules, alert-only, ids 100100-100199 | `<file>.meta.yaml`, one entry per rule id |
| `upstream/<source>/` | Reviewed rules promoted from an approved upstream (same layout) | as above, with provenance |
| `upstreams.yaml` | Allow-list of upstream sources and the assets that may be downloaded | - |

## Status and honesty

Every rule ships as `status: experimental`. The `validation` block states exactly what was done:

- `static`: schema, syntax and lint checks only;
- `synthetic`: static checks plus synthetic events run through the built-in simulators
  (Sigma, Suricata, YARA, WAF and Wazuh subsets);
- `staging-workspace` / `production`: validated against real telemetry, with a date.

None of these rules has been validated against live telemetry by the project. Test them in a
staging workspace, tune thresholds and exclusions for your environment, and only then enable them.

## Commands

```bash
haidr-tix detections list
haidr-tix detections validate
haidr-tix detections build --platform sentinel --out deployments/azure/sentinel-content
haidr-tix detections catalog --out var/detections/catalog.json [--sync-db]
haidr-tix rules check            # is there a new upstream release?
haidr-tix rules update           # download approved assets, verify, diff, validate, report
haidr-tix rules report           # show the latest change report
haidr-tix rules promote ...      # copy reviewed upstream rules here, with provenance
```

Nothing in this directory is deployed automatically. Analytics rules are generated with
`enabled: false`, WAF rules use the `Log` action, and Suricata/Wazuh rules only alert.
