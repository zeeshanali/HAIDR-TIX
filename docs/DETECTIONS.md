# Detection rules (detection-as-code)

[HAIDR-TIX](https://tix.haidr.net), part of the [HAIDR ecosystem](https://haidr.net), distributes intelligence
through three **separate** channels:

1. **STIX/TAXII**: governed indicators and behavioural objects ([integrations/TAXII.md](integrations/TAXII.md)).
2. **Detection-as-code**: the rules described here, in [`detections/`](../detections/).
3. **Platform packages**: review-only configuration for WAFs, firewalls and SIEMs.

Indicators say *what* to look for. Rules say *how* attacks behave. A rule may use the
indicator feed (the Sentinel TI rules do), but most HAIDR-TIX rules detect behaviour and
work without any indicator.

## Content

| Platform | Directory | Count | Notes |
|---|---|---|---|
| Microsoft Sentinel | `sentinel/` | 13 | Scheduled analytics rules; ARM templates are generated |
| Defender XDR | `defender_xdr/` | 4 | Advanced hunting queries |
| Sigma | `sigma/` | 3 | Process creation (Linux, Windows) and web server logs |
| Suricata | `suricata/` | 8 | Alert-only; SIDs 9100000-9199999 |
| Zeek | `zeek/` | 1 | Notice only |
| YARA | `yara/` | 3 | Web shell heuristics |
| Azure WAF | `azure_waf/` | 4 | Application Gateway and Front Door custom rules, **Log** action |
| Wazuh | `wazuh/` | 3 | Alert-only; ids 100100-100199 |

`haidr-tix detections list` prints the current catalogue.

## Metadata schema

Every rule has one metadata record. In Sentinel YAML it sits under the `haidr:` key. For
other formats it is in a sidecar file `<content file>.meta.yaml` with one entry per rule
(selected by `selector`: `sid`, `name` or `id`).

| Field | Meaning |
|---|---|
| `rule_id` | Stable id, e.g. `HAIDR-SEN-0008` |
| `version` | Semantic version of the rule logic |
| `title` | Must equal the Sentinel rule `name` |
| `platform`, `format` | e.g. `sentinel`/`kql`, `suricata`/`suricata` |
| `source`, `source_ref` | `HAIDR-TIX`, or the upstream name and release tag |
| `sha256` | Pinned hash of the rule text (imported rules) |
| `frameworks` | Frameworks the behaviour is associated with |
| `behavior` | What the rule detects, in one sentence |
| `required_telemetry` | Every table or log source the rule needs (checked against the query) |
| `severity`, `confidence` | Severity of a true positive; confidence the alert is one |
| `attack_techniques` | MITRE ATT&CK technique ids |
| `false_positives` | Known benign causes (at least one) |
| `test_results` | Recorded test runs |
| `license` | Licence of the rule (Apache-2.0 for HAIDR-TIX rules) |
| `last_update` | Date of the last change |
| `status` | `experimental`, `stable` or `deprecated` |
| `validation` | What was actually done: `method` (`static`, `synthetic`, `staging-workspace`, `production`), `validated_at`, `environment`, `notes` |
| `references` | Research the rule is based on |

Rules the validator enforces:

- every table a KQL query reads must be listed in `required_telemetry`;
- `relevantTechniques` must be a subset of `attack_techniques`;
- a rule can only be `stable` after `staging-workspace` or `production` validation with a
  date, and **KQL rules stay `experimental` until then**;
- indicator queries must take the latest row per `Id` and filter on `IsActive`, `Revoked`,
  `ValidUntil` and `Confidence`, use `ThreatIntelIndicators` (never the legacy table), and
  select HAIDR-TIX indicators explicitly;
- Suricata and Wazuh rules are alert-only, and WAF rules that `Block` raise a warning;
- Zeek scripts must not execute commands or touch the file system.

## Validation and tests

```bash
haidr-tix detections validate          # schema, syntax, lint, metadata consistency
pytest -q tests/unit -k detections     # validators, simulations, ARM up-to-date check
```

`pySigma`, `yara-python`, Suricata, Zeek and Wazuh are **not** dependencies. Validation is
structural, and the Sigma, Suricata, YARA, WAF and Wazuh simulators support a documented
subset of each language. They exercise the rules against synthetic events, which is why
those rules carry `validation.method: synthetic`. Load the rules into the real engines
(`suricata -T`, `yara`, `wazuh-logtest`, `zeek -a`) before production use.

## Translation caveat

Rules are **not** losslessly translatable between platforms. The same behaviour is written
by hand for each platform, with that platform's fields, limits and semantics. For example,
IIS encodes spaces in user agents as `+`, Wazuh frequency rules have no exact KQL
equivalent, and Azure WAF has no regex lookbehind. Do not convert rules automatically and
assume equivalence. Test each one where it runs.

## Upstream rule updates

Approved upstreams are listed in [`detections/upstreams.yaml`](../detections/upstreams.yaml).

```bash
haidr-tix rules check                                   # exit 10 if a new release exists
haidr-tix rules update                                  # never creates branches or PRs
haidr-tix rules update --create-branch                  # + local review branch in a separate worktree
haidr-tix rules update --create-branch --create-pr      # + push that branch and open a draft PR
haidr-tix rules report
haidr-tix rules promote --upstream <name> --tag <tag> --actor <you> [--rule <key> ...]
```

`rules update`:

1. reads the latest GitHub release over HTTPS through the hardened HTTP client (GitHub
   hosts only, redirects checked, size-capped);
2. downloads **only** the asset names approved in `upstreams.yaml` and the checksum file;
3. verifies every asset against the release's `SHA256SUMS`, and refuses the update on any
   mismatch or missing entry;
4. reads zip archives in memory with path, symlink, member-count and size checks;
5. applies the licence policy (below);
6. parses the rules, diffs them by SID, rule name or rule id against the last processed
   release, and validates them with the HAIDR-TIX validators;
7. writes `CHANGE_REPORT.md` and `changes.json` under `var/rules-updates/<upstream>-<tag>/`;
8. only with `--create-branch`: creates `rules-update/<upstream>-<tag>` in a **separate git
   worktree**, writes the rules (copy mode) or a `REFERENCE.json` (reference-only mode),
   optionally runs `--test-command` there and commits on that branch. Your working tree is
   never touched;
9. only with `--create-pr` as well: pushes that branch and opens a **draft** pull request
   with `gh`.

`rules promote` copies reviewed, valid rules into `detections/upstream/<name>/` with
sidecar metadata, pinned hashes, an attribution header and `PROVENANCE.json`. It
re-validates the tree afterwards and rolls back on failure. Promoted rules are
`experimental`. Nothing is ever deployed.

## Licensing policy

- HAIDR-TIX rules are Apache-2.0.
- Upstream content is **copied** only when its licence is permissive (MIT, Apache-2.0,
  BSD-2/3-Clause, ISC), a maintainer has reviewed it (`license.reviewed: true`), and the
  full licence notice is recorded in `license.notice`. Copies keep the attribution and notice.
- Otherwise the workflow is **reference-only**. It records rule keys, titles, hashes and
  links, and never stores rule content. The ThreatDefence upstream is reference-only until
  its licence review is completed.
- Microsoft's published hunting queries are cited as references. HAIDR-TIX queries are
  original and do not copy them.
- Never add rules from sources with unclear licences or terms. Never add intelligence
  ingested from third parties to this repository.

## Contributing a rule

1. Write the rule and its metadata (`status: experimental`, `validation.method: static`).
2. Add synthetic test events (positive and negative) under `tests/`.
3. Run `haidr-tix detections validate` and the tests. For Sentinel, run
   `haidr-tix detections build --platform sentinel --out deployments/azure/sentinel-content`.
4. Describe the telemetry and false positives in the pull request.
5. After testing on real telemetry, update the `validation` block in a separate pull request.
