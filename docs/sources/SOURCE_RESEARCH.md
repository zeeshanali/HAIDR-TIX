# Source research (Phase 1)

Research date: **2026-12-22**. This report records why each source in
[`config/sources.yaml`](../../config/sources.yaml) is there, what it offers, how it is
verified and what is still open. The YAML entry of each source carries the same facts
in its `research` block. Re-verify before you change a source (see
[Re-verifying](#re-verifying-a-source)).

**Method.** Each fact marked *verified* was checked on the research date against the
upstream itself:

- GitHub REST API (releases, repository metadata, licence detection);
- HTTP requests to the feed URLs, with status, `ETag` and `Last-Modified` recorded;
- `haidr-tix source check`, which probes every enabled source read-only;
- `haidr-tix ingest --dry-run`, which fetches, verifies, parses and validates without
  writing anything.

Facts from vendor reports are cited with attribution. Nothing from a community post
was ingested.

## 1. Summary

| Source id | Owner | Adapter / mode | Enabled | Format | Update frequency | Licence (redistribution) | Reliability | Integrity | Last upstream update | Open items |
|---|---|---|---|---|---|---|---|---|---|---|
| `threatdefence-agentic-attack-detections` | ThreatDefence Pty Ltd and contributors | github_release / ingest | yes | STIX 2.1 bundle | Several releases a week (8 from 2026-11-24 to 2026-12-11) | MIT (attribution) — review pending | B | SHA256SUMS.txt + GitHub asset digest, both enforced | 2026-12-11 (v2.16.0) | OI-1, OI-2, OI-10 |
| `threatdefence-agentic-attack-detections-repo` | same | github_repo / monitor | yes | git | Daily commits | MIT | B | Commit SHA | 2026-12-22 | OI-10 |
| `microsoft-artex-blog` | Microsoft Threat Intelligence | web_page / monitor | yes | HTML | Static article | Microsoft Terms of Use (unknown) | B | TLS; visible-text SHA-256 | 2026-11-25 | OI-6 |
| `microsoft-cyberstrikeai-blog` | Microsoft Threat Intelligence | web_page / monitor | yes | HTML | Static article | Microsoft Terms of Use (unknown) | B | TLS; visible-text SHA-256 | 2026-12-21 | OI-6, OI-7 |
| `microsoft-aof-curated` | Deployment analysts | curated_file / ingest | no | curated YAML | On analyst update | Microsoft Terms of Use (unknown) | B | Optional pinned SHA-256 | n/a | OI-6 |
| `mitre-attack-enterprise` | The MITRE Corporation | github_repo / ingest | no | STIX 2.1 bundle | About 2 a year (v20.1, 2026-11-05) | ATT&CK Terms of Use (unknown) | A | Git blob SHA-1 at a pinned commit | 2026-11-05 | OI-3 |
| `cisa-kev` | CISA | https_feed / monitor | no | JSON | Several times a week | Not verified | A | TLS; ETag/Last-Modified | 2026-12-18 | OI-4 |
| `circl-misp-osint` | CIRCL | https_feed / monitor | no | MISP feed (JSON) | Irregular | Not verified | B | TLS; ETag | 2026-12-03 | OI-5 |
| `azure-sentinel-repo` | Microsoft and community | github_repo / monitor | yes | git | Many commits a day | MIT | B | Commit SHA | 2026-12-22 | OI-10, OI-11 |
| `framework-pentagi-releases` | vxcontrol | github_release / monitor | yes | release metadata | Every 1–2 months | MIT | F (not an intel source) | n/a | 2026-12-08 (v2.3.0) | OI-10 |
| `framework-hexstrike-ai-releases` | 0x4m4 | github_release / monitor | yes | release metadata | No releases published | MIT | F | n/a | 2026-08-03 (push) | OI-8, OI-10 |
| `framework-strix-releases` | usestrix | github_release / monitor | yes | release metadata | Every few weeks | Apache-2.0 | F | n/a | 2026-12-11 (v1.8.1) | OI-10 |
| `social-media-leads` | Various | web_page / lead | no | n/a | Irregular | Unknown | F | None | n/a | OI-9 |
| `fixture-source` | HAIDR-TIX | local_fixture / ingest | no (demo) | STIX 2.1 bundle | Static | Apache-2.0 | C (synthetic) | Content SHA-256 | n/a | — |

API and authentication: no source requires authentication. The GitHub sources use the
REST API, where an optional `GITHUB_TOKEN` raises the limit from 60 requests per hour.
The Microsoft posts are HTML only. CISA KEV and CIRCL are static files over HTTPS.

Reliability uses the Admiralty scale (A completely reliable … E unreliable,
F cannot be judged). It feeds the confidence model through the source's base score
(`RELIABILITY_SCORES` in `sources/models.py`).

**Last successful update, 2026-12-22:**

- `haidr-tix source check` reported every enabled source healthy (8 of 8).
- A dry-run ingest of the ThreatDefence release fetched and verified v2.16.0 (see §2).
- Live values after deployment come from `haidr-tix status`.

## 2. Primary feed: ThreatDefence Agentic Attack Detections

**What it is.** An MIT-licensed detection project covering more than 60 agentic offensive
frameworks, among them ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI and Strix.

- Rule formats: KQL (Sentinel, Defender XDR), Sigma, Suricata, Zeek, YARA, Splunk,
  Elastic, WAF and CloudWatch.
- The indicators come from one CSV, `iocs/indicators.csv`. Each release publishes them
  as a STIX 2.1 bundle and other feeds.
- Each indicator names the public report it came from, and the project states that each
  value was checked against that report.

**Why it is used as a release asset rather than the repository.**

- Releases are versioned.
- Each release carries `SHA256SUMS.txt`, and GitHub publishes a per-asset SHA-256
  `digest`. HAIDR-TIX enforces both (`integrity.require: true`), so a tampered or
  truncated download is rejected and the last-known-good data is kept.
- The repository itself is monitored separately so analysts see rule changes between
  releases.

**Verified profile of v2.16.0, from the dry run on 2026-12-22:**

| Item | Value |
|---|---|
| Asset | `agentic-attack-detections-stix2.1.json`, 1,583,412 bytes |
| SHA-256 | `35bd0f7674e11ebb80a28be6e1682422017c6d15842ab97f9b4a7c6db6997b45`. It matches both the SHA256SUMS.txt line and the GitHub digest (`sha256sums+github-digest`) |
| Objects | 2,272: 1,065 indicators, 1,107 relationships, 82 tools, 17 intrusion sets, 1 identity |
| Parsed | 1,065 assertions and 1,207 context objects. 0 parse errors, 0 skipped |
| Validation | 1,065 valid, 0 rejected |
| Observable types | stix-pattern 403, ipv4 283, user-agent 180, domain 90, url 58, sha256 30, md5 20, ipv6 1 |
| Validation flags | complex_pattern 403 (hunting only), protected 17, shared_infrastructure 7, cidr 1 (needs review) |
| Labels | `[framework, high\|medium\|low]` with confidence 85 / 60 / 30 |
| Expiry | `valid_until` on 297 objects (hosting addresses get a 180-day review) |
| Markings | None. TLP:CLEAR is assumed for a public repository (OI-2) |

The 17 `protected` and 7 `shared_infrastructure` flags are values that HAIDR-TIX will
not auto-publish. Examples are AI model API hosts and other legitimate services, which
the upstream itself marks as low confidence, "context only".

**Reliability B (usually reliable).** It is not A for three reasons:

- it aggregates third-party reporting;
- the project is young (first release in 2026);
- its README says no rule has yet been tested against a captured intrusion.

## 3. Vendor reporting (Microsoft)

Both Microsoft Security Blog posts are **monitored, not ingested**. Neither offers a
machine-readable feed, and the articles' text is not openly licensed. A change to the
visible text is audited so an analyst can update the curated transcription
(`microsoft-aof-curated`, schema in [`config/curated/`](../../config/curated/)).

Facts recorded with attribution:

- *What defenders need to know about ARTEX, the agentic AI framework threat actors
  abuse* (Microsoft Threat Intelligence, 2026-11-25).
  - The default ARTEX user agents are `artex-enrich/*` and `norma/*`. The first is sent
    with a short title-enrichment GET to each newly discovered web asset. The second is
    sent by the agents' built-in web-fetch tool.
  - Microsoft stresses that threat actors change these values. Its most durable signal
    is behavioural: bursts of machine-speed requests that retry variations of a
    technique.
  - The post includes an ATT&CK mapping and KQL hunting queries.
- *Beyond ARTEX: What CyberStrikeAI teaches defenders about agentic offensive
  frameworks* (Microsoft Threat Intelligence, 2026-12-21).
  - The post maps documented capability and activity in a linked ISP intrusion to ATT&CK.
    Examples: T1190, T1505.003 (web shells), T1098.004 (SSH authorized_keys),
    T1053.003 (cron), T1548.003 (sudo), T1552.001/.004 (credentials and private keys in
    files), T1003.008 (`/etc/passwd` and `/etc/shadow`).
  - It publishes no indicator list.
  - The CyberStrikeAI repositories it refers to (`AIPentest/CyberStrikeAI`,
    `Ed1s0nZ/CyberStrikeAI`) returned HTTP 404 on 2026-12-22 (OI-7).

## 4. Reference and context sources (disabled until reviewed)

- **MITRE ATT&CK Enterprise**
  - Authoritative technique, group and tool objects that link indicators to
    techniques. It contains no indicators.
  - GitHub reports the licence as `NOASSERTION`. Use is governed by the ATT&CK Terms of
    Use, which must be reviewed first (OI-3).
  - Integrity: the file's git blob SHA is checked against the contents API at the
    resolved commit.
- **CISA KEV**
  - Catalog 2026.12.18, 1,861 entries.
  - It lists CVEs, not observables, so it is context only for prioritising the
    public-facing exploitation that these frameworks automate (OI-4).
- **CIRCL OSINT MISP feed**
  - The manifest lists 1,681 events; the newest event is dated 2026-12-03.
  - It needs a MISP feed-format parser, which does not exist yet, and a licence review
    (OI-5).

## 5. Framework release monitors

Release metadata of PentAGI, HexStrike AI and Strix is recorded and audited when it
changes. A new framework release is a cue to re-check detections. No asset or code is
downloaded.

HexStrike AI has never published a release or tag. Its last push was 2026-08-03. The
source uses `allow_no_release: true`, so it reports "no published release" instead of
failing (OI-8).

## 6. Community leads (UNVERIFIED — not ingested)

Found with three web searches on 2026-12-22 that looked for posts and repositories
sharing ARTEX and CyberStrikeAI detection signatures:

1. ARTEX `artex-enrich` user agent, KQL and Sigma;
2. CyberStrikeAI signatures, IOCs, Sigma and Suricata;
3. X.com posts on ARTEX and CyberStrikeAI detections, December 2026.

No X.com post was returned directly. Every item below is a **lead**:

- it may be wrong, outdated, copied without credit or deliberately misleading;
- nothing from it is in this repository or the registry;
- to use one, an analyst confirms the value in a primary source and records it in a
  curated file with that source as evidence.

| Lead | What it claims | Verification status (2026-12-22) |
|---|---|---|
| [SecureDataSolutions/artex-hunting-pack](https://github.com/SecureDataSolutions/artex-hunting-pack) | Free ARTEX/CyberStrikeAI hunting pack: IOC feeds, firewall EDLs, Zeek, Suricata, KQL; TLP:CLEAR | Repository exists, MIT, last push 2026-12-21. Content **not verified**. It says its IOCs have a shelf life of days to weeks |
| [PARTSI14/cyberstrikeai-isp-intrusion-detections](https://github.com/PARTSI14/cyberstrikeai-isp-intrusion-detections) | 10 KQL, 5 Sigma, a Linux triage script and IOCs for the CyberStrikeAI ISP intrusion | Repository exists, MIT. Its description attributes the analysis to "Microsoft, Dec 2026", yet it was created 2026-12-05 (last push 2026-12-10), **before** Microsoft's CyberStrikeAI post of 2026-12-21. **Discrepancy: its source is unclear**; content not verified |
| [jiwoochris/artex-global `detections/`](https://github.com/jiwoochris/artex-global/blob/main/detections/README.md) | Sigma rules for the `artex-enrich/1.0` user agent and a fan-out correlation rule | Repository exists, AGPL-3.0 (copyleft: rules cannot be redistributed under Apache-2.0 without review). Content not verified |
| Personal forks of agentic-attack-detections (several found) | Copies of the upstream project at various points in time | Use the upstream release (verified checksums) instead. Forks may lag or diverge and are **never** used as sources |
| [ThreatDefence ARTEX article](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) | Behavioural hunting guidance (several attack steps on one host or account within minutes) | Same publisher as the primary feed. Guidance only; nothing to ingest |
| [Threadlinqs threat entries](https://intel.threadlinqs.com/threat/TL-2026-8915) and [blog](https://threadlinqs.com/blog/artex-agentic-ai-pentest-framework/) | Detection rules and IOC counts per threat | Mostly behind a paywall; counts are vendor claims. **Not verified**; licence unknown |
| [solasintel.com ARTEX rules](https://solasintel.com/detection-rules/artex) | Sigma, Suricata and YARA rules for ARTEX | Not verified; licence unknown |
| [computingforgeeks.com ARTEX detection](https://computingforgeeks.com/detect-artex-ai-pentest-traffic/) | How-to for spotting ARTEX traffic | Secondary write-up; not verified |
| [Brandefense ODIN report](https://brandefense.io/odin-research/reports/autonomous-ai-offense-and-llm-gateway-attacks/) | Suricata signatures and IOC tables (IPs, SHA-256) for CyberStrikeAI components | Vendor report; not verified; licence unknown |

The searches agree with Microsoft on one point. User-agent rules are brittle: some
rules match `artex-enrich/` but miss `norma/`, and both are changeable. Behavioural
detections remain the priority.

## 7. Open items

| Id | Item | Owner / next step |
|---|---|---|
| OI-1 | ThreatDefence indicators cite third-party reports. The MIT licence and the README ("use them in your own products and feeds") cover the project's compilation; confirm that republishing values taken from those reports is acceptable | Licence reviewer; record in `license.reviewed_*` |
| OI-2 | The ThreatDefence bundle has no TLP markings; TLP:CLEAR is assumed for a public repository | Ask upstream to add TLP:CLEAR markings |
| OI-3 | MITRE ATT&CK: GitHub licence `NOASSERTION`; review the ATT&CK Terms of Use before enabling | Licence reviewer |
| OI-4 | CISA KEV: licence and terms not verified; CVEs are context only (no CVE observable type) | Reviewer; a future enrichment feature |
| OI-5 | CIRCL OSINT feed: needs a MISP feed parser, and licence/TLP checks per event | Future adapter work |
| OI-6 | Microsoft posts: no open licence; transcribe facts only, with attribution, into `microsoft-aof.yaml` | Analyst |
| OI-7 | The CyberStrikeAI source repositories return 404; no first-party release monitor is possible | Re-check periodically |
| OI-8 | HexStrike AI has no releases; consider a commit monitor (`github_repo`) if activity resumes | Maintainers |
| OI-9 | Community leads (§6) are unverified; each needs primary-source confirmation | Analyst |
| OI-10 | GitHub unauthenticated limit is 60 requests per hour; set `GITHUB_TOKEN` for scheduled runs | Operator |
| OI-11 | Azure-Sentinel is monitored at commit level only; add `options.paths` for specific agentic-framework content when it appears | Analyst |

## Re-verifying a source

```bash
haidr-tix source show <id>                     # definition, licence, integrity, last state
haidr-tix source check --id <id>               # read-only reachability probe
haidr-tix ingest --source <id> --dry-run       # fetch, verify, parse, validate; writes nothing
```

Update the source's `research` block and this report with the date and what changed.
Licence reviews are recorded in the source's `license` block (`reviewed: true`,
`reviewed_by`, `reviewed_at`), never only here.
