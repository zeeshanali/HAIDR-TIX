# Source governance, confidence and publication policy

This document explains how HAIDR-TIX decides what it believes, how strongly, and
what it may publish. It is written for operators who configure sources and for
analysts who review intelligence. HAIDR-TIX is part of the HAIDR ecosystem
(<https://haidr.net>).

The rules below are enforced in code. The defaults live in
`src/haidr_tix/config/defaults/` (`policy.yaml`, `collections.yaml`,
`exclusions.yaml`) and can be overridden with `HAIDR_TIX_POLICY_FILE`,
`HAIDR_TIX_COLLECTIONS_FILE` and `HAIDR_TIX_EXCLUSIONS_FILE`. An invalid file
stops the program at start-up with a configuration error. It is never silently
ignored.

## Principles

1. **Claims are not conclusions.** Every upstream record is stored as a *source
   assertion* with its provenance. The registry keeps one *indicator* per
   (scope, observable type, value): HAIDR's own conclusion, recomputed from all
   assertions whenever one changes.
2. **Nothing is public without an analyst.** Public collections carry only
   indicators and objects an analyst approved.
3. **The strictest input wins.** The most restrictive TLP and redistribution
   term of any contributing source applies to the indicator. Every contributing
   source must pass the licence gate.
4. **Scopes never mix.** Private intelligence cannot reach a public collection,
   by configuration or by accident.
5. **Silence is not revocation.** A value disappearing from a feed raises a
   question for an analyst. It does not retract anything by itself.
6. **Everything is audited.** Every decision lands in a hash-chained audit log
   that `haidr-tix audit verify` can check.

## Scopes

| Scope | Meaning | Can feed |
|---|---|---|
| `public` | Intelligence that may be redistributed once reviewed | Public and private collections |
| `private:<name>` | Customer or internal intelligence | Only private collections with the same scope |

A source has exactly one scope, and its scope cannot be changed after the first
ingest. To move a source, create a new source id. The same value seen in two
scopes produces two separate indicators with different STIX ids.

Collection definitions are validated at load time. A `public` collection must
read scope `public`, must require approval and cannot include pending items.
Selection then re-checks the scope of every record before returning it.

## Onboarding a source

Each source in `config/sources.yaml` declares its terms. The fields that
governance reads are:

| Field | Values | Effect |
|---|---|---|
| `mode` | `ingest`, `monitor`, `lead` | Only `ingest` sources create assertions. `monitor` sources are fetched and hashed so analysts see changes. `lead` sources (for example social media) are recorded for manual verification only. |
| `scope` | `public`, `private:<name>` | See above |
| `reliability` | Admiralty `A`–`F` | A = 95, B = 80, C = 65, D = 45, E = 25, F (cannot be judged) = 50 |
| `tlp` | `clear`, `green`, `amber`, `amber+strict`, `red` | Only CLEAR and GREEN can be published publicly |
| `license.redistribution` | `allowed`, `attribution_required`, `non_commercial`, `prohibited`, `unknown` | See the licence gate |
| `license.reviewed` | `true` / `false` | Must be `true`, with `reviewed_by` and `reviewed_at`, before the source can contribute to anything public |
| `license.attribution` | text | Copied into every export record the source contributes to |
| `default_confidence` | 0–100 | Used when an assertion carries no confidence of its own |

### Licence review checklist

Before setting `license.reviewed: true`, check and record the following:

- [ ] Read the terms at `license.terms_url` and record the SPDX id or licence name.
- [ ] Redistribution is explicitly allowed, or allowed with attribution. If the terms
      are silent or unclear, keep `unknown`: the source stays private-only.
- [ ] Commercial-use restrictions: `non_commercial` sources are blocked from public
      collections unless the policy sets `allow_non_commercial_sources: true`.
- [ ] The required attribution text is copied exactly into `license.attribution`.
- [ ] The TLP of the source matches how it is shared with you.
- [ ] `reviewed_by` (a role or team address, for example `cti-team@example.com`)
      and `reviewed_at` are filled in.

## Publication gates

An indicator enters a **public** collection only if all of the following hold:

| # | Gate | Default |
|---|---|---|
| 1 | Scope is `public`, and the collection scope is `public` | always |
| 2 | Not revoked, not expired (unless the collection includes expired), not quarantined | always |
| 3 | An analyst approved it. Rejected and false-positive items are always excluded | `require_approval: true` |
| 4 | Tier is one of the collection's tiers, and confidence is at least the collection minimum | per collection |
| 5 | TLP is in `public_tlps` | CLEAR, GREEN |
| 6 | Licence: **every** contributing source is configured, public, reviewed, and does not prohibit redistribution (or have unknown terms or a non-commercial restriction) | `require_license_review: true` |
| 7 | Enforcement collections: no enforcement-blocking flag (`protected`, `non_routable`, `documentation_address`, `reserved_name`, `shared_infrastructure`, `generic_user_agent`, `legitimate_scanner`, `cidr_requires_review`, `complex_pattern`) and no open reconciliation question | `enforcement_only: true` |
| 8 | Observable type allowed by the collection, and first seen within `max_age_days` where set | per collection |

Gate 6 is deliberately strict. If an unreviewed source also asserts a value, the
indicator stays out of public collections until that licence is reviewed or the
source is disabled. The indicator's name, description, labels and evidence may
derive from that source.

Behavioural STIX objects (attack patterns, tools, intrusion sets, relationships)
follow the same approval, TLP and licence gates. Only standard STIX 2.1 types
are ever published. A relationship is published only when both of its endpoints
are. If an approved object's content changes upstream, it returns to `pending`
and must be reviewed again. An upstream revocation keeps its approval, so the
retraction still reaches consumers.

### Default collections

| Collection | Visibility | Content | Tiers | Notes |
|---|---|---|---|---|
| `haidr-agentic-indicators` | public | indicators | high, contextual | Detection and hunting |
| `haidr-curated-high-confidence` | public | indicators | high | Enforcement-only gates. Atomic types only (no STIX patterns) |
| `haidr-behavioral` | public | STIX objects | n/a | Approved behavioural intelligence |
| `haidr-emerging-hunting` | public | indicators | high, contextual | First seen within 30 days. Not for blocking |
| `staging` | private | both | high, contextual | Includes pending items, for local testing. Never expose it |

Private collections for a customer scope are added in your own collections file,
for example `name: private-acme`, `visibility: private`, `scope: private:acme`.
The TAXII collection id of each collection comes from its `taxii_collection_id`
or from the environment variable `HAIDR_TIX_COLLECTION_<NAME>_ID`, for example
`HAIDR_TIX_COLLECTION_HAIDR_CURATED_HIGH_CONFIDENCE_ID`.

## Confidence model

Scores run from 0 to 100 and are an input to analyst judgement, never proof of
malice. Every step is stored in the indicator's `confidence_rationale`, which
analysts see in `haidr-tix review show <id>`.

1. **Base**: a weighted mean of
   - *source reliability*: the strongest contributing source (weight 0.4);
   - *evidence strength*: the highest stated confidence, else the source default,
     else 50 (weight 0.4);
   - *recency*: `0.5 ^ (age / half-life)`, where age runs from the latest
     upstream sighting, rounded to the nearest 10% (weight 0.2). Half-lives
     depend on the type: 30 days for IP addresses, 60 for URLs, 90 for domains,
     365 for file hashes.
2. **Corroboration**: +5 for each *additional independent original report*, up to
   +15. Reports are identified by their evidence key (canonical URL or report id).
   Three sources repeating the same blog post count as **one** report: the echo
   chamber does not inflate confidence. A source that cites no evidence counts as
   its own report.
3. **Type adjustment**, for example IPv4 −5, URL +3, SHA-256 +5, STIX pattern −10.
4. **Penalties**: each validation flag, for example `shared_infrastructure` −25,
   `generic_user_agent` −40, `legitimate_scanner` −50, `protected` −60. Also −30
   if any source labels the value benign, and −10 within 7 days of expiry.
5. **Analyst decision**: approval adds +5. A false positive caps the score at 10;
   a rejection caps it at 30.

Tiers: **high** at 80 or above, **contextual** at 50 or above, otherwise
**quarantine**. Both thresholds, and every number above, are configurable in
`policy.yaml`.

### Worked example

An IPv4 address reported by one reliability-B source with stated confidence 85,
last seen 14 days ago, citing one report:

| Factor | Input | Contribution |
|---|---|---|
| Source reliability | 80 (B) × 0.4 | 32 |
| Evidence strength | 85 × 0.4 | 34 |
| Recency | 0.5^(14/30) = 0.72 → 70% × 0.2 × 100 | 14 |
| Corroboration | 1 independent report | 0 |
| Type | ipv4-addr | −5 |
| **Score** | | **75: contextual** |

A second source citing a *different* report adds +5 (80: high). A second source
citing the *same* report adds nothing.

## Lifecycle and versioning

- **Versions.** An indicator gets a new STIX version, with a strictly later
  `modified`, only when its *publishable content* changes: pattern, name,
  description, labels, frameworks, ATT&CK techniques, confidence, tier,
  severity, flags, TLP, validity, sightings, revocation, sources, evidence or
  rationale. Re-ingesting unchanged data creates no version, and recency is
  stepped, so daily runs do not churn consumers. Every version is kept
  (`haidr-tix review show <id>` lists them).
- **Validity.** `valid_until` is the upstream value when given. Otherwise it is
  the last upstream sighting plus a per-type validity (30 days for IPs, 90 for
  domains and URLs, 365 for hashes). It is computed from upstream dates, never
  from when HAIDR-TIX happened to fetch the data. `haidr-tix expire` marks
  indicators past `valid_until`.
- **Disappearance.** When a source publishes a complete snapshot and a value is
  no longer in it, the assertion is marked missing and the indicator is flagged
  `needs_reconciliation`. It stays valid, but it is excluded from enforcement
  collections until an analyst resolves the question.
- **Upstream revocation.** This applies only when *every* active contributing
  source revokes the value. A single source's revocation is recorded and becomes
  a `revoked_vs_active` conflict.
- **Analyst revocation** (`haidr-tix revoke`) is final and published as a revoked
  STIX version. A revocation is emitted to every collection that published the
  indicator before, and to collections where it had been approved. A never-reviewed
  value is not disclosed through its revocation.
- **False positive or rejection** after publication is a *withdrawal*. The
  registry ends `valid_until` at the decision time as a new version, which is
  re-emitted once to the collections that published it, so consumers stop using
  it. `review reset` restores the computed validity, again as a new version.

## Conflicts

The registry opens a conflict, and never resolves it on its own judgement, when:

| Kind | Condition |
|---|---|
| `revoked_vs_active` | Some sources revoke the value while others still assert it |
| `benign_vs_malicious` | One source labels it benign, another malicious |
| `confidence_spread` | Stated confidences differ by more than 40 points |
| `framework_disagreement` | Sources attribute it to different frameworks |

A conflict closes automatically when its condition disappears. Otherwise an
analyst resolves it with a written resolution.

## Exclusions

`exclusions.yaml` extends (or with `mode: replace`, replaces) the built-in lists:

- `protected_networks` / `protected_domains`: your own and critical
  infrastructure. They are flagged `protected`, take a −60 penalty and never enter
  enforcement collections.
- `shared_infrastructure_networks` / `shared_infrastructure_domains`: CDNs,
  hosting and URL shorteners. Flagged `shared_infrastructure`.
- `generic_user_agents` / `scanner_user_agents`: regular expressions for
  common browsers and legitimate scanners.

Entries are validated at load time: a malformed network or regular expression
stops the program instead of being ignored. After changing exclusions, run
`haidr-tix rescore` so existing indicators pick up the new flags.

## Analyst standard operating procedure

Daily:

1. `haidr-tix review list`: pending indicators, highest confidence first.
2. For each item, run `haidr-tix review show <id>`. Check:
   - the sources, and whether more than one *independent* report exists;
   - the flags, and whether the value is shared infrastructure or a known scanner;
   - the evidence links, which should be reachable and describe malicious use;
   - the TLP, and whether the intended collection matches it.
3. Decide, always with a reason:
   - `haidr-tix review approve <id> --analyst <you> --reason "<why>" [--review-due YYYY-MM-DD]`
   - `haidr-tix review reject <id> ...`: not useful or not supported.
   - `haidr-tix review false-positive <id> ...`: benign. Withdrawn if already published.
   - `haidr-tix review reset <id> ...`: reopen a decision.
4. Behavioural objects: `haidr-tix review object <stix-id> --decision approve ...`.
5. `haidr-tix reconcile list`, then `haidr-tix reconcile resolve <id> --action keep|withdraw|revoke ...`.
6. `haidr-tix conflicts list`, then `haidr-tix conflicts resolve <id> --analyst <you> --resolution "<what and why>"`.

Scheduled:

- `haidr-tix expire`: the shipped scheduler runs it every 4 hours.
- `haidr-tix rescore`: schedule it daily. Recency decay and policy or exclusion
  changes reach an indicator only when it is rescored or re-ingested.
- `haidr-tix audit verify`: schedule it daily. A broken chain exits with status 1
  and must be investigated before the next publication.

Write commands take a single-writer lock. If another writer holds it, the
command exits with status 75 and changes nothing, so a scheduler can retry
safely.

Analyst identities are stored in the audit log. Use a role or team identity if
individual names should not be retained.
