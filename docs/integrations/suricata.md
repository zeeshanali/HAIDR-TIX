# Suricata adapter

> **Status: mock-tested.** Unit tests check the rules with a built-in structural checker
> (`check_rules_text`), check SID uniqueness and the range, and check escaping. Not yet
> loaded with `suricata -T` in CI. Run that yourself before deploying.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

| File | Purpose |
| --- | --- |
| `haidr-tix.rules` | `alert` rules only. This package never drops traffic. |
| `haidr-tix-domains.lst`, `haidr-tix-ua.lst` | String datasets (base64, one value per line). |
| `haidr-tix-md5.txt`, `haidr-tix-sha1.txt`, `haidr-tix-sha256.txt` | Hash lists for `filemd5` / `filesha1` / `filesha256`. |
| `suricata.yaml.snippet` | `rule-files` and dataset defaults. |

Rules:

- **IP**: address-list rules in both directions (`[list] any -> $HOME_NET any`, and the
  reverse), chunked (`ip_list_chunk`), with `threshold: type limit, track by_src`.
- **Domains**: `dns.query`, `tls.sni` and `http.host`, each with `to_lowercase` and
  `dataset:isset`. Exact names only: subdomains do not match.
- **User agents**: exact values via dataset. Prefixes (trailing `*`) via `content` plus
  `startswith`, with `"`, `;`, `\`, `|` and non-printable bytes hex-escaped.
- **URLs**: `http://` only (host plus URI prefix). HTTPS paths are excluded with a reason.
- **Hashes**: `filemd5` / `filesha1` / `filesha256` on HTTP file transfers.

SIDs are derived from a hash and stay stable inside **9,200,000-9,299,999**. Make sure no
other local ruleset uses that range. Suricata 7 or later is required (datasets and
`to_lowercase`).

## Configuration

| Option | Default |
| --- | --- |
| `ip_list_chunk` | `200` addresses per rule |
| `threshold_seconds` | `3600` |

## Deploy

1. Copy the rules, datasets and hash lists to the default rule path.
2. Merge `suricata.yaml.snippet`. File-hash rules need file tracking and hashing
   enabled for the protocol: see the Suricata file-extraction documentation.
3. `suricata -T -c /etc/suricata/suricata.yaml`, then reload rules.

## Not supported

SHA-512 and STIX patterns.
