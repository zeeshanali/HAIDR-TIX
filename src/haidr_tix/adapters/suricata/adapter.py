"""Suricata package: alert rules, datasets and hash lists (detection only).

* IPs: address-list rules in both directions, chunked and rate-limited per source.
* Domains: one string dataset (base64 lines) checked on ``dns.query``, ``tls.sni``
  and ``http.host`` after ``to_lowercase``. Exact names only; subdomains do not match.
* User agents: exact values in a dataset; prefixes (trailing ``*``) as
  ``content`` + ``startswith`` rules.
* URLs: ``http://`` only. HTTPS paths are not visible without decryption.
* Hashes: ``filemd5`` / ``filesha1`` / ``filesha256`` lists.

Every rule uses ``alert``: this package never drops traffic. SIDs come from a hash and
stay deterministic inside 9,200,000-9,299,999. :func:`check_rules_text` is a
lightweight structural check, not a substitute for ``suricata -T``.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from collections.abc import Iterable, Sequence
from typing import ClassVar
from urllib.parse import urlsplit

from pydantic import Field

from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterError,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    chunked,
    isoformat_z,
    register,
)
from haidr_tix.domain import ExportRecord, ObservableType

SID_MIN, SID_MAX = 9_200_000, 9_299_999
RULES_FILE = "haidr-tix.rules"
DOMAIN_SET, UA_SET = "haidr-tix-domains", "haidr-tix-ua"
_HASH_LIST = {
    ObservableType.FILE_MD5: ("filemd5", "haidr-tix-md5.txt"),
    ObservableType.FILE_SHA1: ("filesha1", "haidr-tix-sha1.txt"),
    ObservableType.FILE_SHA256: ("filesha256", "haidr-tix-sha256.txt"),
}
_IP = (ObservableType.IPV4, ObservableType.IPV6)
_ESCAPE = {'"': "|22|", ";": "|3B|", "\\": "|5C|", "|": "|7C|"}


class SuricataConfig(AdapterConfig):
    ip_list_chunk: int = Field(default=200, ge=1, le=1000)
    threshold_seconds: int = Field(default=3600, ge=60, le=86400)


def content_escape(text: str) -> str:
    """Escape a value for a Suricata ``content`` string (special and non-printable bytes as hex)."""
    out = []
    for ch in text:
        if ch in _ESCAPE:
            out.append(_ESCAPE[ch])
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.append("|" + " ".join(f"{b:02X}" for b in ch.encode()) + "|")
    return "".join(out).replace("||", " ")


def allocate_sids(keys: Iterable[str]) -> dict[str, int]:
    """Deterministic SIDs in [SID_MIN, SID_MAX]; collisions resolved by probing in sorted order."""
    span = SID_MAX - SID_MIN + 1
    used: set[int] = set()
    out: dict[str, int] = {}
    for key in sorted(set(keys)):
        n = int(hashlib.sha256(key.encode()).hexdigest(), 16) % span
        for _ in range(span):
            if SID_MIN + n not in used:
                break
            n = (n + 1) % span
        else:  # pragma: no cover - would need 100k rules
            raise AdapterError("suricata: SID range exhausted")
        used.add(SID_MIN + n)
        out[key] = SID_MIN + n
    return out


@register
class SuricataAdapter(PlatformAdapter):
    name: ClassVar[str] = "suricata"
    title: ClassVar[str] = "Suricata"
    mode: ClassVar[AdapterMode] = "detection"
    supported_types = frozenset(
        {*_IP, ObservableType.DOMAIN, ObservableType.URL, ObservableType.USER_AGENT, *_HASH_LIST}
    )
    docs_path: ClassVar[str] = "docs/integrations/suricata.md"
    config_model = SuricataConfig
    config: SuricataConfig

    def format_value(self, record: ExportRecord) -> str:
        if record.observable_type in (ObservableType.DOMAIN, *_HASH_LIST):
            return record.value.lower()
        return record.value

    def target_for(self, record: ExportRecord) -> str:
        t = record.observable_type
        if t in _IP:
            return "ip"
        if t is ObservableType.DOMAIN:
            return DOMAIN_SET
        if t is ObservableType.USER_AGENT:
            return "ua-prefix" if record.value.endswith("*") else UA_SET
        if t is ObservableType.URL:
            return "url"
        return _HASH_LIST[t][1]

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        if record.observable_type is ObservableType.URL:
            parts = urlsplit(record.value)
            if parts.scheme.lower() != "http":
                return "only http:// URLs are visible to Suricata without TLS decryption"
            if not parts.hostname:
                return "URL has no host"
        if record.observable_type is ObservableType.USER_AGENT:
            core = record.value[:-1] if record.value.endswith("*") else record.value
            if "*" in core:
                return "user agent contains '*' inside the value"
            if not core.strip():
                return "user agent prefix is empty"
        return None

    # --------------------------------------------------------------- build
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        entries = [self.make_entry(r) for r in selected]
        by_target: dict[str, list[ExportRecord]] = {}
        for r, e in zip(selected, entries, strict=True):
            by_target.setdefault(e.target, []).append(r)
        ips = sorted(
            {str(ipaddress.ip_network(r.value, strict=False)) for r in by_target.get("ip", [])},
            key=lambda v: (":" in v, v),
        )
        ip_chunks = list(chunked(ips, self.config.ip_list_chunk))
        domains = sorted({r.value.lower() for r in by_target.get(DOMAIN_SET, [])})
        uas = sorted({r.value for r in by_target.get(UA_SET, [])})
        prefixes = sorted({r.value[:-1] for r in by_target.get("ua-prefix", [])})
        urls = sorted({r.value for r in by_target.get("url", [])})
        hashes = {
            kw: sorted({r.value.lower() for r in by_target.get(fname, [])})
            for kw, fname in _HASH_LIST.values()
        }

        keys = [f"ip-in:{i}" for i in range(len(ip_chunks))] + [f"ip-out:{i}" for i in range(len(ip_chunks))]
        keys += ["dns", "tls", "http-host"] if domains else []
        keys += ["ua-exact"] if uas else []
        keys += [f"ua-prefix:{p}" for p in prefixes] + [f"url:{u}" for u in urls]
        keys += [f"hash:{kw}" for kw, vals in hashes.items() if vals]
        sid = allocate_sids(keys)

        stamp = isoformat_z(self.now)[:10].replace("-", "_")
        meta = f"metadata: created_by haidr_tix, updated_at {stamp};"
        thr = f"threshold: type limit, track by_src, count 1, seconds {self.config.threshold_seconds};"
        rules = [
            f"# HAIDR-TIX (https://tix.haidr.net) Suricata rules generated {isoformat_z(self.now)}. REVIEW "
            "BEFORE DEPLOYING.",
            "",
        ]
        for i, chunk in enumerate(ip_chunks):
            addr = "[" + ",".join(chunk) + "]"
            n = f"{i + 1:02d}"
            rules.append(
                f'alert ip {addr} any -> $HOME_NET any (msg:"HAIDR-TIX traffic from listed IP (list {n})"; '
                f"{thr} classtype:misc-attack; sid:{sid[f'ip-in:{i}']}; rev:1; {meta})"
            )
            rules.append(
                f'alert ip $HOME_NET any -> {addr} any (msg:"HAIDR-TIX traffic to listed IP (list {n})"; '
                f"{thr} classtype:bad-unknown; sid:{sid[f'ip-out:{i}']}; rev:1; {meta})"
            )
        if domains:
            ds = f"dataset:isset,{DOMAIN_SET},type string,load {DOMAIN_SET}.lst;"
            for key, proto, buf, label in (
                ("dns", "dns", "dns.query", "DNS query for"),
                ("tls", "tls", "tls.sni", "TLS SNI for"),
                ("http-host", "http", "http.host", "HTTP Host for"),
            ):
                rules.append(
                    f'alert {proto} $HOME_NET any -> any any (msg:"HAIDR-TIX {label} listed domain"; '
                    f"{buf}; to_lowercase; {ds} classtype:bad-unknown; sid:{sid[key]}; rev:1; {meta})"
                )
        if uas:
            rules.append(
                'alert http any any -> $HOME_NET any (msg:"HAIDR-TIX listed user agent"; http.user_agent; '
                f"dataset:isset,{UA_SET},type string,load {UA_SET}.lst; classtype:bad-unknown; "
                f"sid:{sid['ua-exact']}; rev:1; {meta})"
            )
        for p in prefixes:
            rules.append(
                'alert http any any -> $HOME_NET any (msg:"HAIDR-TIX listed user agent prefix"; '
                "http.user_agent; "
                f'content:"{content_escape(p)}"; startswith; classtype:bad-unknown; '
                f"sid:{sid[f'ua-prefix:{p}']}; rev:1; {meta})"
            )
        for u in urls:
            parts = urlsplit(u)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            rules.append(
                f'alert http $HOME_NET any -> any any (msg:"HAIDR-TIX request to listed URL"; '
                f'http.host; content:"{content_escape((parts.hostname or "").lower())}"; startswith; '
                "endswith; "
                f'http.uri; content:"{content_escape(path)}"; startswith; classtype:bad-unknown; '
                f"sid:{sid[f'url:{u}']}; rev:1; {meta})"
            )
        for kw, fname in _HASH_LIST.values():
            if hashes[kw]:
                rules.append(
                    f'alert http any any -> any any (msg:"HAIDR-TIX file with listed {kw[4:].upper()}"; '
                    f"{kw}:{fname}; classtype:bad-unknown; sid:{sid[f'hash:{kw}']}; rev:1; {meta})"
                )
        rules_text = "\n".join(rules) + "\n"
        problems = check_rules_text(rules_text)
        if problems:
            raise AdapterError(
                "suricata: generated rules failed the structural check: " + "; ".join(problems)
            )

        artifacts = [
            Artifact(path=RULES_FILE, content=rules_text, description=f"{len(sid)} alert rules"),
            Artifact(path=f"{DOMAIN_SET}.lst", content=_dataset(domains), description="base64 dataset lines"),
            Artifact(path=f"{UA_SET}.lst", content=_dataset(uas), description="base64 dataset lines"),
            *[
                Artifact(path=fname, content="".join(f"{h}\n" for h in hashes[kw]), description=f"{kw} list")
                for kw, fname in _HASH_LIST.values()
            ],
            Artifact(path="suricata.yaml.snippet", content=_YAML_SNIPPET, media_type="text/yaml"),
        ]
        warnings = []
        if any(hashes.values()):
            warnings.append(
                "File hash rules need file tracking and hashing enabled for the protocol (see the docs)."
            )
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            warnings=warnings,
            limits={"rules": len(sid), "sid_range": f"{SID_MIN}-{SID_MAX}", "ip_chunks": len(ip_chunks)},
        )

    def deployment_steps(self) -> list[str]:
        return [
            "Copy haidr-tix.rules, the .lst datasets and the hash lists to the default-rule-path "
            "(e.g. /var/lib/suricata/rules/).",
            "Merge suricata.yaml.snippet into suricata.yaml (rule-files, and datasets settings if needed).",
            "Run `suricata -T -c /etc/suricata/suricata.yaml` and fix any error before reloading.",
            "Reload rules (`suricatasc -c reload-rules` or SIGUSR2) and watch alert volume for a week.",
            "Check SIDs 9200000-9299999 are not used by another local ruleset.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Remove haidr-tix.rules from rule-files (or restore the previous package's files) and reload "
            "rules.",
        ]


def _dataset(values: Sequence[str]) -> str:
    return "".join(base64.b64encode(v.encode()).decode() + "\n" for v in values)


_YAML_SNIPPET = """\
# HAIDR-TIX: merge into suricata.yaml (Suricata 7 or later: datasets and to_lowercase are required).
rule-files:
  - haidr-tix.rules

# Datasets are loaded from the files named in the rules. Keep the .lst files next to
# haidr-tix.rules and confirm the resolved path with `suricata -T`.
datasets:
  defaults:
    memcap: 100mb
    hashsize: 2048
"""

# ---------------------------------------------------------------- checker
_HEADER = re.compile(
    r"^(?P<action>alert|drop|pass|reject) (?P<proto>[a-z0-9-]+) (?P<src>\S+) (?P<sport>\S+) "
    r"(?P<dir>->|<>) (?P<dst>\S+) (?P<dport>\S+) \((?P<opts>.*)\)$"
)
_KNOWN = {
    "msg",
    "sid",
    "rev",
    "classtype",
    "metadata",
    "threshold",
    "content",
    "startswith",
    "endswith",
    "dataset",
    "to_lowercase",
    "dns.query",
    "tls.sni",
    "http.host",
    "http.uri",
    "http.user_agent",
    "filemd5",
    "filesha1",
    "filesha256",
    "nocase",
    "flow",
    "reference",
}


def _split_options(opts: str) -> list[str] | None:
    parts, buf, in_q, esc = [], [], False, False
    for ch in opts:
        if esc:
            buf.append(ch)
            esc = False
        elif ch == "\\":
            buf.append(ch)
            esc = True
        elif ch == '"':
            buf.append(ch)
            in_q = not in_q
        elif ch == ";" and not in_q:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if in_q or "".join(buf).strip():
        return None
    return parts


def _valid_address(addr: str) -> bool:
    if addr in ("any",) or addr.startswith("$"):
        return True
    if addr.startswith("[") and addr.endswith("]"):
        items = addr[1:-1].split(",")
        return bool(items) and all(_valid_address(i) for i in items)
    try:
        ipaddress.ip_network(addr.lstrip("!"), strict=False)
    except ValueError:
        return False
    return True


def check_rules_text(text: str) -> list[str]:
    """Structural check of generated rules. Returns a list of problems (empty when clean)."""
    problems: list[str] = []
    sids: set[int] = set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        m = _HEADER.match(line)
        if not m:
            problems.append(f"line {n}: malformed rule header")
            continue
        if m["action"] != "alert":
            problems.append(f"line {n}: only alert rules are generated")
        for side in ("src", "dst"):
            if not _valid_address(m[side]):
                problems.append(f"line {n}: invalid {side} address")
        opts = _split_options(m["opts"])
        if opts is None:
            problems.append(f"line {n}: unbalanced quotes or missing final ';'")
            continue
        names = [o.split(":", 1)[0].strip() for o in opts]
        for name in names:
            if name not in _KNOWN:
                problems.append(f"line {n}: unexpected keyword {name!r}")
        for o in opts:
            if o.startswith("content:"):
                body = o[len("content:") :].strip()
                if not (body.startswith('"') and body.endswith('"')) or ";" in body or '"' in body[1:-1]:
                    problems.append(f"line {n}: content not quoted or not escaped")
        if "msg" not in names or "rev" not in names:
            problems.append(f"line {n}: msg and rev are required")
        sid_opts = [o for o in opts if o.startswith("sid:")]
        if len(sid_opts) != 1:
            problems.append(f"line {n}: exactly one sid is required")
            continue
        try:
            sid = int(sid_opts[0][4:])
        except ValueError:
            problems.append(f"line {n}: sid is not an integer")
            continue
        if not SID_MIN <= sid <= SID_MAX:
            problems.append(f"line {n}: sid {sid} outside {SID_MIN}-{SID_MAX}")
        if sid in sids:
            problems.append(f"line {n}: duplicate sid {sid}")
        sids.add(sid)
    return problems
