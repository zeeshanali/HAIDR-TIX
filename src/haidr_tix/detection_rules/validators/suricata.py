"""Suricata rule validation and a small simulator for HAIDR's own rules.

Validation is structural (Suricata itself is not required): header, balanced
quotes/parentheses, option parsing, ``msg``/``sid``/``rev`` presence, unique sids,
the local sid range for HAIDR rules, and alert-only actions (HAIDR never ships
``drop``/``reject`` rules; enforcement is a reviewed, local decision).

The simulator supports the subset HAIDR rules use: sticky buffers
``http.user_agent``, ``http.host``, ``http.uri``, ``tls.sni``, ``dns.query`` with
``content`` and the modifiers ``nocase``, ``startswith``, ``endswith``,
``dotprefix``. It exists to test rule logic against synthetic traffic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from haidr_tix.detection_rules.validators.base import Findings

LOCAL_SID_RANGE = (9_100_000, 9_199_999)
_ACTIONS = {"alert", "pass", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth"}
_HEADER = re.compile(
    r"^(?P<action>\w+)\s+(?P<proto>[\w-]+)\s+(?P<src>\S+)\s+(?P<sport>\S+)\s+(?P<dir>->|<>)\s+"
    r"(?P<dst>\S+)\s+(?P<dport>\S+)\s*\((?P<opts>.*)\)\s*$",
    re.S,
)
STICKY_BUFFERS = ("http.user_agent", "http.host", "http.uri", "tls.sni", "dns.query", "http.method")


@dataclass
class SuricataRule:
    action: str
    proto: str
    header: dict[str, str]
    options: list[tuple[str, str | None]]
    raw: str
    line: int

    def opt(self, key: str) -> str | None:
        for k, v in self.options:
            if k == key:
                return v
        return None

    @property
    def sid(self) -> int | None:
        v = self.opt("sid")
        return int(v) if v and v.strip().isdigit() else None

    @property
    def msg(self) -> str | None:
        v = self.opt("msg")
        return v.strip().strip('"') if v else None


def _split_options(opts: str) -> list[tuple[str, str | None]]:
    """Split ``k:v; k2; k3:"a;b";`` honouring quotes and backslash escapes."""
    out: list[tuple[str, str | None]] = []
    buf, in_q, i = "", False, 0
    while i < len(opts):
        ch = opts[i]
        if ch == "\\" and i + 1 < len(opts):
            buf += opts[i : i + 2]
            i += 2
            continue
        if ch == '"':
            in_q = not in_q
        if ch == ";" and not in_q:
            item = buf.strip()
            if item:
                if ":" in item:
                    k, v = item.split(":", 1)
                    out.append((k.strip(), v.strip()))
                else:
                    out.append((item, None))
            buf = ""
        else:
            buf += ch
        i += 1
    if in_q:
        raise ValueError("unbalanced double quote in rule options")
    if buf.strip():
        raise ValueError(f"option not terminated by ';': {buf.strip()!r}")
    return out


def logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines; drop comments and blanks."""
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for n, line in enumerate(text.splitlines(), 1):
        stripped = line.rstrip()
        if not buf and (not stripped.strip() or stripped.lstrip().startswith("#")):
            continue
        if not buf:
            start = n
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += stripped
        out.append((start, buf.strip()))
        buf = ""
    if buf:
        out.append((start, buf.strip()))
    return out


def parse_rules(text: str) -> tuple[list[SuricataRule], Findings]:
    findings = Findings()
    rules: list[SuricataRule] = []
    for line_no, line in logical_lines(text):
        m = _HEADER.match(line)
        loc = f"line {line_no}"
        if not m:
            findings.error("suricata-header", "cannot parse rule header", loc)
            continue
        if m.group("action") not in _ACTIONS:
            findings.error("suricata-action", f"unknown action {m.group('action')!r}", loc)
            continue
        try:
            options = _split_options(m.group("opts"))
        except ValueError as exc:
            findings.error("suricata-options", str(exc), loc)
            continue
        header = {k: m.group(k) for k in ("src", "sport", "dir", "dst", "dport")}
        rules.append(SuricataRule(m.group("action"), m.group("proto"), header, options, line, line_no))
    return rules, findings


def validate(
    text: str,
    *,
    sid_range: tuple[int, int] | None = LOCAL_SID_RANGE,
    allow_enforcement: bool = False,
    location: str = "",
) -> Findings:
    rules, findings = parse_rules(text)
    seen: dict[int, int] = {}
    if not rules and findings.ok:
        findings.error("suricata-empty", "no rules found", location)
    for r in rules:
        loc = f"{location} line {r.line}".strip()
        if not r.msg:
            findings.error("suricata-msg", "msg is required", loc)
        if r.sid is None:
            findings.error("suricata-sid", "numeric sid is required", loc)
        else:
            if r.sid in seen:
                findings.error(
                    "suricata-sid-duplicate", f"sid {r.sid} already used on line {seen[r.sid]}", loc
                )
            seen[r.sid] = r.line
            if sid_range and not sid_range[0] <= r.sid <= sid_range[1]:
                findings.error("suricata-sid-range", f"sid {r.sid} outside local range {sid_range}", loc)
        rev = r.opt("rev")
        if not rev or not rev.isdigit():
            findings.error("suricata-rev", "numeric rev is required", loc)
        if r.action != "alert" and not allow_enforcement:
            findings.error(
                "suricata-enforcement",
                f"action {r.action!r}: HAIDR ships alert-only rules; "
                "enforcement is a local, reviewed decision",
                loc,
            )
        if r.opt("content") is None and r.opt("pcre") is None and r.proto not in ("ip", "tcp", "udp", "icmp"):
            findings.warning("suricata-no-content", "rule has no content/pcre match", loc)
    return findings


# ----------------------------------------------------------------- simulation
@dataclass
class _ContentMatch:
    buffer: str
    content: str
    nocase: bool = False
    startswith: bool = False
    endswith: bool = False
    dotprefix: bool = False


@dataclass
class SimulatedEvent:
    """Synthetic application-layer event (one HTTP request, TLS hello or DNS query)."""

    proto: str
    fields: dict[str, str] = field(default_factory=dict)


def _decode_content(raw: str) -> str:
    v = raw.strip()
    if v.startswith("!"):
        raise ValueError("negated content is not simulated")
    v = v.strip('"')
    # |hex| blocks
    v = re.sub(
        r"\|([0-9A-Fa-f ]+)\|", lambda m: bytes.fromhex(m.group(1).replace(" ", "")).decode("latin-1"), v
    )
    return v.replace('\\"', '"').replace("\\;", ";").replace("\\\\", "\\")


def compile_matches(rule: SuricataRule) -> list[_ContentMatch]:
    matches: list[_ContentMatch] = []
    buffer: str | None = None
    for k, v in rule.options:
        if k in STICKY_BUFFERS:
            buffer = k
        elif k == "content":
            if buffer is None:
                raise ValueError(
                    f"sid {rule.sid}: content without a supported sticky buffer is not simulated"
                )
            matches.append(_ContentMatch(buffer=buffer, content=_decode_content(v or "")))
        elif k in ("nocase", "startswith", "endswith") and matches:
            setattr(matches[-1], k, True)
        elif k == "dotprefix":
            if not buffer:
                raise ValueError("dotprefix without buffer")
            matches.append(_ContentMatch(buffer=buffer, content="", dotprefix=True))
        elif k in ("pcre",):
            raise ValueError(f"sid {rule.sid}: pcre is not simulated")
    # fold dotprefix markers into the next content on the same buffer
    folded: list[_ContentMatch] = []
    pending_dot: set[str] = set()
    for m in matches:
        if m.dotprefix and not m.content:
            pending_dot.add(m.buffer)
            continue
        if m.buffer in pending_dot:
            m.dotprefix = True
        folded.append(m)
    return folded


_PROTO_COMPAT = {"http": {"http"}, "tls": {"tls"}, "dns": {"dns"}, "tcp": {"http", "tls"}, "udp": {"dns"}}


def rule_matches(rule: SuricataRule, event: SimulatedEvent) -> bool:
    if event.proto not in _PROTO_COMPAT.get(rule.proto, {rule.proto}):
        return False
    for m in compile_matches(rule):
        value = event.fields.get(m.buffer)
        if value is None:
            return False
        if m.dotprefix:
            value = "." + value
        hay, needle = (value.lower(), m.content.lower()) if m.nocase else (value, m.content)
        if m.startswith and not hay.startswith(needle):
            return False
        if m.endswith and not hay.endswith(needle):
            return False
        if needle not in hay:
            return False
    return True


def simulate(text: str, event: SimulatedEvent) -> list[int]:
    """Return the sids of rules in ``text`` that match ``event``."""
    rules, findings = parse_rules(text)
    if not findings.ok:
        raise ValueError("; ".join(str(f) for f in findings.errors))
    return [r.sid for r in rules if r.sid is not None and rule_matches(r, event)]
