"""Zeek script sanity checks and Intel-framework file validation.

``zeek`` is not a dependency, so script checks are structural: balanced braces
and parentheses outside strings and comments, terminated strings, and a deny-list
of functions that execute commands (HAIDR rules must never run anything).

Intel files follow the Zeek Intel framework format: a ``#fields`` header that
starts with ``indicator`` and ``indicator_type``, tab-separated rows with the
same number of columns, and known ``Intel::`` types.
"""

from __future__ import annotations

import re

from haidr_tix.detection_rules.validators.base import Findings, balanced

INTEL_TYPES = {
    "Intel::ADDR", "Intel::SUBNET", "Intel::URL", "Intel::SOFTWARE", "Intel::EMAIL", "Intel::DOMAIN",
    "Intel::USER_NAME", "Intel::CERT_HASH", "Intel::PUBKEY_HASH", "Intel::FILE_HASH", "Intel::FILE_NAME",
}  # fmt: skip
_FORBIDDEN = re.compile(r"\b(system|system_env|piped_exec|Exec::run|unlink|rmdir|rename)\s*\(")


def _strip(script: str) -> str:
    out, in_q, i = [], False, 0
    while i < len(script):
        c = script[i]
        if in_q:
            if c == "\\":
                out.append("  ")
                i += 2
                continue
            if c == '"':
                in_q = False
            elif c == "\n":
                raise ValueError("unterminated string literal")
            out.append(" " if c != "\n" else "\n")
            i += 1
            continue
        if c == '"':
            in_q = True
            out.append(" ")
        elif c == "#":
            j = script.find("\n", i)
            j = len(script) if j == -1 else j
            out.append(" " * (j - i))
            i = j
            continue
        else:
            out.append(c)
        i += 1
    if in_q:
        raise ValueError("unterminated string literal")
    return "".join(out)


def validate_script(text: str, *, location: str = "") -> Findings:
    out = Findings()
    try:
        code = _strip(text)
    except ValueError as exc:
        out.error("zeek-syntax", str(exc), location)
        return out
    problem = balanced(code)
    if problem:
        out.error("zeek-brackets", problem, location)
    m = _FORBIDDEN.search(code)
    if m:
        out.error(
            "zeek-forbidden", f"command execution / filesystem call {m.group(1)!r} is not allowed", location
        )
    if not re.search(r"^\s*(module|@load|event|redef|export)\b", code, re.M):
        out.error("zeek-structure", "no module, @load, event, redef or export found", location)
    if "NOTICE(" not in code and "Intel::" not in code and "Log::write" not in code:
        out.warning("zeek-output", "script raises no notice, intel match or log record", location)
    return out


def validate_intel(text: str, *, location: str = "") -> Findings:
    out = Findings()
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("#fields\t"):
        out.error("zeek-intel-header", "first line must be a tab-separated '#fields' header", location)
        return out
    fields = lines[0][len("#fields\t") :].split("\t")
    if fields[:2] != ["indicator", "indicator_type"]:
        out.error("zeek-intel-header", "fields must start with indicator, indicator_type", location)
        return out
    if "meta.source" not in fields:
        out.error("zeek-intel-header", "meta.source is required", location)
    for n, line in enumerate(lines[1:], 2):
        if line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != len(fields):
            out.error("zeek-intel-row", f"expected {len(fields)} columns, got {len(cols)}", f"line {n}")
            continue
        if cols[1] not in INTEL_TYPES:
            out.error("zeek-intel-type", f"unknown indicator_type {cols[1]!r}", f"line {n}")
        if not cols[0] or any(c == "" for c in cols):
            out.error("zeek-intel-row", "empty column (use '-' for unset)", f"line {n}")
    return out
