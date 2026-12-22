"""Structural YARA validation and a subset simulator.

``yara-python`` is not a dependency, so validation is structural: rule headers,
balanced braces, unique rule names, a ``condition`` section, string identifiers
referenced by the condition exist, and only safe modules are imported.

The simulator evaluates text strings (``nocase``/``ascii``/``wide``/``fullword``
honoured approximately), regular expressions, and conditions using ``and``,
``or``, ``not``, parentheses, ``$id``, ``any|all|N of them``, ``any|all|N of
($prefix*)`` and ``filesize <|<=|>|>= N[KB|MB]``. Rules using other constructs
are reported as "not simulated" by tests rather than silently passing.
"""

from __future__ import annotations

import operator
import re
from dataclasses import dataclass, field

from haidr_tix.detection_rules.validators.base import Findings, balanced

_ALLOWED_IMPORTS = {"pe", "elf", "math", "hash", "magic", "dotnet", "time", "string"}
_RULE = re.compile(
    r"(?P<mods>(?:\b(?:private|global)\s+)*)\brule\s+(?P<name>[A-Za-z_]\w*)\s*(?::\s*(?P<tags>[\w\s]+?))?\s*\{",
)
_STRING_DEF = re.compile(
    r"^\s*(?P<id>\$\w*)\s*=\s*(?P<val>\"(?:[^\"\\]|\\.)*\"|/(?:[^/\\\n]|\\.)+/[is]*|\{[0-9A-Fa-f?\s\[\]\-()|~]+\})"
    r"(?P<mods>.*)$",
    re.S,
)


def _mask_literals(text: str) -> str:
    """Blank the inside of string, regex and hex literals (offsets kept) so their keywords are ignored."""
    out = list(text)
    i, prev = 0, ""
    while i < len(text):
        c = text[i]
        if c == '"' or (c == "/" and prev == "=") or (c == "{" and prev == "="):
            close = {'"': '"', "/": "/", "{": "}"}[c]
            j = i + 1
            while j < len(text) and text[j] != close:
                j += 2 if text[j] == "\\" and c != "{" else 1
            for k in range(i + 1, min(j, len(text))):
                if out[k] != "\n":
                    out[k] = "x"
            i, prev = j + 1, close
            continue
        if not c.isspace():
            prev = c
        i += 1
    return "".join(out)


_COMPARE = {
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
    "==": operator.eq,
}
_SAFE_TOKENS = {"True", "False", "and", "or", "not", "(", ")"}


@dataclass
class YaraString:
    ident: str
    kind: str  # text | regex | hex
    value: str
    modifiers: set[str] = field(default_factory=set)


@dataclass
class YaraRule:
    name: str
    strings: list[YaraString]
    condition: str
    meta: dict[str, str]


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    out = []
    for line in text.splitlines():
        # remove // comments that are not inside a string
        in_q, i, cut = False, 0, len(line)
        while i < len(line):
            c = line[i]
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_q = not in_q
            if not in_q and line.startswith("//", i):
                cut = i
                break
            i += 1
        out.append(line[:cut] + " " * (len(line) - cut))  # keep offsets stable
    return "\n".join(out)


def _body_end(text: str, start: int) -> int:
    depth, in_q, i = 0, False, start
    while i < len(text):
        c = text[i]
        if c == "\\" and in_q:
            i += 2
            continue
        if c == '"':
            in_q = not in_q
        elif not in_q and c == "{":
            depth += 1
        elif not in_q and c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced braces in rule body")


def rule_block(text: str, name: str) -> str | None:
    """Return the full source of rule ``name`` (header to closing brace), or None.

    Headers inside comments or literals are ignored; braces inside string, regex and
    hex literals do not count.
    """
    masked = _mask_literals(_strip_comments(text))
    m = re.search(rf"(?m)^[ \t]*(?:(?:private|global)\s+)*rule\s+{re.escape(name)}\b", masked)
    if not m:
        return None
    start = masked.find("{", m.end())
    if start == -1:
        return None
    try:
        end = _body_end(masked, start)
    except ValueError:
        return None
    return text[m.start() : end + 1].strip()


def header_names(text: str) -> list[str]:
    """Names of every rule header in ``text`` (including rules whose body fails to parse)."""
    return [m.group("name") for m in _RULE.finditer(_mask_literals(_strip_comments(text)))]


def parse(text: str) -> tuple[list[YaraRule], Findings]:
    out = Findings()
    clean = _strip_comments(text)
    masked_all = _mask_literals(clean)
    for imp in re.findall(r'^\s*import\s+"([^"]+)"', clean, re.M):
        if imp not in _ALLOWED_IMPORTS:
            out.error("yara-import", f"module {imp!r} is not allowed", "")
    rules: list[YaraRule] = []
    for m in _RULE.finditer(masked_all):
        name = m.group("name")
        try:
            end = _body_end(masked_all, m.end() - 1)
        except ValueError as exc:
            out.error("yara-braces", str(exc), name)
            continue
        body = clean[m.end() : end]
        masked = _mask_literals(body)
        marks = list(re.finditer(r"\b(meta|strings|condition)\s*:", masked))
        parts: dict[str, str] = {}
        for i, mk in enumerate(marks):
            stop = marks[i + 1].start() if i + 1 < len(marks) else len(body)
            parts[mk.group(1)] = body[mk.end() : stop]
        if "condition" not in parts or not parts["condition"].strip():
            out.error("yara-condition", "rule has no condition", name)
            continue
        strings: list[YaraString] = []
        section = parts.get("strings") or ""
        starts = [d.start() for d in re.finditer(r"\$\w*\s*=", _mask_literals(section))]
        if section.strip() and (not starts or section[: starts[0]].strip()):
            out.error("yara-string", f"cannot parse strings section {section.strip()[:60]!r}", name)
        for i, s0 in enumerate(starts):
            segment = section[s0 : starts[i + 1] if i + 1 < len(starts) else len(section)].strip()
            sm = _STRING_DEF.match(segment)
            if not sm:
                out.error("yara-string", f"cannot parse string definition {segment[:60]!r}", name)
                continue
            val = sm.group("val")
            kind = "text" if val.startswith('"') else "regex" if val.startswith("/") else "hex"
            mods = set(re.findall(r"\b([a-z0-9_]+)(?:\([^)]*\))?", sm.group("mods")))
            strings.append(YaraString(sm.group("id"), kind, val, mods))
        meta = dict(re.findall(r'\b(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"', parts.get("meta") or ""))
        rules.append(YaraRule(name, strings, " ".join(parts["condition"].split()), meta))
    return rules, out


def validate(text: str, *, location: str = "") -> Findings:
    rules, out = parse(text)
    if balanced(_mask_literals(_strip_comments(text)), {"{": "}"}):
        out.error("yara-braces", "unbalanced braces", location)
    if not rules and out.ok:
        out.error("yara-empty", "no rules found", location)
    names: set[str] = set()
    for r in rules:
        if r.name in names:
            out.error("yara-duplicate", f"duplicate rule name {r.name}", location)
        names.add(r.name)
        ids = {s.ident for s in r.strings}
        for ref in re.findall(r"[$#@!](\w+)\*?", r.condition):
            if not any(i == f"${ref}" or i.startswith(f"${ref}") for i in ids):
                out.error(
                    "yara-undefined-string", f"{r.name}: condition references undefined ${ref}", location
                )
        if "them" in r.condition and not r.strings:
            out.error("yara-them", f"{r.name}: 'them' used but no strings defined", location)
        for key in ("description", "author", "reference"):
            if key not in r.meta:
                out.warning("yara-meta", f"{r.name}: meta.{key} is recommended", location)
    return out


# ------------------------------------------------------------------ simulator
def _string_hits(s: YaraString, data: bytes) -> bool:
    if s.kind == "hex":
        raise ValueError("hex strings are not simulated")
    text = data.decode("latin-1")
    if s.kind == "regex":
        m = re.match(r"^/(.*)/([is]*)$", s.value, re.S)
        if not m:
            raise ValueError(f"bad regex {s.value}")
        nocase = "i" in m.group(2) or "nocase" in s.modifiers
        flags = (re.I if nocase else 0) | (re.S if "s" in m.group(2) else 0)
        return re.search(m.group(1), text, flags) is not None
    needle = bytes(s.value[1:-1], "latin-1").decode("unicode_escape")
    hay = text
    if "nocase" in s.modifiers:
        needle, hay = needle.lower(), hay.lower()
    if "fullword" in s.modifiers:
        return re.search(rf"(?<![A-Za-z0-9]){re.escape(needle)}(?![A-Za-z0-9])", hay) is not None
    found = needle in hay
    if not found and "wide" in s.modifiers:
        found = "\x00".join(needle) in hay
    return found


def evaluate(rule: YaraRule, data: bytes) -> bool:
    hits = {s.ident: _string_hits(s, data) for s in rule.strings}
    cond = rule.condition

    def of_expr(m: re.Match[str]) -> str:
        quant, target = m.group(1), m.group(2)
        if target == "them":
            vals = list(hits.values())
        else:
            prefixes = [p.strip().rstrip("*") for p in target.strip("()").split(",")]
            vals = [v for k, v in hits.items() if any(k.startswith(p) for p in prefixes)]
        if quant == "any":
            return str(any(vals))
        if quant == "all":
            return str(all(vals) and bool(vals))
        return str(sum(vals) >= int(quant))

    py = re.sub(r"\b(any|all|\d+)\s+of\s+(them|\([^)]*\))", of_expr, cond)

    def size_expr(m: re.Match[str]) -> str:
        n = int(m.group(2)) * {"KB": 1024, "MB": 1024 * 1024, "": 1}[m.group(3) or ""]
        return str(_COMPARE[m.group(1)](len(data), n))

    py = re.sub(r"filesize\s*(<=|>=|<|>|==)\s*(\d+)\s*(KB|MB)?", size_expr, py)
    py = re.sub(r"\$\w+", lambda m: str(hits[m.group(0)]), py)
    tokens = re.findall(r"\w+|\S", py)
    if not tokens or any(t not in _SAFE_TOKENS for t in tokens):
        raise ValueError(f"condition construct not simulated: {rule.condition!r}")
    # Only True/False/and/or/not/parentheses remain (checked above), so evaluation is safe.
    return bool(eval(py, {"__builtins__": {}}, {}))  # noqa: S307
