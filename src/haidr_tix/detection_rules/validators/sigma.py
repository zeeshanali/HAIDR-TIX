"""Structural Sigma validation and a subset evaluator.

``pySigma`` is not a dependency, so validation is structural: required fields,
UUID id, status/level vocabularies, ATT&CK tags, logsource, and that every
identifier in ``condition`` refers to a defined search identifier.

The evaluator supports field maps / lists of maps, the modifiers ``contains``,
``startswith``, ``endswith``, ``re``, ``all`` and conditions built from
identifiers, ``and``, ``or``, ``not``, parentheses, ``1 of X*``, ``all of X*``
and ``1 of them``/``all of them``. It is used to test HAIDR rules against
synthetic events only.
"""

from __future__ import annotations

import fnmatch
import re
import uuid
from typing import Any

import yaml

from haidr_tix.detection_rules.validators.base import Findings

_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
_LEVELS = {"informational", "low", "medium", "high", "critical"}
_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?|[a-z_-]+)$|^(cve|tlp|detection|car)\.[\w.-]+$")
_COND_TOKEN = re.compile(r"\(|\)|\b(?:and|or|not|of|them|all|\d+)\b|[A-Za-z_][\w*]*")
_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cased", "windash", "base64", "exists"}


def load(text: str) -> dict[str, Any]:
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError("sigma rule must be a YAML mapping")
    return doc


def validate(text: str, *, location: str = "") -> Findings:
    out = Findings()
    try:
        doc = load(text)
    except (yaml.YAMLError, ValueError) as exc:
        out.error("sigma-yaml", str(exc), location)
        return out
    for key in ("title", "id", "status", "logsource", "detection", "level"):
        if key not in doc:
            out.error("sigma-missing-field", f"missing {key!r}", location)
    if not out.ok:
        return out
    try:
        uuid.UUID(str(doc["id"]))
    except ValueError:
        out.error("sigma-id", "id must be a UUID", location)
    if doc["status"] not in _STATUS:
        out.error("sigma-status", f"status must be one of {sorted(_STATUS)}", location)
    if doc["level"] not in _LEVELS:
        out.error("sigma-level", f"level must be one of {sorted(_LEVELS)}", location)
    for tag in doc.get("tags", []) or []:
        if not _TAG.match(str(tag)):
            out.error("sigma-tag", f"invalid tag {tag!r}", location)
    ls = doc["logsource"]
    if not isinstance(ls, dict) or not ({"product", "category", "service"} & set(ls)):
        out.error("sigma-logsource", "logsource needs product, category or service", location)
    det = doc["detection"]
    if not isinstance(det, dict) or "condition" not in det:
        out.error("sigma-detection", "detection needs a condition", location)
        return out
    idents = {k for k in det if k not in ("condition", "timeframe")}
    if not idents:
        out.error("sigma-detection", "detection has no search identifiers", location)
    for name in idents:
        for fld in _iter_fields(det[name]):
            mods = fld.split("|")[1:]
            unknown = [m for m in mods if m not in _MODIFIERS]
            if unknown:
                out.error("sigma-modifier", f"unknown modifier(s) {unknown} in {name}.{fld}", location)
    conditions = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    for cond in conditions:
        for tok in _COND_TOKEN.findall(str(cond)):
            if tok in ("(", ")", "and", "or", "not", "of", "them", "all") or tok.isdigit():
                continue
            if "*" in tok:
                if not fnmatch.filter(idents, tok):
                    out.error("sigma-condition", f"pattern {tok!r} matches no search identifier", location)
            elif tok not in idents:
                out.error("sigma-condition", f"condition references undefined identifier {tok!r}", location)
    if not doc.get("falsepositives"):
        out.warning("sigma-falsepositives", "falsepositives should be documented", location)
    return out


def _iter_fields(sel: Any) -> list[str]:
    if isinstance(sel, dict):
        return list(sel)
    if isinstance(sel, list):
        return [k for item in sel if isinstance(item, dict) for k in item]
    return []


# ------------------------------------------------------------------ evaluator
def _match_value(actual: Any, expected: Any, mods: list[str]) -> bool:
    if actual is None:
        return expected is None
    a = str(actual)
    e = str(expected)
    if "re" in mods:
        return re.search(e, a) is not None
    if "cased" not in mods:
        a, e = a.lower(), e.lower()
    if "contains" in mods:
        return e in a
    if "startswith" in mods:
        return a.startswith(e)
    if "endswith" in mods:
        return a.endswith(e)
    if "*" in e or "?" in e:
        return fnmatch.fnmatchcase(a, e)
    return a == e


def _match_map(sel: dict[str, Any], event: dict[str, Any]) -> bool:
    for key, expected in sel.items():
        field, *mods = key.split("|")
        values = expected if isinstance(expected, list) else [expected]
        actual = event.get(field)
        hits = [_match_value(actual, v, mods) for v in values]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


def _match_selection(sel: Any, event: dict[str, Any]) -> bool:
    if isinstance(sel, dict):
        return _match_map(sel, event)
    if isinstance(sel, list):
        return any(_match_map(item, event) for item in sel if isinstance(item, dict))
    raise ValueError("keyword selections are not supported by the evaluator")


def evaluate(text: str, event: dict[str, Any]) -> bool:
    doc = load(text)
    det = doc["detection"]
    idents = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
    results = {k: _match_selection(v, event) for k, v in idents.items()}
    tokens = _COND_TOKEN.findall(str(det["condition"]))
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def primary() -> bool:
        tok = take()
        if tok == "(":
            val = expr()
            if take() != ")":
                raise ValueError("expected ')'")
            return val
        if tok == "not":
            return not primary()
        if tok.isdigit() or tok == "all":
            if take() != "of":
                raise ValueError("expected 'of'")
            target = take()
            names = list(results) if target == "them" else fnmatch.filter(results, target)
            vals = [results[n] for n in names]
            return all(vals) if tok == "all" else sum(vals) >= int(tok)
        return results[tok]

    def term() -> bool:
        val = primary()
        while peek() == "and":
            take()
            rhs = primary()
            val = val and rhs
        return val

    def expr() -> bool:
        val = term()
        while peek() == "or":
            take()
            rhs = term()
            val = val or rhs
        return val

    result = expr()
    if pos != len(tokens):
        raise ValueError(f"unexpected token {tokens[pos]!r} in condition")
    return result
