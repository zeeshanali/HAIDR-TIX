"""Wazuh rule-file validation and a regex simulator.

Wazuh rule files contain several top-level ``<group>`` elements, so the text is
wrapped in a synthetic root before parsing with the standard-library XML parser
(``defusedxml`` style protections: DTDs and entities are rejected up front).

Checks: well-formed XML, rule ids in the local range (100000-120000), unique ids,
levels 0-15, a description, valid ATT&CK ids in ``<mitre>``, and that
``type="pcre2"`` regexes compile (Python ``re`` is used as an approximation).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from haidr_tix.detection_rules.validators.base import Findings

LOCAL_RULE_RANGE = (100_000, 120_000)
_ATTACK = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@dataclass
class WazuhRule:
    id: int
    level: int
    description: str
    element: ET.Element


def parse(text: str) -> ET.Element:
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
        raise ValueError("DTDs and entities are not allowed in rule files")
    body = re.sub(r"<\?xml[^>]*\?>", "", text)
    return ET.fromstring(f"<haidr_root>{body}</haidr_root>")  # noqa: S314 - DTD/entities rejected above


def rules(root: ET.Element) -> list[WazuhRule]:
    out = []
    for el in root.iter("rule"):
        out.append(
            WazuhRule(
                id=int(el.get("id", "-1")) if (el.get("id") or "").isdigit() else -1,
                level=int(el.get("level", "-1")) if (el.get("level") or "").isdigit() else -1,
                description=(el.findtext("description") or "").strip(),
                element=el,
            )
        )
    return out


def validate(text: str, *, rule_range: tuple[int, int] = LOCAL_RULE_RANGE, location: str = "") -> Findings:
    out = Findings()
    try:
        root = parse(text)
    except (ET.ParseError, ValueError) as exc:
        out.error("wazuh-xml", str(exc), location)
        return out
    found = rules(root)
    if not found:
        out.error("wazuh-empty", "no <rule> elements", location)
    seen: set[int] = set()
    for r in found:
        loc = f"{location} rule {r.id}".strip()
        if r.id < 0:
            out.error("wazuh-id", "rule id must be numeric", loc)
        elif not rule_range[0] <= r.id <= rule_range[1]:
            out.error("wazuh-id-range", f"rule id outside local range {rule_range}", loc)
        if r.id in seen:
            out.error("wazuh-id-duplicate", "duplicate rule id", loc)
        seen.add(r.id)
        if not 0 <= r.level <= 15:
            out.error("wazuh-level", "level must be 0-15", loc)
        if not r.description:
            out.error("wazuh-description", "description is required", loc)
        for mid in r.element.iter("id"):
            if not _ATTACK.match((mid.text or "").strip()):
                out.error("wazuh-mitre", f"invalid ATT&CK id {mid.text!r}", loc)
        for tag in ("regex", "match", "field"):
            for el in r.element.iter(tag):
                if el.get("type") == "pcre2":
                    try:
                        re.compile(el.text or "")
                    except re.error as exc:
                        out.error("wazuh-regex", f"<{tag}> pcre2 does not compile: {exc}", loc)
        if not any(
            r.element.find(t) is not None for t in ("if_sid", "if_group", "if_matched_sid", "decoded_as")
        ):
            out.warning(
                "wazuh-parent",
                "rule has no parent (if_sid/if_group/decoded_as); it is evaluated on all events",
                loc,
            )
    return out


def simulate(text: str, event: dict[str, str], *, parent_sids: set[int] | None = None) -> list[int]:
    """Return ids of rules whose pcre2 ``<regex>``/``<match>``/``<field>`` conditions match.

    ``event`` holds ``full_log`` and decoded fields; ``parent_sids`` are the rule ids
    assumed to have fired already (to satisfy ``if_sid``). Frequency rules and CDB
    lists are not simulated and never match here.
    """
    parent_sids = parent_sids or set()
    matched: list[int] = []
    for r in rules(parse(text)):
        el = r.element
        if el.get("frequency") or el.find("list") is not None:
            continue
        if_sid = el.findtext("if_sid")
        if if_sid and not (
            {int(s) for s in re.split(r"[,\s]+", if_sid.strip()) if s} & (parent_sids | set(matched))
        ):
            continue
        ok = True
        for tag in ("match", "regex"):
            for c in el.findall(tag):
                pattern = c.text or ""
                hay = event.get("full_log", "")
                hit = re.search(pattern, hay) if c.get("type") == "pcre2" else (pattern in hay)
                if bool(hit) == (c.get("negate") == "yes"):
                    ok = False
        for c in el.findall("field"):
            value = event.get(c.get("name", ""))
            if value is None or re.search(c.text or "", value) is None:
                ok = False
        if ok:
            matched.append(r.id)
    return matched
