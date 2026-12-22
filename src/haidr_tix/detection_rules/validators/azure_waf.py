"""Azure WAF custom-rule validation and evaluation.

HAIDR ships custom-rule *proposals* in a small wrapper document::

    {
      "format": "haidr-tix/azure-waf-custom-rules/v1",
      "target": "application_gateway" | "front_door",
      "customRules": [ ... rules in the target's ARM schema ... ]
    }

Application Gateway WAF policies (``ApplicationGatewayWebApplicationFirewallPolicies``)
and Front Door WAF policies (``FrontDoorWebApplicationFirewallPolicies``) use
different property names; both are validated here. Proposals default to the
``Log`` action. ``Block`` is allowed but always produces a review warning.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from haidr_tix.detection_rules.validators.base import Findings

FORMAT_ID = "haidr-tix/azure-waf-custom-rules/v1"
_NAME = re.compile(r"^[A-Za-z0-9]{1,128}$")

APPGW = {
    "variables": {
        "RemoteAddr",
        "RequestMethod",
        "QueryString",
        "PostArgs",
        "RequestUri",
        "RequestHeaders",
        "RequestBody",
        "RequestCookies",
    },
    "operators": {
        "IPMatch",
        "Equal",
        "Contains",
        "LessThan",
        "GreaterThan",
        "LessThanOrEqual",
        "GreaterThanOrEqual",
        "BeginsWith",
        "EndsWith",
        "Regex",
        "GeoMatch",
        "Any",
    },
    "transforms": {
        "Lowercase",
        "Uppercase",
        "Trim",
        "UrlDecode",
        "UrlEncode",
        "RemoveNulls",
        "HtmlEntityDecode",
    },
    "actions": {"Allow", "Block", "Log", "JSChallenge"},
    "selector_vars": {"QueryString", "PostArgs", "RequestHeaders", "RequestCookies"},
}
FRONT_DOOR = {
    "variables": {
        "RemoteAddr",
        "SocketAddr",
        "RequestMethod",
        "QueryString",
        "PostArgs",
        "RequestUri",
        "RequestHeader",
        "RequestBody",
        "Cookies",
    },
    "operators": {
        "Any",
        "IPMatch",
        "GeoMatch",
        "Equal",
        "Contains",
        "LessThan",
        "GreaterThan",
        "LessThanOrEqual",
        "GreaterThanOrEqual",
        "BeginsWith",
        "EndsWith",
        "RegEx",
    },
    "transforms": {"Lowercase", "Uppercase", "Trim", "UrlDecode", "UrlEncode", "RemoveNulls"},
    "actions": {"Allow", "Block", "Log", "Redirect", "JSChallenge"},
    "selector_vars": {"QueryString", "PostArgs", "RequestHeader", "Cookies"},
}


def _conditions(rule: dict[str, Any], target: str) -> list[dict[str, Any]]:
    return list(rule.get("matchConditions") or [])


def validate(text: str, *, location: str = "") -> Findings:
    out = Findings()
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        out.error("waf-json", str(exc), location)
        return out
    if not isinstance(doc, dict) or doc.get("format") != FORMAT_ID:
        out.error("waf-format", f"document must declare format {FORMAT_ID!r}", location)
        return out
    target = doc.get("target")
    if target not in ("application_gateway", "front_door"):
        out.error("waf-target", "target must be application_gateway or front_door", location)
        return out
    spec = APPGW if target == "application_gateway" else FRONT_DOOR
    rules = doc.get("customRules")
    if not isinstance(rules, list) or not rules:
        out.error("waf-rules", "customRules must be a non-empty list", location)
        return out
    names: set[str] = set()
    priorities: set[int] = set()
    for idx, rule in enumerate(rules):
        loc = f"{location} customRules[{idx}]".strip()
        name = rule.get("name", "")
        if not _NAME.match(str(name)):
            out.error("waf-name", "name must be 1-128 alphanumeric characters", loc)
        if name in names:
            out.error("waf-name", f"duplicate rule name {name}", loc)
        names.add(name)
        prio = rule.get("priority")
        if not isinstance(prio, int) or not 1 <= prio <= 100:
            out.error("waf-priority", "priority must be an integer 1-100", loc)
        elif prio in priorities:
            out.error("waf-priority", f"duplicate priority {prio}", loc)
        else:
            priorities.add(prio)
        if rule.get("ruleType") not in ("MatchRule", "RateLimitRule"):
            out.error("waf-ruletype", "ruleType must be MatchRule or RateLimitRule", loc)
        action = rule.get("action")
        if action not in spec["actions"]:
            out.error("waf-action", f"action must be one of {sorted(spec['actions'])}", loc)
        elif action == "Block":
            out.warning("waf-block", "Block proposals require review and a Log-mode trial first", loc)
        state_key = "state" if target == "application_gateway" else "enabledState"
        if rule.get(state_key) not in ("Enabled", "Disabled"):
            out.error("waf-state", f"{state_key} must be Enabled or Disabled", loc)
        conds = _conditions(rule, target)
        if not conds:
            out.error("waf-conditions", "at least one match condition is required", loc)
        for c_idx, cond in enumerate(conds):
            _validate_condition(cond, spec, target, out, f"{loc}.matchConditions[{c_idx}]")
    return out


def _validate_condition(
    cond: dict[str, Any], spec: dict[str, Any], target: str, out: Findings, loc: str
) -> None:
    if target == "application_gateway":
        mvars = cond.get("matchVariables") or []
        values = cond.get("matchValues")
        negate_key = "negationConditon"  # sic: Azure's property name
        variables = [(v.get("variableName"), v.get("selector")) for v in mvars if isinstance(v, dict)]
    else:
        variables = [(cond.get("matchVariable"), cond.get("selector"))]
        values = cond.get("matchValue")
        negate_key = "negateCondition"
    if not variables or any(v not in spec["variables"] for v, _ in variables):
        out.error("waf-variable", f"match variables must be in {sorted(spec['variables'])}", loc)
    for var, sel in variables:
        if var in spec["selector_vars"] and not sel:
            out.error("waf-selector", f"{var} requires a selector", loc)
    op = cond.get("operator")
    if op not in spec["operators"]:
        out.error("waf-operator", f"operator must be one of {sorted(spec['operators'])}", loc)
    if op != "Any" and (not isinstance(values, list) or not values):
        out.error("waf-values", "match values must be a non-empty list", loc)
    if op == "IPMatch":
        for v in values or []:
            try:
                ipaddress.ip_network(str(v), strict=False)
            except ValueError:
                out.error("waf-ip", f"invalid IP/CIDR {v!r}", loc)
    if op in ("Regex", "RegEx"):
        for v in values or []:
            try:
                re.compile(str(v))
            except re.error as exc:
                out.error("waf-regex", f"invalid regex {v!r}: {exc}", loc)
    for t in cond.get("transforms") or []:
        if t not in spec["transforms"]:
            out.error("waf-transform", f"unknown transform {t!r}", loc)
    if negate_key in cond and not isinstance(cond[negate_key], bool):
        out.error("waf-negate", f"{negate_key} must be boolean", loc)


# ------------------------------------------------------------------ evaluation
def _transform(value: str, transforms: list[str]) -> str:
    from urllib.parse import quote, unquote

    for t in transforms:
        if t == "Lowercase":
            value = value.lower()
        elif t == "Uppercase":
            value = value.upper()
        elif t == "Trim":
            value = value.strip()
        elif t == "UrlDecode":
            value = unquote(value)
        elif t == "UrlEncode":
            value = quote(value)
        elif t == "RemoveNulls":
            value = value.replace("\x00", "")
    return value


def _request_value(request: dict[str, Any], var: str, selector: str | None) -> str | None:
    if var in ("RemoteAddr", "SocketAddr"):
        return request.get("client_ip")
    if var == "RequestMethod":
        return request.get("method")
    if var == "RequestUri":
        return request.get("uri")
    if var in ("RequestHeaders", "RequestHeader"):
        headers = {k.lower(): v for k, v in (request.get("headers") or {}).items()}
        return headers.get((selector or "").lower())
    if var == "QueryString":
        return (request.get("query") or {}).get(selector or "")
    return None


def _condition_matches(cond: dict[str, Any], target: str, request: dict[str, Any]) -> bool:
    if target == "application_gateway":
        variables = [(v["variableName"], v.get("selector")) for v in cond["matchVariables"]]
        values, negate = cond.get("matchValues") or [], bool(cond.get("negationConditon", False))
    else:
        variables = [(cond["matchVariable"], cond.get("selector"))]
        values, negate = cond.get("matchValue") or [], bool(cond.get("negateCondition", False))
    op, transforms = cond["operator"], cond.get("transforms") or []
    hit = False
    for var, sel in variables:
        raw = _request_value(request, var, sel)
        if raw is None:
            continue
        actual = _transform(str(raw), transforms)
        if op == "Any":
            hit = True
        elif op == "IPMatch":
            hit = any(
                ipaddress.ip_address(actual) in ipaddress.ip_network(str(v), strict=False) for v in values
            )
        else:
            check = {
                "Equal": lambda a, v: a == v,
                "Contains": lambda a, v: v in a,
                "BeginsWith": lambda a, v: a.startswith(v),
                "EndsWith": lambda a, v: a.endswith(v),
                "Regex": lambda a, v: re.search(v, a) is not None,
                "RegEx": lambda a, v: re.search(v, a) is not None,
            }.get(op)
            if check is None:
                raise ValueError(f"operator {op} is not simulated")
            hit = any(check(actual, str(v)) for v in values)
        if hit:
            break
    return hit != negate


def evaluate(document: dict[str, Any], request: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``[(rule name, action)]`` for enabled rules matching a synthetic request,
    in priority order (all matching rules, not only the first)."""
    target = document["target"]
    state_key = "state" if target == "application_gateway" else "enabledState"
    hits = []
    for rule in sorted(document["customRules"], key=lambda r: r["priority"]):
        if rule.get(state_key) != "Enabled" or rule.get("ruleType") != "MatchRule":
            continue
        if all(_condition_matches(c, target, request) for c in rule["matchConditions"]):
            hits.append((rule["name"], rule["action"]))
    return hits
