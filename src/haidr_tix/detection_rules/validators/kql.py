"""Static KQL linter for Sentinel analytics rules and Defender XDR hunting queries.

There is no KQL engine available offline, so this is a *structural* linter
(ADR-012). It checks:

- balanced brackets, terminated string literals;
- tables referenced in table position against a platform allow-list;
- the legacy ``ThreatIntelligenceIndicator`` table is never used;
- threat-intelligence hygiene for any query over ``ThreatIntelIndicators``: latest
  version per ``Id`` (``arg_max(..., *) by Id``), ``IsActive == true``, a ``Revoked``
  filter, ``ValidUntil > now()``, a ``Confidence`` threshold and a HAIDR filter;
- entity-mapping columns appear in the query;
- ISO-8601 durations and ``queryPeriod >= queryFrequency`` (Sentinel rules).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from haidr_tix.detection_rules.validators.base import Findings, balanced

SENTINEL_TABLES = frozenset(
    {
        "ThreatIntelIndicators",
        "ThreatIntelObjects",
        "SigninLogs",
        "AADServicePrincipalSignInLogs",
        "AADNonInteractiveUserSignInLogs",
        "AADManagedIdentitySignInLogs",
        "AuditLogs",
        "AzureActivity",
        "AzureDiagnostics",
        "AZFWApplicationRule",
        "AZFWNetworkRule",
        "AZFWThreatIntel",
        "AZFWIdpsSignature",
        "AZFWDnsQuery",
        "AZFWNatRule",
        "AGWAccessLogs",
        "AGWFirewallLogs",
        "AppServiceHTTPLogs",
        "W3CIISLog",
        "DeviceProcessEvents",
        "DeviceFileEvents",
        "DeviceNetworkEvents",
        "DeviceEvents",
        "StorageBlobLogs",
        "MicrosoftGraphActivityLogs",
        "CommonSecurityLog",
        "Syslog",
        "SecurityAlert",
        "SecurityIncident",
    }
)
DEFENDER_XDR_TABLES = frozenset(
    {
        "DeviceProcessEvents",
        "DeviceFileEvents",
        "DeviceNetworkEvents",
        "DeviceEvents",
        "DeviceLogonEvents",
        "EntraIdSpnSignInEvents",
        "EntraIdSignInEvents",
        "IdentityLogonEvents",
        "IdentityDirectoryEvents",
        "CloudAppEvents",
        "AlertInfo",
        "AlertEvidence",
    }
)
TABLES_BY_PLATFORM = {"sentinel": SENTINEL_TABLES, "defender_xdr": DEFENDER_XDR_TABLES}

# Tabular functions/operators allowed in table position.
_TABULAR_FUNCTIONS = frozenset(
    {
        "datatable",
        "print",
        "range",
        "materialize",
        "toscalar",
        "externaldata",
        "evaluate",
        "union",
        "find",
        "search",
    }
)
_KEYWORDS = frozenset({"let", "set", "declare", "pattern", "alias", "restrict", "query_parameters"})
LEGACY_TI_TABLE = "ThreatIntelligenceIndicator"
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DURATION = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$")
SENTINEL_MIN_INTERVAL = timedelta(minutes=5)
SENTINEL_MAX_INTERVAL = timedelta(days=14)


class KqlSyntaxError(ValueError):
    pass


def strip_kql(query: str) -> str:
    """Replace comments and string literals with spaces (offsets preserved).

    Handles ``'..'``, ``".."`` (backslash escapes), verbatim ``@'..'``/``@".."``,
    obfuscated ``h'..'`` and multi-line ```...``` literals plus ``//`` comments.
    Raises :class:`KqlSyntaxError` for unterminated literals.
    """
    out = list(query)
    i, n = 0, len(query)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = query[i]
        if query.startswith("//", i):
            j = query.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
            continue
        if query.startswith("```", i):
            j = query.find("```", i + 3)
            if j == -1:
                raise KqlSyntaxError(f"unterminated ``` literal at offset {i}")
            blank(i, j + 3)
            i = j + 3
            continue
        verbatim = ch == "@" and i + 1 < n and query[i + 1] in "'\""
        obfuscated = (
            ch in "hH" and i + 1 < n and query[i + 1] in "'\"" and (i == 0 or not query[i - 1].isalnum())
        )
        if ch in "'\"" or verbatim or obfuscated:
            start = i
            if verbatim or obfuscated:
                i += 1
            quote = query[i]
            i += 1
            while i < n:
                c = query[i]
                if c == "\\" and not verbatim:
                    i += 2
                    continue
                if c == quote:
                    if verbatim and i + 1 < n and query[i + 1] == quote:
                        i += 2
                        continue
                    break
                if c == "\n" and not verbatim:
                    raise KqlSyntaxError(f"unterminated string literal at offset {start}")
                i += 1
            if i >= n:
                raise KqlSyntaxError(f"unterminated string literal at offset {start}")
            blank(start, i + 1)
            i += 1
            continue
        i += 1
    return "".join(out)


def _split_statements(code: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in code:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == ";" and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p for p in parts if p.strip()]


def _leading_ident(expr: str) -> str | None:
    m = _IDENT.match(expr.lstrip())
    return m.group(0) if m else None


def table_references(code: str) -> tuple[set[str], set[str]]:
    """Return ``(tables_in_table_position, let_bound_names)`` for stripped code."""
    tables: set[str] = set()
    let_names: set[str] = set()
    for stmt in _split_statements(code):
        s = stmt.strip()
        m = re.match(r"let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)", s, re.S)
        if m:
            let_names.add(m.group(1))
            body = m.group(2).strip()
            # function definitions "(args) { ... }" and scalars are not tables
            if body.startswith("(") and "{" in body.split(")", 1)[-1][:5]:
                inner = body[body.find("{") + 1 : body.rfind("}")]
                tables |= _tables_in_expr(inner)
                continue
            first = _leading_ident(body)
            if first and (re.match(rf"{first}\s*($|\|)", body) or first == "union"):
                tables |= _tables_in_expr(body)
            else:
                tables |= _nested_tables(body)
            continue
        first = _leading_ident(s)
        if first in _KEYWORDS:
            continue
        tables |= _tables_in_expr(s)
    return tables, let_names


def _paren_content(text: str, open_idx: int) -> tuple[str, int]:
    """Return the content of the parenthesised group starting at ``open_idx`` and the close index."""
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : j], j
    return text[open_idx + 1 :], len(text)


def _tables_in_expr(expr: str) -> set[str]:
    found: set[str] = set()
    stripped = expr.lstrip()
    offset = len(expr) - len(stripped)
    m = _IDENT.match(stripped)
    if m:
        first = m.group(0)
        rest = stripped[m.end() :]
        if first in _TABULAR_FUNCTIONS:
            paren = rest.lstrip()
            if paren.startswith("(") and first not in ("datatable", "externaldata", "print", "range"):
                inner, _ = _paren_content(paren, 0)
                found |= _tables_in_expr(inner)
        else:
            found.add(first)
    found |= _nested_tables(expr[offset:])
    return found


_UNION = re.compile(r"\bunion\b((?:\s+(?:isfuzzy|kind|withsource)\s*=\s*\w+)*)", re.I)
_JOIN_LOOKUP = re.compile(
    r"\b(?:join|lookup)\b(?:\s+kind\s*=\s*\w+)?(?:\s+hint\.\w+\s*=\s*\w+)*\s*(\(|[A-Za-z_]\w*)", re.I
)


def _union_operands(rest: str) -> set[str]:
    """Parse ``a, b*, (subquery), ...`` up to the first top-level pipe."""
    found: set[str] = set()
    i, n = 0, len(rest)
    while i < n:
        while i < n and rest[i].isspace():
            i += 1
        if i >= n:
            break
        if rest[i] == "(":
            inner, close = _paren_content(rest, i)
            found |= _tables_in_expr(inner)
            i = close + 1
        else:
            m = _IDENT.match(rest, i)
            if not m:
                break
            i = m.end()
            if i < n and rest[i] == "*":  # wildcard table names are not checked
                i += 1
            else:
                found.add(m.group(0))
        while i < n and rest[i] in " \t\r\n":
            i += 1
        if i < n and rest[i] == ",":
            i += 1
            continue
        break
    return found


def _nested_tables(expr: str) -> set[str]:
    found: set[str] = set()
    for m in _JOIN_LOOKUP.finditer(expr):
        if m.group(1) == "(":
            inner, _ = _paren_content(expr, m.end() - 1)
            found |= _tables_in_expr(inner)
        elif m.group(1).lower() not in ("kind", "hint"):
            found.add(m.group(1))
    for m in _UNION.finditer(expr):
        found |= _union_operands(expr[m.end() :])
    for m in re.finditer(r"\b(?:materialize|toscalar)\s*\(", expr):
        inner, _ = _paren_content(expr, m.end() - 1)
        found |= _tables_in_expr(inner)
    return found


def parse_duration(value: str) -> timedelta:
    m = _DURATION.match(value or "")
    if not m or value in ("P", "PT"):
        raise ValueError(f"not an ISO-8601 duration: {value!r}")
    d, h, mi, s = (int(x) if x else 0 for x in m.groups())
    return timedelta(days=d, hours=h, minutes=mi, seconds=s)


def _check_ti_hygiene(code: str, query: str, out: Findings) -> None:
    checks = [
        (
            r"arg_max\s*\(\s*\w+\s*,\s*\*\s*\)\s*by\s+Id\b",
            "ti-latest-version",
            "select the latest version per Id",
        ),
        (r"\bIsActive\s*==\s*(?:true|True|TRUE)\b", "ti-active", "filter IsActive == true"),
        (
            r"\bRevoked\s*(?:==\s*(?:false|False)|!=\s*(?:true|True))|not\s*\(\s*Revoked\s*\)",
            "ti-revoked",
            "exclude revoked indicators (Revoked == false)",
        ),
        (r"\bValidUntil\s*>\s*now\s*\(\s*\)", "ti-expiry", "exclude expired indicators (ValidUntil > now())"),
        (r"\bConfidence\s*>=?\s*\w+", "ti-confidence", "apply a Confidence threshold"),
    ]
    for pattern, code_name, message in checks:
        if not re.search(pattern, code):
            out.error(code_name, f"ThreatIntelIndicators queries must {message}")
    if not (
        re.search(r"(?i)haidr", query)
        and re.search(r"\b(created_by_ref|SourceSystem|Tags|x_haidr_\w+)\b", query)
    ):
        out.error(
            "ti-source-filter",
            "ThreatIntelIndicators queries must filter to HAIDR-TIX intelligence "
            "(e.g. Data.created_by_ref == the HAIDR identity)",
        )
    if not re.search(r"\bIsDeleted\s*==\s*(?:false|False)\b", code):
        out.warning("ti-deleted", "consider excluding IsDeleted == true rows")


def lint_query(
    query: str,
    *,
    platform: str = "sentinel",
    entity_columns: Iterable[str] = (),
    location: str = "",
) -> Findings:
    out = Findings()
    if not query or not query.strip():
        out.error("kql-empty", "query is empty", location)
        return out
    try:
        code = strip_kql(query)
    except KqlSyntaxError as exc:
        out.error("kql-syntax", str(exc), location)
        return out
    problem = balanced(code)
    if problem:
        out.error("kql-brackets", problem, location)
    if re.search(rf"\b{LEGACY_TI_TABLE}\b", code):
        out.error(
            "kql-legacy-ti-table",
            "use ThreatIntelIndicators, not the legacy ThreatIntelligenceIndicator table",
            location,
        )
    allowed = TABLES_BY_PLATFORM.get(platform, SENTINEL_TABLES)
    tables, let_names = table_references(code)
    for t in sorted(tables - let_names):
        if t == LEGACY_TI_TABLE:
            continue
        if t not in allowed:
            out.error("kql-unknown-table", f"table {t!r} is not in the {platform} allow-list", location)
    if "ThreatIntelIndicators" in tables:
        _check_ti_hygiene(code, query, out)
    if re.search(r"(?m)^\s*\|\s*$", code):
        out.error("kql-empty-pipe", "empty pipeline stage", location)
    for col in entity_columns:
        if not re.search(rf"\b{re.escape(col)}\b", code):
            out.error(
                "kql-entity-column", f"entity mapping column {col!r} does not appear in the query", location
            )
    return out


_SENTINEL_TACTICS = frozenset(
    {
        "Reconnaissance",
        "ResourceDevelopment",
        "InitialAccess",
        "Execution",
        "Persistence",
        "PrivilegeEscalation",
        "DefenseEvasion",
        "CredentialAccess",
        "Discovery",
        "LateralMovement",
        "Collection",
        "Exfiltration",
        "CommandAndControl",
        "Impact",
    }
)
_SEVERITIES = frozenset({"Informational", "Low", "Medium", "High"})
_TRIGGER_OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}
_ENTITY_IDENTIFIERS = {
    "Account": {
        "Name",
        "FullName",
        "NTDomain",
        "DnsDomain",
        "UPNSuffix",
        "Sid",
        "AadTenantId",
        "AadUserId",
        "PUID",
        "IsDomainJoined",
        "DisplayName",
        "ObjectGuid",
    },
    "Host": {
        "DnsDomain",
        "NTDomain",
        "HostName",
        "FullName",
        "NetBiosName",
        "AzureID",
        "OMSAgentID",
        "OSFamily",
        "OSVersion",
        "IsDomainJoined",
    },
    "IP": {"Address"},
    "URL": {"Url"},
    "DNS": {"DomainName"},
    "Process": {"ProcessId", "CommandLine", "ElevationToken", "CreationTimeUtc"},
    "File": {"Directory", "Name"},
    "CloudApplication": {"AppId", "Name", "InstanceName"},
    "AzureResource": {"ResourceId"},
    "FileHash": {"Algorithm", "Value"},
}
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def entity_columns(entity_mappings: Any) -> list[str]:
    cols: list[str] = []
    for em in entity_mappings or []:
        for fm in em.get("fieldMappings", []) if isinstance(em, dict) else []:
            if isinstance(fm, dict) and fm.get("columnName"):
                cols.append(str(fm["columnName"]))
    return cols


def lint_sentinel_rule(rule: dict[str, Any], *, location: str = "") -> Findings:
    """Validate a Sentinel scheduled analytics rule document (community YAML schema)."""
    out = Findings()
    required = (
        "id", "name", "description", "severity", "requiredDataConnectors", "queryFrequency", "queryPeriod",
        "triggerOperator", "triggerThreshold", "tactics", "relevantTechniques", "query", "entityMappings",
        "version", "kind",
    )  # fmt: skip
    for key in required:
        if key not in rule:
            out.error("sentinel-missing-field", f"missing field {key!r}", location)
    if out.errors:
        return out
    if not _GUID.match(str(rule["id"])):
        out.error("sentinel-id", "id must be a lowercase GUID", location)
    if rule["kind"] != "Scheduled":
        out.error("sentinel-kind", "only Scheduled rules are supported", location)
    if rule["severity"] not in _SEVERITIES:
        out.error("sentinel-severity", f"severity must be one of {sorted(_SEVERITIES)}", location)
    if rule["triggerOperator"] not in _TRIGGER_OPERATORS:
        out.error("sentinel-trigger", "triggerOperator must be gt, lt, eq or ne", location)
    if not isinstance(rule["triggerThreshold"], int) or rule["triggerThreshold"] < 0:
        out.error("sentinel-trigger", "triggerThreshold must be a non-negative integer", location)
    try:
        freq, period = parse_duration(rule["queryFrequency"]), parse_duration(rule["queryPeriod"])
        for name, val in (("queryFrequency", freq), ("queryPeriod", period)):
            if not SENTINEL_MIN_INTERVAL <= val <= SENTINEL_MAX_INTERVAL:
                out.error("sentinel-duration", f"{name} must be between 5 minutes and 14 days", location)
        if period < freq:
            out.error("sentinel-duration", "queryPeriod must be >= queryFrequency", location)
    except ValueError as exc:
        out.error("sentinel-duration", str(exc), location)
    bad_tactics = [t for t in rule["tactics"] or [] if t not in _SENTINEL_TACTICS]
    if bad_tactics or not rule["tactics"]:
        out.error("sentinel-tactics", f"invalid or missing tactics {bad_tactics}", location)
    for t in rule["relevantTechniques"] or []:
        if not re.match(r"^T\d{4}(?:\.\d{3})?$", str(t)):
            out.error("sentinel-techniques", f"invalid technique id {t!r}", location)
    for dc in rule["requiredDataConnectors"] or []:
        if not isinstance(dc, dict) or "connectorId" not in dc or not dc.get("dataTypes"):
            out.error(
                "sentinel-connectors",
                "requiredDataConnectors entries need connectorId and dataTypes",
                location,
            )
    if not rule["entityMappings"]:
        out.error("sentinel-entities", "at least one entity mapping is required", location)
    for em in rule["entityMappings"] or []:
        etype = em.get("entityType") if isinstance(em, dict) else None
        if etype not in _ENTITY_IDENTIFIERS:
            out.error("sentinel-entities", f"unsupported entityType {etype!r}", location)
            continue
        for fm in em.get("fieldMappings", []):
            if fm.get("identifier") not in _ENTITY_IDENTIFIERS[etype]:
                out.error(
                    "sentinel-entities", f"{etype} has no identifier {fm.get('identifier')!r}", location
                )
    q = lint_query(
        str(rule["query"]), platform="sentinel", entity_columns=entity_columns(rule["entityMappings"])
    )
    for f in q.items:
        out.items.append(type(f)(f.level, f.code, f.message, location or f.location))
    return out


def arm_trigger_operator(op: str) -> str:
    return _TRIGGER_OPERATORS[op]
