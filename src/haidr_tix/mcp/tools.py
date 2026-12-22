"""Read-only intelligence tools exposed to authorised agents (MCP or direct import).

Plain Python with no dependency on the ``mcp`` package, so the logic is testable
and reusable. Every tool:

* is read-only (no session writes; the session is rolled back after each call);
* returns only **approved** data from the allowed scopes (default: ``public``);
* returns JSON-serialisable dictionaries;
* bounds result sizes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import date, datetime
from enum import Enum
from typing import Any, TypeVar

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.api import data
from haidr_tix.config.settings import Settings
from haidr_tix.domain import ApprovalStatus, IndicatorStatus
from haidr_tix.registry.models import Indicator

MAX_RESULTS = 200
T = TypeVar("T")

SENTINEL_ACTIVE_INDICATORS_KQL = """// Latest version of each active, unexpired, unrevoked HAIDR-TIX indicator
ThreatIntelIndicators
| summarize arg_max(TimeGenerated, *) by Id
| where IsActive == true and IsDeleted == false and Revoked == false
| where isnull(ValidUntil) or ValidUntil > now()
| where Confidence >= 50
| extend Labels = tostring(Data.labels)
| where Labels has "haidr" or tostring(Data.created_by_ref) has "identity--"
| project Id, ObservableKey, ObservableValue, Pattern, Confidence, ValidFrom, ValidUntil, Modified"""

#: Framework-independent defensive guidance keyed by ATT&CK technique prefix.
MITIGATIONS: dict[str, list[str]] = {
    "T1190": [
        "Patch and harden internet-facing applications; "
        "put them behind a WAF in prevention mode after tuning.",
        "Alert on machine-speed request bursts "
        "(many distinct paths and 4xx responses per minute per client).",
    ],
    "T1505.003": [
        "Alert on web/application server processes spawning shells or download tools.",
        "Monitor creation of script files (.php, .jsp, .aspx, .ashx) "
        "in web-accessible and upload directories.",
    ],
    "T1059": [
        "Restrict interpreters on web servers; alert on bursts of distinct command lines from one parent."
    ],
    "T1110": [
        "Enforce MFA and smart lockout; "
        "alert on password spray patterns (many accounts, one source, few successes).",
    ],
    "T1078": [
        "Use conditional access, least privilege and credential rotation; "
        "review sign-ins from new infrastructure.",
    ],
    "T1098": [
        "Alert when the same identity adds application credentials and assigns roles within a short window."
    ],
    "T1552": [
        "Remove secrets from files and environment variables; "
        "use a secret manager; alert on bulk secret-file reads.",
    ],
    "T1003": [
        "Protect credential stores; alert on reads of /etc/shadow, LSASS access and DCSync replication."
    ],
    "T1102": ["Restrict outbound traffic from servers; alert on connections to webhook and paste services."],
    "T1567": [
        "Egress-filter application servers; alert on uploads to public webhook or file-sharing services."
    ],
    "T1090": ["Alert on internal hosts relaying traffic for others; segment application tiers."],
    "T1021": [
        "Block server-initiated SSH/WinRM/SMB unless required; use just-in-time administrative access."
    ],
    "T1595": [
        "Treat scanning bursts as context, not proof; "
        "correlate with later exploitation or authentication events.",
    ],
    "T1588.007": [
        "Presence of an AI offensive framework is not malicious by itself; "
        "correlate with intrusion behaviour.",
    ],
}
_RULE_FIELDS = (
    "rule_id", "platform", "format", "title", "version", "status", "validation_status", "severity",
    "confidence", "frameworks", "attack_techniques", "required_telemetry", "source", "license", "path",
)  # fmt: skip
_PROVENANCE_FIELDS = (
    "id", "name", "owner", "adapter", "mode", "url", "reliability", "license", "tlp", "enabled", "health",
    "last_success_at", "freshness_hours",
)  # fmt: skip
GENERAL_GUIDANCE = [
    "Prefer behavioural detections: AI-assisted frameworks change user agents and infrastructure quickly.",
    "Never auto-block from intelligence alone: review, scope, set an expiry and plan rollback first.",
    "Make sure the required telemetry is collected; an empty hunting result is not proof of absence.",
]


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_jsonable(v) for v in value]
    return value


def _clamp(limit: int | None) -> int:
    return max(1, min(int(limit or 50), MAX_RESULTS))


class IntelTools:
    """Read-only query surface for agents."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        settings: Settings,
        *,
        allowed_scopes: Iterable[str] = ("public",),
    ) -> None:
        scopes = tuple(dict.fromkeys(s.strip() for s in allowed_scopes if s and s.strip()))
        if not scopes:
            raise ValueError("at least one allowed scope is required")
        for s in scopes:
            if s != "public" and not s.startswith("private:"):
                raise ValueError(f"invalid scope {s!r}")
        self._sf = session_factory
        self._settings = settings
        self.allowed_scopes = scopes

    # ------------------------------------------------------------- plumbing
    def _read(self, fn: Callable[[Session], T]) -> T:
        session = self._sf()
        try:
            return fn(session)
        finally:
            session.rollback()  # read-only: never commit anything
            session.close()

    def _visible(self, session: Session, include_inactive: bool) -> Any:
        stmt = select(Indicator).where(
            Indicator.scope.in_(self.allowed_scopes),
            Indicator.approval_status == ApprovalStatus.APPROVED.value,
        )
        if not include_inactive:
            stmt = stmt.where(Indicator.status == IndicatorStatus.ACTIVE.value, Indicator.revoked.is_(False))
        return stmt

    # ----------------------------------------------------------------- tools
    def search_indicators(
        self,
        query: str | None = None,
        framework: str | None = None,
        observable_type: str | None = None,
        min_confidence: int = 0,
        include_inactive: bool = False,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search approved indicators by value/name text, framework and type."""
        lim = _clamp(limit)

        def run(session: Session) -> dict[str, Any]:
            stmt = self._visible(session, include_inactive).where(Indicator.confidence >= int(min_confidence))
            if observable_type:
                stmt = stmt.where(Indicator.observable_type == observable_type)
            if query:
                like = "%" + query[:200].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
                stmt = stmt.where(
                    or_(Indicator.value.ilike(like, escape="\\"), Indicator.name.ilike(like, escape="\\"))
                )
            stmt = stmt.order_by(Indicator.confidence.desc(), Indicator.stix_id)
            out = []
            for ind in session.execute(stmt).scalars():
                if framework and framework.lower() not in [str(f).lower() for f in ind.frameworks or []]:
                    continue
                out.append(_public_view(ind))
                if len(out) >= lim:
                    break
            return {"items": out, "count": len(out), "scopes": list(self.allowed_scopes)}

        return _jsonable(self._read(run))

    def get_indicator(self, indicator: str) -> dict[str, Any]:
        """One approved indicator by internal id, STIX id or exact value, with provenance."""

        def run(session: Session) -> dict[str, Any]:
            stmt = self._visible(session, include_inactive=True).where(
                or_(Indicator.id == indicator, Indicator.stix_id == indicator, Indicator.value == indicator)
            )
            ind = session.execute(stmt.limit(1)).scalar_one_or_none()
            if ind is None:
                return {"found": False}
            detail = data.indicator_detail(session, ind.id, include_raw=False) or {}
            view = _public_view(ind)
            view.update(
                {
                    "found": True,
                    "description": detail.get("description"),
                    "confidence_rationale": detail.get("confidence_rationale", []),
                    "provenance": {
                        "sources": detail.get("provenance", {}).get("sources", []),
                        "independent_reports": detail.get("provenance", {}).get("independent_reports", 0),
                        "evidence": _evidence(detail.get("assertions", [])),
                    },
                    "history": [
                        {k: h.get(k) for k in ("version", "change_reason", "created_at")}
                        for h in detail.get("history", [])[:20]
                    ],
                }
            )
            return view

        return _jsonable(self._read(run))

    def list_frameworks(self) -> dict[str, Any]:
        """Frameworks with approved indicator counts and detection-rule counts."""

        def run(session: Session) -> dict[str, Any]:
            fws = {f["framework"]: f for f in data.frameworks_overview(session, scopes=self.allowed_scopes)}
            for rule in data.list_rules(session):
                for fw in rule["frameworks"]:
                    entry = fws.setdefault(str(fw), {"framework": str(fw), "indicators": 0, "active": 0})
                    entry["rules"] = entry.get("rules", 0) + 1
            return {"items": [dict(v, rules=v.get("rules", 0)) for _, v in sorted(fws.items())]}

        return _jsonable(self._read(run))

    def detection_coverage(
        self, framework: str | None = None, technique: str | None = None
    ) -> dict[str, Any]:
        """Which ATT&CK techniques (for a framework) have detection rules, on which platforms."""

        def run(session: Session) -> dict[str, Any]:
            rules = [r for r in data.list_rules(session) if r["status"] != "deprecated"]
            if framework:
                rules = [r for r in rules if framework.lower() in [f.lower() for f in r["frameworks"]]]
            if technique:
                rules = [r for r in rules if any(t.startswith(technique) for t in r["attack_techniques"])]
            covered: dict[str, set[str]] = {}
            for r in rules:
                for t in r["attack_techniques"]:
                    covered.setdefault(t, set()).add(r["platform"])
            observed: set[str] = set()
            for ind in session.execute(self._visible(session, include_inactive=False)).scalars():
                if framework and framework.lower() not in [str(f).lower() for f in ind.frameworks or []]:
                    continue
                observed.update(str(t) for t in ind.attack_techniques or [])
            return {
                "framework": framework,
                "technique": technique,
                "rules": len(rules),
                "covered_techniques": {t: sorted(p) for t, p in sorted(covered.items())},
                "techniques_in_intelligence_without_rules": sorted(observed - set(covered)),
                "platforms": sorted({r["platform"] for r in rules}),
            }

        return _jsonable(self._read(run))

    def get_detection_rules(
        self, platform: str | None = None, framework: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        """Detection-rule metadata (not rule bodies) filtered by platform and framework."""
        lim = _clamp(limit)

        def run(session: Session) -> dict[str, Any]:
            rules = data.list_rules(session, platform=platform)
            if framework:
                rules = [r for r in rules if framework.lower() in [f.lower() for f in r["frameworks"]]]
            items = [{k: r.get(k) for k in _RULE_FIELDS} for r in rules[:lim]]
            return {"items": items, "total": len(rules)}

        return _jsonable(self._read(run))

    def sentinel_query_references(self, framework: str | None = None) -> dict[str, Any]:
        """Microsoft Sentinel / Defender XDR rule references and the reference TI query."""
        sentinel = self.get_detection_rules(platform="sentinel", framework=framework, limit=MAX_RESULTS)
        defender = self.get_detection_rules(platform="defender_xdr", framework=framework, limit=MAX_RESULTS)
        return {
            "analytics_rules": sentinel["items"],
            "hunting_queries": defender["items"],
            "active_indicator_query": SENTINEL_ACTIVE_INDICATORS_KQL,
            "notes": [
                "Rules marked experimental have not been validated against real telemetry.",
                "Integration guide: docs/integrations/SENTINEL.md",
            ],
        }

    def mitigation_recommendations(
        self, framework: str | None = None, technique: str | None = None
    ) -> dict[str, Any]:
        """Defensive recommendations for a technique or framework (advisory)."""
        techniques: set[str] = set()
        if technique:
            techniques.add(technique.strip().upper())
        if framework:
            cov = self.detection_coverage(framework=framework)
            techniques.update(cov["covered_techniques"].keys())
            techniques.update(cov["techniques_in_intelligence_without_rules"])
        recs: dict[str, list[str]] = {}
        for t in sorted(techniques):
            for prefix, items in MITIGATIONS.items():
                if t == prefix or t.startswith(prefix + ".") or prefix.startswith(t + "."):
                    recs.setdefault(t, [])
                    recs[t].extend(i for i in items if i not in recs[t])
        fp_notes: list[dict[str, Any]] = []

        def run(session: Session) -> None:
            for r in data.list_rules(session):
                meta = r.get("meta") or {}
                fps = meta.get("false_positives") or meta.get("false_positive_considerations")
                mit = meta.get("mitigations")
                if (fps or mit) and (
                    not framework or framework.lower() in [f.lower() for f in r["frameworks"]]
                ):
                    fp_notes.append({"rule_id": r["rule_id"], "false_positives": fps, "mitigations": mit})

        self._read(run)
        return _jsonable(
            {
                "framework": framework,
                "by_technique": recs,
                "general": GENERAL_GUIDANCE,
                "rule_notes": fp_notes[:MAX_RESULTS],
                "advisory": True,
            }
        )

    def source_provenance(self, source_id: str | None = None) -> dict[str, Any]:
        """Where intelligence comes from: owner, licence, reliability and freshness."""

        def run(session: Session) -> dict[str, Any]:
            items = []
            for s in data.list_sources(session, self._settings):
                if s["scope"] not in self.allowed_scopes:
                    continue
                if source_id and s["id"] != source_id:
                    continue
                items.append({k: s.get(k) for k in _PROVENANCE_FIELDS})
            return {"items": items}

        return _jsonable(self._read(run))


def _public_view(ind: Indicator) -> dict[str, Any]:
    return {
        "id": ind.id,
        "stix_id": ind.stix_id,
        "type": ind.observable_type,
        "value": ind.value,
        "pattern": ind.pattern,
        "name": ind.name,
        "frameworks": list(ind.frameworks or []),
        "attack_techniques": list(ind.attack_techniques or []),
        "confidence": ind.confidence,
        "tier": ind.tier,
        "severity": ind.severity,
        "status": ind.status,
        "revoked": ind.revoked,
        "scope": ind.scope,
        "tlp": ind.tlp,
        "flags": list(ind.flags or []),
        "valid_from": ind.valid_from,
        "valid_until": ind.valid_until,
        "last_seen": ind.last_seen,
    }


def _evidence(assertions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, Any]] = set()
    out = []
    for a in assertions:
        for e in a.get("evidence") or []:
            if not isinstance(e, dict):
                continue
            key = (e.get("source_name"), e.get("url"))
            if key not in seen:
                seen.add(key)
                out.append({"source_name": e.get("source_name"), "url": e.get("url")})
    return out[:MAX_RESULTS]
