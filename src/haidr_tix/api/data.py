"""Read-side queries for the API, dashboard and MCP server.

Everything here is read-only. Write operations go through the registry service
(``haidr_tix.registry.service.RegistryService``), never through this module.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, Select, and_, func, inspect, or_, select, text
from sqlalchemy.orm import Session

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.domain import TLP, ApprovalStatus, IndicatorStatus, Redistribution
from haidr_tix.registry.models import (
    Assertion,
    AuditLog,
    Conflict,
    DetectionRuleRecord,
    EvidenceLink,
    FetchRun,
    Indicator,
    IndicatorVersion,
    JobRun,
    Publication,
    PublicationCheckpoint,
    RawArtifactRecord,
    Review,
    Source,
)
from haidr_tix.sources.models import SourceDefinition

log = logging.getLogger(__name__)

#: Default job intervals (hours), used to estimate the next scheduled run. Deployments
#: schedule jobs externally (cron, CronJob, timers); these mirror the documented defaults.
DEFAULT_JOB_INTERVAL_HOURS: dict[str, float] = {"indicators": 4, "rules": 24, "expire": 4, "health": 4}
PUBLIC_COLLECTION = "haidr-agentic-indicators"
_NON_PUBLISHABLE = {Redistribution.PROHIBITED.value, Redistribution.UNKNOWN.value}
_PUBLIC_TLP = {TLP.CLEAR.value, TLP.GREEN.value, "white"}
RECENT_DAYS = 7


def now_utc() -> datetime:
    return datetime.now(UTC)


# ------------------------------------------------------------------ sources
def load_source_definitions(settings: Settings) -> dict[str, SourceDefinition]:
    path = settings.sources_file
    if not path.exists():
        return {}
    from haidr_tix.sources.registry import load_sources_for_settings

    try:
        parsed = load_sources_for_settings(settings)
    except (ConfigError, ValueError) as exc:
        log.warning("cannot load sources file", extra={"path": str(path), "error": str(exc)[:300]})
        return {}
    return {s.id: s for s in parsed.sources}


def list_sources(session: Session, settings: Settings, now: datetime | None = None) -> list[dict[str, Any]]:
    now = now or now_utc()
    defs = load_source_definitions(settings)
    rows = {s.id: s for s in session.execute(select(Source)).scalars()}
    out: list[dict[str, Any]] = []
    for sid in sorted(set(defs) | set(rows)):
        d, r = defs.get(sid), rows.get(sid)
        interval = DEFAULT_JOB_INTERVAL_HOURS.get(d.schedule if d else "indicators", 4)
        last_attempt = r.last_attempt_at if r else None
        last_success = r.last_success_at if r else None
        enabled = d.enabled if d else (r.enabled if r else False)
        next_run = None
        if enabled:
            next_run = (last_attempt + timedelta(hours=interval)) if last_attempt else now
        failures = r.consecutive_failures if r else 0
        if not enabled:
            health = "disabled"
        elif r is None or last_attempt is None:
            health = "never_run"
        elif failures == 0:
            health = "ok"
        elif failures < 3:
            health = "degraded"
        else:
            health = "failing"
        out.append(
            {
                "id": sid,
                "name": d.name if d else (r.name if r else sid),
                "owner": d.owner if d else None,
                "adapter": d.adapter if d else (r.adapter if r else None),
                "mode": (d.mode.value if d else (r.mode if r else None)),
                "scope": d.scope if d else (r.scope if r else None),
                "enabled": enabled,
                "configured": d is not None,
                "url": d.url if d else None,
                "schedule": d.schedule if d else None,
                "reliability": d.reliability if d else (r.reliability if r else None),
                "license": {
                    "spdx": d.license.spdx if d else (r.license_spdx if r else None),
                    "redistribution": (
                        d.license.redistribution.value if d else (r.redistribution if r else "unknown")
                    ),
                    "reviewed": d.license.reviewed if d else (r.license_reviewed if r else False),
                    "attribution": d.license.attribution if d else None,
                },
                "tlp": d.tlp.value if d else (r.tlp if r else None),
                "health": health,
                "last_attempt_at": last_attempt,
                "last_success_at": last_success,
                "last_failure_at": r.last_failure_at if r else None,
                "last_error": r.last_error if r else None,
                "consecutive_failures": failures,
                "last_upstream_version": r.last_upstream_version if r else None,
                "next_run_estimate": next_run,
                "freshness_hours": (
                    round((now - last_success).total_seconds() / 3600, 2) if last_success else None
                ),
            }
        )
    return out


# --------------------------------------------------------------- indicators
@dataclass
class IndicatorFilter:
    scope: str | None = None
    status: str | None = None
    tier: str | None = None
    observable_type: str | None = None
    framework: str | None = None
    approval_status: str | None = None
    q: str | None = None
    needs_reconciliation: bool | None = None
    min_confidence: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def _apply_filter(stmt: Select[Any], f: IndicatorFilter) -> Select[Any]:
    if f.scope:
        stmt = stmt.where(Indicator.scope == f.scope)
    if f.status:
        stmt = stmt.where(Indicator.status == f.status)
    if f.tier:
        stmt = stmt.where(Indicator.tier == f.tier)
    if f.observable_type:
        stmt = stmt.where(Indicator.observable_type == f.observable_type)
    if f.approval_status:
        stmt = stmt.where(Indicator.approval_status == f.approval_status)
    if f.needs_reconciliation is not None:
        stmt = stmt.where(Indicator.needs_reconciliation.is_(f.needs_reconciliation))
    if f.min_confidence is not None:
        stmt = stmt.where(Indicator.confidence >= f.min_confidence)
    if f.q:
        like = "%" + f.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(Indicator.value.ilike(like, escape="\\"), Indicator.name.ilike(like, escape="\\"))
        )
    return stmt


def _matches_framework(ind: Indicator, framework: str | None) -> bool:
    return framework is None or framework.lower() in [str(x).lower() for x in (ind.frameworks or [])]


def indicator_summary(ind: Indicator) -> dict[str, Any]:
    return {
        "id": ind.id,
        "stix_id": ind.stix_id,
        "scope": ind.scope,
        "type": ind.observable_type,
        "value": ind.value,
        "name": ind.name,
        "frameworks": list(ind.frameworks or []),
        "confidence": ind.confidence,
        "tier": ind.tier,
        "severity": ind.severity,
        "status": ind.status,
        "approval_status": ind.approval_status,
        "revoked": ind.revoked,
        "flags": list(ind.flags or []),
        "tlp": ind.tlp,
        "needs_reconciliation": ind.needs_reconciliation,
        "first_seen": ind.first_seen,
        "last_seen": ind.last_seen,
        "valid_until": ind.valid_until,
        "version": ind.version,
        "modified": ind.stix_modified,
    }


def list_indicators(
    session: Session, f: IndicatorFilter, *, limit: int, offset: int
) -> tuple[list[dict[str, Any]], int]:
    base = _apply_filter(select(Indicator), f).order_by(Indicator.updated_at.desc(), Indicator.id)
    if f.framework:
        # framework lives in a JSON array; filter portably in Python over a bounded scan
        candidates = [i for i in session.execute(base).scalars() if _matches_framework(i, f.framework)]
        return [indicator_summary(i) for i in candidates[offset : offset + limit]], len(candidates)
    total = session.execute(_apply_filter(select(func.count(Indicator.id)), f)).scalar_one()
    rows = session.execute(base.limit(limit).offset(offset)).scalars().all()
    return [indicator_summary(i) for i in rows], int(total)


def indicator_detail(session: Session, indicator_id: str, *, include_raw: bool) -> dict[str, Any] | None:
    ind = session.get(Indicator, indicator_id)
    if ind is None:
        ind = session.execute(select(Indicator).where(Indicator.stix_id == indicator_id)).scalar_one_or_none()
    if ind is None:
        return None
    assertions = session.execute(
        select(Assertion).where(Assertion.indicator_id == ind.id).order_by(Assertion.created_at)
    ).scalars()
    a_out: list[dict[str, Any]] = []
    for a in assertions:
        item: dict[str, Any] = {
            "id": a.id,
            "source_id": a.source_id,
            "upstream_ref": a.upstream_ref,
            "upstream_modified": a.upstream_modified,
            "source_confidence": a.source_confidence,
            "severity": a.severity,
            "frameworks": list(a.frameworks or []),
            "labels": list(a.labels or []),
            "indicator_types": list(a.indicator_types or []),
            "evidence": list(a.evidence or []),
            "evidence_keys": list(a.evidence_keys or []),
            "asserted_revoked": a.asserted_revoked,
            "valid_from": a.valid_from,
            "valid_until": a.valid_until,
            "first_seen_at": a.first_seen_at,
            "last_seen_at": a.last_seen_at,
            "missing_since": a.missing_since,
            "active": a.active,
            "artifact_id": a.artifact_id,
        }
        if include_raw:
            item["raw"] = a.raw
            item["normalized"] = a.normalized
        a_out.append(item)
    artifact_ids = {a["artifact_id"] for a in a_out if a["artifact_id"]}
    artifacts = []
    if artifact_ids:
        for art in session.execute(
            select(RawArtifactRecord).where(RawArtifactRecord.id.in_(artifact_ids))
        ).scalars():
            artifacts.append(
                {
                    "id": art.id,
                    "source_id": art.source_id,
                    "name": art.name,
                    "sha256": art.sha256,
                    "upstream_url": art.upstream_url,
                    "upstream_version": art.upstream_version,
                    "retrieved_at": art.retrieved_at,
                    "integrity_verified": art.integrity_verified,
                    "integrity_method": art.integrity_method,
                }
            )
    evidence_keys = sorted(
        {
            e.evidence_key
            for e in session.execute(
                select(EvidenceLink)
                .join(Assertion, Assertion.id == EvidenceLink.assertion_id)
                .where(Assertion.indicator_id == ind.id)
            ).scalars()
        }
    )
    versions = [
        {
            "version": v.version,
            "stix_modified": v.stix_modified,
            "change_reason": v.change_reason,
            "actor": v.actor,
            "created_at": v.created_at,
            **({"snapshot": v.snapshot} if include_raw else {}),
        }
        for v in session.execute(
            select(IndicatorVersion)
            .where(IndicatorVersion.indicator_id == ind.id)
            .order_by(IndicatorVersion.version.desc())
        ).scalars()
    ]
    conflicts = [
        {
            "id": c.id,
            "kind": c.kind,
            "status": c.status,
            "details": c.details,
            "created_at": c.created_at,
            "resolved_at": c.resolved_at,
            "resolved_by": c.resolved_by,
            "resolution": c.resolution,
        }
        for c in session.execute(
            select(Conflict).where(Conflict.indicator_id == ind.id).order_by(Conflict.created_at.desc())
        ).scalars()
    ]
    reviews = [
        {
            "id": r.id,
            "decision": r.decision,
            "analyst": r.analyst,
            "reason": r.reason,
            "created_at": r.created_at,
        }
        for r in session.execute(
            select(Review).where(Review.indicator_id == ind.id).order_by(Review.created_at.desc())
        ).scalars()
    ]
    detail = indicator_summary(ind)
    detail.update(
        {
            "pattern": ind.pattern,
            "description": ind.description,
            "labels": list(ind.labels or []),
            "attack_techniques": list(ind.attack_techniques or []),
            "confidence_rationale": list(ind.confidence_rationale or []),
            "false_positive_risk": ind.false_positive_risk,
            "valid_from": ind.valid_from,
            "review_due_at": ind.review_due_at,
            "revoked_at": ind.revoked_at,
            "revocation_reason": ind.revocation_reason,
            "redistribution": ind.redistribution,
            "created": ind.stix_created,
            "provenance": {
                "sources": sorted({a["source_id"] for a in a_out}),
                "evidence_keys": evidence_keys,
                "independent_reports": len(evidence_keys),
                "artifacts": artifacts,
            },
            "assertions": a_out,
            "history": versions,
            "conflicts": conflicts,
            "reviews": reviews,
        }
    )
    return detail


def stats(session: Session) -> dict[str, Any]:
    def grouped(col: Any) -> dict[str, int]:
        return {
            str(k): int(v)
            for k, v in session.execute(select(col, func.count(Indicator.id)).group_by(col)).all()
        }

    by_framework: dict[str, int] = {}
    for (fw_list,) in session.execute(select(Indicator.frameworks)).all():
        for fw in fw_list or ["(none)"]:
            by_framework[str(fw)] = by_framework.get(str(fw), 0) + 1
    buckets = [0] * 10
    for (conf,) in session.execute(select(Indicator.confidence)).all():
        clamped = min(max(int(conf or 0), 0), 100)
        buckets[min(clamped // 10, 9)] += 1
    return {
        "total": int(session.execute(select(func.count(Indicator.id))).scalar_one()),
        "by_status": grouped(Indicator.status),
        "by_tier": grouped(Indicator.tier),
        "by_type": grouped(Indicator.observable_type),
        "by_approval": grouped(Indicator.approval_status),
        "by_scope": grouped(Indicator.scope),
        "by_framework": dict(sorted(by_framework.items(), key=lambda kv: (-kv[1], kv[0]))),
        "confidence_histogram": [
            {"range": f"{i * 10}-{i * 10 + 9 if i < 9 else 100}", "count": n} for i, n in enumerate(buckets)
        ],
    }


def review_queue(session: Session, *, limit: int) -> dict[str, Any]:
    pending = session.execute(
        select(Indicator)
        .where(Indicator.approval_status == ApprovalStatus.PENDING.value)
        .where(Indicator.status != IndicatorStatus.REVOKED.value)
        .order_by(Indicator.confidence.desc(), Indicator.updated_at.desc())
        .limit(limit)
    ).scalars()
    conflicts = session.execute(
        select(Conflict).where(Conflict.status == "open").order_by(Conflict.created_at.desc()).limit(limit)
    ).scalars()
    recon = session.execute(
        select(Indicator).where(Indicator.needs_reconciliation.is_(True)).limit(limit)
    ).scalars()
    return {
        "pending_reviews": [indicator_summary(i) for i in pending],
        "open_conflicts": [
            {
                "id": c.id,
                "indicator_id": c.indicator_id,
                "kind": c.kind,
                "details": c.details,
                "created_at": c.created_at,
            }
            for c in conflicts
        ],
        "needs_reconciliation": [indicator_summary(i) for i in recon],
        "counts": queue_counts(session),
    }


def queue_counts(session: Session) -> dict[str, int]:
    def count(stmt: Select[Any]) -> int:
        return int(session.execute(stmt).scalar_one())

    return {
        "pending_reviews": count(
            select(func.count(Indicator.id)).where(Indicator.approval_status == ApprovalStatus.PENDING.value)
        ),
        "open_conflicts": count(select(func.count(Conflict.id)).where(Conflict.status == "open")),
        "needs_reconciliation": count(
            select(func.count(Indicator.id)).where(Indicator.needs_reconciliation.is_(True))
        ),
        "failed_publication_checkpoints": count(
            select(func.count(PublicationCheckpoint.id)).where(PublicationCheckpoint.status == "failed")
        ),
        "pending_publication_checkpoints": count(
            select(func.count(PublicationCheckpoint.id)).where(PublicationCheckpoint.status == "pending")
        ),
    }


# ---------------------------------------------------------------- public feed
_PUBLIC_FIELDS = (
    "stix_id", "type", "value", "pattern", "name", "frameworks", "labels", "attack_techniques",
    "confidence", "tier", "severity", "valid_from", "valid_until", "revoked", "modified", "tlp",
    "attributions", "references",
)  # fmt: skip


def _source_publishable(src: Source | None) -> bool:
    return bool(
        src is not None
        and src.scope == "public"
        and src.license_reviewed
        and src.redistribution not in _NON_PUBLISHABLE
        and src.tlp in _PUBLIC_TLP
    )


def _conservative_public_records(session: Session, now: datetime) -> list[dict[str, Any]]:
    """Fallback selector when the governance eligibility module is unavailable.

    Stricter than policy: every active assertion must come from a public, licence-reviewed,
    redistributable source; approved, public scope, public TLP, active and within validity.
    """
    sources = {s.id: s for s in session.execute(select(Source)).scalars()}
    stmt = (
        select(Indicator)
        .where(Indicator.scope == "public")
        .where(Indicator.approval_status == ApprovalStatus.APPROVED.value)
        .where(Indicator.status == IndicatorStatus.ACTIVE.value)
        .where(Indicator.revoked.is_(False))
        .where(Indicator.tlp.in_(sorted(_PUBLIC_TLP)))
        .where(Indicator.redistribution.not_in(sorted(_NON_PUBLISHABLE)))
        .where(or_(Indicator.valid_until.is_(None), Indicator.valid_until > now))
        .order_by(Indicator.stix_id)
    )
    out = []
    for ind in session.execute(stmt).scalars():
        active = [a for a in ind.assertions if a.active]
        if not active or not all(_source_publishable(sources.get(a.source_id)) for a in active):
            continue
        refs: list[dict[str, Any]] = []
        seen: set[str] = set()
        for a in active:
            for e in a.evidence or []:
                url = e.get("url") if isinstance(e, Mapping) else None
                name = e.get("source_name") if isinstance(e, Mapping) else None
                key = f"{name}|{url}"
                if key not in seen and (url or name):
                    seen.add(key)
                    refs.append({"source_name": name, "url": url})
        out.append(
            {
                "stix_id": ind.stix_id,
                "type": ind.observable_type,
                "value": ind.value,
                "pattern": ind.pattern,
                "name": ind.name,
                "frameworks": list(ind.frameworks or []),
                "labels": list(ind.labels or []),
                "attack_techniques": list(ind.attack_techniques or []),
                "confidence": ind.confidence,
                "tier": ind.tier,
                "severity": ind.severity,
                "valid_from": ind.valid_from,
                "valid_until": ind.valid_until,
                "revoked": ind.revoked,
                "modified": ind.stix_modified,
                "tlp": ind.tlp,
                "attributions": sorted({a.source_id for a in active}),
                "references": refs,
            }
        )
    return out


def _governed_public_records(session: Session, settings: Settings) -> list[dict[str, Any]] | None:
    """Use the governance layer's eligibility if it is implemented; ``None`` otherwise."""
    try:
        from haidr_tix.governance import eligibility as elig
        from haidr_tix.governance.collections import load_collections
        from haidr_tix.governance.policy import load_policy

        select_records = getattr(elig, "select_export_records", None)
        if select_records is None:
            return None
        collections = load_collections(settings)
        collection = collections.get(PUBLIC_COLLECTION) if isinstance(collections, Mapping) else None
        if collection is None:
            return None
        records = select_records(
            session,
            collection,
            policy=load_policy(settings),
            sources=load_source_definitions(settings),
            include_revoked=False,
        )
    except (NotImplementedError, ImportError, AttributeError, ConfigError):
        return None
    out = []
    for r in records:
        if getattr(r, "scope", None) != "public" or getattr(r, "revoked", False):
            continue  # defence in depth: never expose non-public scope
        if str(getattr(r, "approval_status", "")) != ApprovalStatus.APPROVED.value:
            continue
        out.append(
            {
                "stix_id": r.stix_id,
                "type": r.observable_type.value,
                "value": r.value,
                "pattern": r.pattern,
                "name": r.name,
                "frameworks": list(r.frameworks),
                "labels": list(r.labels),
                "attack_techniques": list(r.attack_techniques),
                "confidence": r.confidence,
                "tier": r.tier.value,
                "severity": r.severity.value if r.severity else None,
                "valid_from": r.valid_from,
                "valid_until": r.valid_until,
                "revoked": r.revoked,
                "modified": r.modified,
                "tlp": r.tlp.value,
                "attributions": list(r.attributions),
                "references": [{"source_name": e.source_name, "url": e.url} for e in r.evidence],
            }
        )
    return out


def public_feed(
    session: Session, settings: Settings, *, limit: int, offset: int, now: datetime | None = None
) -> tuple[list[dict[str, Any]], int]:
    now = now or now_utc()
    records = _governed_public_records(session, settings)
    if records is None:
        records = _conservative_public_records(session, now)
    records = [{k: r.get(k) for k in _PUBLIC_FIELDS} for r in records]
    return records[offset : offset + limit], len(records)


# ------------------------------------------------------------ detection rules
def list_rules(session: Session, *, platform: str | None = None, now: datetime | None = None) -> list[dict]:
    now = now or now_utc()
    stmt = select(DetectionRuleRecord).order_by(DetectionRuleRecord.rule_id, DetectionRuleRecord.platform)
    if platform:
        stmt = stmt.where(DetectionRuleRecord.platform == platform)
    rows = list(session.execute(stmt).scalars())
    grouped: dict[tuple[str, str], list[DetectionRuleRecord]] = {}
    for r in rows:
        grouped.setdefault((r.rule_id, r.platform), []).append(r)
    out = []
    for (rule_id, plat), versions in sorted(grouped.items()):
        versions.sort(key=lambda r: r.last_update)
        latest = versions[-1]
        recent = latest.last_update >= now - timedelta(days=RECENT_DAYS)
        out.append(
            {
                "rule_id": rule_id,
                "platform": plat,
                "format": latest.rule_format,
                "title": latest.title,
                "version": latest.version,
                "versions": [v.version for v in versions],
                "change": ("new" if len(versions) == 1 else "changed") if recent else "unchanged",
                "status": latest.status,
                "validation_status": latest.validation_status,
                "severity": latest.severity,
                "confidence": latest.confidence,
                "frameworks": list(latest.frameworks or []),
                "attack_techniques": list(latest.attack_techniques or []),
                "required_telemetry": list(latest.required_telemetry or []),
                "source": latest.source,
                "source_ref": latest.source_ref,
                "sha256": latest.sha256,
                "license": latest.license,
                "path": latest.path,
                "last_update": latest.last_update,
                "test_results": latest.test_results,
                "meta": latest.meta,
            }
        )
    return out


# ----------------------------------------------------------- publications
CONSUMER_COMPATIBILITY: list[dict[str, str]] = [
    {
        "consumer": "Microsoft Sentinel (Threat Intelligence - TAXII connector)",
        "interface": "TAXII 2.1",
        "status": "documented; awaiting validation in an authorised staging workspace",
    },
    {"consumer": "OpenTAXII (misp-opentaxii) staging server", "interface": "TAXII 2.1", "status": "staging"},
    {"consumer": "taxii2-client (OASIS)", "interface": "TAXII 2.1 client", "status": "interoperability test"},
    {"consumer": "OpenCTI", "interface": "TAXII 2.1 / STIX 2.1 bundle", "status": "documented, untested"},
    {"consumer": "MISP", "interface": "TAXII 2.1 / STIX 2.1 bundle", "status": "documented, untested"},
]


def consumer_compatibility() -> list[dict[str, str]]:
    rows = [dict(r) for r in CONSUMER_COMPATIBILITY]
    try:  # platform adapters may publish their own status labels
        from haidr_tix import adapters

        registry = getattr(adapters, "ADAPTERS", None) or getattr(adapters, "REGISTRY", None)
        if isinstance(registry, Mapping):
            for name, adapter in sorted(registry.items()):
                rows.append(
                    {
                        "consumer": str(getattr(adapter, "title", name)),
                        "interface": "review package",
                        "status": str(getattr(adapter, "test_status", "see COMPATIBILITY.md")),
                    }
                )
    except Exception:  # noqa: BLE001 - optional enrichment must never break the API
        log.debug("adapter registry unavailable for compatibility view")
    return rows


def publications_view(session: Session, settings: Settings, *, limit: int) -> dict[str, Any]:
    history = list(
        session.execute(select(Publication).order_by(Publication.started_at.desc()).limit(limit)).scalars()
    )

    def pub(p: Publication) -> dict[str, Any]:
        return {
            "id": p.id,
            "release_id": p.release_id,
            "collection": p.collection,
            "target": p.target,
            "status": p.status,
            "dry_run": p.dry_run,
            "object_count": p.object_count,
            "published_count": p.published_count,
            "failed_count": p.failed_count,
            "manifest_sha256": p.manifest_sha256,
            "actor": p.actor,
            "started_at": p.started_at,
            "finished_at": p.finished_at,
            "error": p.error,
        }

    collections: list[dict[str, Any]] = []
    try:
        from haidr_tix.governance.collections import load_collections

        loaded = load_collections(settings)
        if isinstance(loaded, Mapping):
            for name, c in sorted(loaded.items()):
                collections.append(
                    {
                        "name": name,
                        "title": getattr(c, "title", name),
                        "visibility": getattr(c, "visibility", None),
                        "taxii_collection_id": getattr(c, "taxii_collection_id", None),
                    }
                )
    except (NotImplementedError, ImportError, ConfigError, AttributeError):
        pass
    known = {c["name"] for c in collections}
    for (name,) in session.execute(select(Publication.collection).distinct()).all():
        if name not in known:
            collections.append({"name": name, "title": name, "visibility": None, "taxii_collection_id": None})
    for coll in collections:
        latest = session.execute(
            select(Publication)
            .where(
                Publication.collection == coll["name"],
                Publication.status == "success",
                Publication.dry_run.is_(False),
            )
            .order_by(Publication.started_at.desc())
            .limit(1)
        ).scalar_one_or_none()
        coll["latest_success"] = pub(latest) if latest else None
    failures = [p for p in history if p.status in ("failed", "partial")]
    failed_cp = list(
        session.execute(
            select(PublicationCheckpoint)
            .where(PublicationCheckpoint.status == "failed")
            .order_by(PublicationCheckpoint.updated_at.desc())
            .limit(limit)
        ).scalars()
    )
    return {
        "collections": collections,
        "history": [pub(p) for p in history],
        "failures": [pub(p) for p in failures],
        "failed_objects": [
            {
                "target": c.target,
                "collection": c.collection,
                "stix_id": c.stix_id,
                "stix_modified": c.stix_modified,
                "attempts": c.attempts,
                "last_error": c.last_error,
                "updated_at": c.updated_at,
            }
            for c in failed_cp
        ],
        "consumer_compatibility": consumer_compatibility(),
    }


# ------------------------------------------------------------------ system
def migration_status(engine: Engine) -> dict[str, Any]:
    """Compare the database revision with the Alembic head, when determinable."""
    current: str | None = None
    try:
        with engine.connect() as conn:
            insp = inspect(conn)
            tables = set(insp.get_table_names())
            if "alembic_version" in tables:
                current = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        return {"state": "error", "current": None, "head": None, "error": type(exc).__name__}
    head = _alembic_head()
    if current is None:
        state = "unmanaged" if "indicators" in tables else "empty"
    elif head is None:
        state = "unknown"
    else:
        state = "current" if current == head else "pending"
    return {"state": state, "current": current, "head": head}


def _alembic_head() -> str | None:
    candidates = [os.environ.get("HAIDR_TIX_ALEMBIC_INI"), "alembic.ini"]
    for cand in candidates:
        if not cand or not Path(cand).exists():
            continue
        try:
            from alembic.config import Config
            from alembic.script import ScriptDirectory

            cfg = Config(cand)
            return ScriptDirectory.from_config(cfg).get_current_head()
        except Exception:  # noqa: BLE001 - absent/invalid migration scripts -> unknown
            return None
    return None


def db_health(engine: Engine) -> dict[str, Any]:
    started = now_utc()
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        ok, error = True, None
    except Exception as exc:  # noqa: BLE001
        ok, error = False, type(exc).__name__
    return {
        "ok": ok,
        "dialect": engine.dialect.name,
        "latency_ms": int((now_utc() - started).total_seconds() * 1000),
        "error": error,
        "migrations": migration_status(engine) if ok else None,
    }


def storage_usage(settings: Settings, max_files: int = 200_000) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, path in (
        ("artifacts", settings.artifacts_dir),
        ("exports", settings.exports_dir),
        ("keys", settings.keys_dir),
        ("data_dir", settings.data_dir),
    ):
        total, files, truncated = 0, 0, False
        if path.exists():
            for p in path.rglob("*"):
                if files >= max_files:
                    truncated = True
                    break
                try:
                    if p.is_file() and not p.is_symlink():
                        total += p.stat().st_size
                        files += 1
                except OSError:
                    continue
        out[name] = {"bytes": total, "files": files, "truncated": truncated}
    return out


def job_runs(session: Session, *, limit: int) -> dict[str, Any]:
    jobs = session.execute(select(JobRun).order_by(JobRun.started_at.desc()).limit(limit)).scalars()
    fetches = session.execute(select(FetchRun).order_by(FetchRun.started_at.desc()).limit(limit)).scalars()
    return {
        "jobs": [
            {
                "id": j.id,
                "job": j.job,
                "status": j.status,
                "started_at": j.started_at,
                "finished_at": j.finished_at,
                "error": j.error,
                "details": j.details,
            }
            for j in jobs
        ],
        "fetch_runs": [
            {
                "id": f.id,
                "source_id": f.source_id,
                "job": f.job,
                "status": f.status,
                "dry_run": f.dry_run,
                "started_at": f.started_at,
                "finished_at": f.finished_at,
                "artifacts": f.artifacts,
                "assertions_seen": f.assertions_seen,
                "indicators_new": f.indicators_new,
                "rejected": f.rejected,
                "conflicts": f.conflicts,
                "error": f.error,
            }
            for f in fetches
        ],
    }


def audit_tail(session: Session, *, limit: int) -> list[dict[str, Any]]:
    rows = session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).scalars()
    return [
        {
            "id": a.id,
            "at": a.at,
            "actor": a.actor,
            "action": a.action,
            "entity_type": a.entity_type,
            "entity_id": a.entity_id,
            "details": a.details,
            "entry_hash": a.entry_hash,
        }
        for a in rows
    ]


def freshness(sources: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "id": s["id"],
            "enabled": s["enabled"],
            "health": s["health"],
            "last_success_at": s["last_success_at"],
            "freshness_hours": s["freshness_hours"],
        }
        for s in sources
    ]


def indicator_gauges(session: Session) -> Sequence[tuple[str, str, str, int]]:
    return [
        (str(scope), str(status), str(tier), int(n))
        for scope, status, tier, n in session.execute(
            select(Indicator.scope, Indicator.status, Indicator.tier, func.count(Indicator.id)).group_by(
                Indicator.scope, Indicator.status, Indicator.tier
            )
        ).all()
    ]


def frameworks_overview(session: Session, *, scopes: Sequence[str]) -> list[dict[str, Any]]:
    """Framework names with counts over approved indicators in ``scopes``."""
    counts: dict[str, dict[str, int]] = {}
    stmt = select(Indicator).where(
        and_(Indicator.scope.in_(list(scopes)), Indicator.approval_status == ApprovalStatus.APPROVED.value)
    )
    for ind in session.execute(stmt).scalars():
        for fw in ind.frameworks or []:
            entry = counts.setdefault(str(fw), {"indicators": 0, "active": 0})
            entry["indicators"] += 1
            if ind.status == IndicatorStatus.ACTIVE.value and not ind.revoked:
                entry["active"] += 1
    return [{"framework": k, **v} for k, v in sorted(counts.items())]
