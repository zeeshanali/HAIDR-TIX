"""Registry service: the only writer of indicators and source assertions.

Responsibilities (ARCHITECTURE.md §4.4-4.5):

- validate and normalise every source assertion; reject malformed ones without
  aborting the run;
- keep source assertions independent of HAIDR conclusions (indicators);
- exact-duplicate detection, change history, conflict detection;
- evidence-key corroboration (ADR-007), scoring and tiers;
- expiration, explicit revocation, reconciliation of disappeared assertions
  (never automatic revocation, ADR-014);
- STIX versioning: ``stix_modified``/``version`` change only when the
  *publishable* content changes, so re-exports are byte-identical;
- an audit entry for every state change.

CONTRACT (the ingestion pipeline and the API call these)::

    RegistryService(session, policy, *, actor="system", now=None)
    .upsert_source(source) -> Source
    .ingest_assertions(source, assertions, *, artifact_id=None, complete_snapshot=False) -> IngestStats
    .ingest_objects(source, objects, *, complete_snapshot=False) -> IngestStats
    .review(indicator_id, *, decision, analyst, reason, review_due_at=None) -> Indicator
    .revoke(indicator_id, *, analyst, reason) -> Indicator
    .expire() -> int
    .rescore_all() -> int

The caller owns the transaction (commit / rollback) and the single-writer lock.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import islice
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from haidr_tix.confidence.scoring import score_indicator
from haidr_tix.domain import (
    ApprovalStatus,
    IndicatorStatus,
    IngestStats,
    Severity,
    SourceAssertion,
    SourceMode,
    SourceObject,
    Tier,
)
from haidr_tix.governance import audit
from haidr_tix.governance.collections import STANDARD_OBJECT_TYPES
from haidr_tix.governance.licensing import most_restrictive_redistribution, most_restrictive_tlp
from haidr_tix.governance.policy import Policy
from haidr_tix.normalization.patterns import pattern_for
from haidr_tix.registry.identifiers import indicator_stix_id
from haidr_tix.registry.models import (
    Assertion,
    Conflict,
    EvidenceLink,
    Indicator,
    IndicatorVersion,
    Review,
    Source,
    StixObjectRecord,
    new_id,
)
from haidr_tix.sources.models import RELIABILITY_SCORES, SourceDefinition
from haidr_tix.validation.rules import validate_observable

log = logging.getLogger(__name__)

BATCH_SIZE = 500
MAX_REJECTION_SAMPLES = 50
MAX_NAME = 500
MAX_DESCRIPTION = 8000
REVIEW_DECISIONS = {
    "approve": ApprovalStatus.APPROVED,
    "reject": ApprovalStatus.REJECTED,
    "false_positive": ApprovalStatus.FALSE_POSITIVE,
    "reset": ApprovalStatus.PENDING,
}
SEVERITY_ORDER = [s.value for s in Severity]
_STIX_ID = re.compile(r"^[a-z][a-z0-9-]+--[0-9a-fA-F-]{36}$")
_MALICIOUS_TYPES = {"malicious-activity", "compromised", "attribution", "anomalous-activity"}

#: Fields of an indicator that end up in published STIX content. Publishers must
#: not emit any other indicator field, otherwise one (id, modified) pair could
#: describe two different objects.
PUBLISHABLE_FIELDS = (
    "pattern",
    "name",
    "description",
    "frameworks",
    "labels",
    "attack_techniques",
    "confidence",
    "tier",
    "severity",
    "flags",
    "tlp",
    "valid_from",
    "valid_until",
    "first_seen",
    "last_seen",
    "revoked",
    "sources",
    "evidence",
    "confidence_rationale",
)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _ms(dt: datetime) -> datetime:
    """Truncate to milliseconds (STIX timestamp precision used for publication)."""
    return dt.replace(microsecond=(dt.microsecond // 1000) * 1000)


def _iso(dt: datetime | None) -> str | None:
    return _ms(dt).isoformat() if dt else None


def _chunks(items: Iterable[Any], size: int) -> Iterator[list[Any]]:
    it = iter(items)
    while chunk := list(islice(it, size)):
        yield chunk


def _canonical_hash(payload: Any) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


@dataclass(frozen=True)
class _SourceInfo:
    """Scoring view of a source known only from its database row."""

    id: str
    reliability_score: int
    default_confidence: int | None = None


class RegistryService:
    """Stateful helper bound to one session and one policy (not thread-safe)."""

    def __init__(
        self,
        session: Session,
        policy: Policy,
        *,
        actor: str = "system",
        now: datetime | None = None,
    ) -> None:
        self.session = session
        self.policy = policy
        self.actor = actor
        self._fixed_now = _aware(now)
        self._defs: dict[str, SourceDefinition] = {}
        self._rows: dict[str, Source] = {}
        self._pending_links: list[tuple[Assertion, SourceAssertion]] = []

    # ------------------------------------------------------------------ helpers
    @property
    def now(self) -> datetime:
        return self._fixed_now or datetime.now(UTC)

    def _audit(self, action: str, entity_type: str, entity_id: str | None, details: dict[str, Any]) -> None:
        audit.append(
            self.session,
            actor=self.actor,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details,
        )

    def _source_row(self, source_id: str) -> Source | None:
        row = self._rows.get(source_id)
        if row is None:
            row = self.session.get(Source, source_id)
            if row is not None:
                self._rows[source_id] = row
        return row

    def _scoring_sources(self, source_ids: Iterable[str]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for sid in source_ids:
            if sid in self._defs:
                out[sid] = self._defs[sid]
            else:
                row = self._source_row(sid)
                rel = RELIABILITY_SCORES.get(row.reliability, 50) if row else 50
                out[sid] = _SourceInfo(id=sid, reliability_score=rel)
        return out

    # ------------------------------------------------------------------ sources
    def upsert_source(self, source: SourceDefinition) -> Source:
        """Create or update the database mirror of a source definition."""
        self._defs[source.id] = source
        row = self._source_row(source.id)
        cfg_hash = source.config_sha256()
        values = {
            "name": source.name[:300],
            "adapter": source.adapter,
            "mode": source.mode.value,
            "scope": source.scope,
            "enabled": source.enabled,
            "reliability": source.reliability,
            "license_spdx": source.license.spdx,
            "redistribution": source.license.redistribution.value,
            "license_reviewed": source.license.reviewed,
            "tlp": source.tlp.value,
            "config_sha256": cfg_hash,
        }
        if row is None:
            row = Source(id=source.id, fetch_state={}, consecutive_failures=0, **values)
            self.session.add(row)
            self._rows[source.id] = row
            self.session.flush()
            self._audit("source.registered", "source", source.id, {"config_sha256": cfg_hash})
        elif row.config_sha256 != cfg_hash:
            if row.scope != source.scope:
                # Changing a source's scope would silently move intelligence between
                # public and private collections. Refuse; create a new source id instead.
                raise ValueError(
                    f"source {source.id}: scope change {row.scope} -> {source.scope} is not allowed; "
                    "register the data under a new source id"
                )
            for k, v in values.items():
                setattr(row, k, v)
            self._audit("source.updated", "source", source.id, {"config_sha256": cfg_hash})
        return row

    # --------------------------------------------------------------- assertions
    def ingest_assertions(
        self,
        source: SourceDefinition,
        assertions: Iterable[SourceAssertion],
        *,
        artifact_id: str | None = None,
        complete_snapshot: bool = False,
    ) -> IngestStats:
        """Ingest one source's assertions. A bad assertion is counted, never raised."""
        if source.mode is not SourceMode.INGEST:
            raise ValueError(f"source {source.id} is in {source.mode.value} mode and cannot be ingested")
        self.upsert_source(source)
        run_now = _ms(self.now)
        stats = IngestStats()
        for chunk in _chunks(assertions, BATCH_SIZE):
            with self.session.no_autoflush:
                touched = self._ingest_chunk(source, chunk, artifact_id, run_now, stats)
                for ind in touched.values():
                    self._refresh(ind, run_now, reason="ingest", stats=stats)
            self.session.flush()
        if complete_snapshot:
            stats.reconciliation_flagged += self._flag_missing(source.id, run_now)
        log.info(
            "ingest complete",
            extra={"source_id": source.id, "stats": stats.model_dump(exclude={"rejections"})},
        )
        return stats

    def _reject(self, stats: IngestStats, a: SourceAssertion | Any, reason: str) -> None:
        stats.rejected += 1
        if len(stats.rejections) < MAX_REJECTION_SAMPLES:
            ref = getattr(a, "upstream_ref", "?")
            stats.rejections.append(f"{ref}: {reason}"[:500])

    def _ingest_chunk(
        self,
        source: SourceDefinition,
        chunk: Sequence[SourceAssertion],
        artifact_id: str | None,
        run_now: datetime,
        stats: IngestStats,
    ) -> dict[str, Indicator]:
        prepared: list[tuple[SourceAssertion, Any]] = []
        for a in chunk:
            stats.assertions_seen += 1
            try:
                if a.source_id != source.id:
                    raise ValueError(
                        f"assertion source_id {a.source_id!r} does not match source {source.id!r}"
                    )
                res = validate_observable(a.observable_type, a.value, self.policy.validation)
                if not res.ok or res.observable is None:
                    self._reject(stats, a, "; ".join(res.errors) or "invalid")
                    continue
                prepared.append((a, res))
            except Exception as exc:  # noqa: BLE001 - one bad assertion must not abort the run
                self._reject(stats, a, f"error: {exc}")

        # Batch-load existing indicators (and their assertions) for this chunk.
        values = {res.observable.value for _, res in prepared}
        cache: dict[tuple[str, str], Indicator] = {}
        if values:
            rows = self.session.execute(
                select(Indicator)
                .where(Indicator.scope == source.scope, Indicator.value.in_(values))
                .options(selectinload(Indicator.assertions))
            ).scalars()
            for existing in rows:
                cache[(existing.observable_type, existing.value)] = existing

        touched: dict[str, Indicator] = {}
        self._pending_links = []
        for a, res in prepared:
            obs = res.observable
            key = (obs.type.value, obs.value)
            created: Indicator | None = None
            try:
                ind = cache.get(key)
                if ind is None:
                    ind = created = self._new_indicator(source, a, obs, res.flags, run_now)
                    cache[key] = ind
                self._upsert_assertion(source, ind, a, res, artifact_id, run_now, stats)
                if created is not None:
                    stats.indicators_new += 1
                touched[ind.id] = ind
            except SQLAlchemyError:
                raise  # database failures abort the run; the caller rolls back
            except Exception as exc:  # one bad claim must not abort the batch
                log.exception("assertion failed", extra={"source_id": source.id})
                if created is not None:  # never leave an indicator without a claim behind it
                    cache.pop(key, None)
                    self.session.expunge(created)
                self._reject(stats, a, f"error: {exc}")
        # Insert parents first, then rows that reference them without an ORM relationship.
        self.session.flush()
        for assertion, src_assertion in self._pending_links:
            self._sync_links(assertion, src_assertion, is_new=True)
        self._pending_links = []
        self.session.flush()
        return touched

    def _new_indicator(
        self, source: SourceDefinition, a: SourceAssertion, obs: Any, flags: list[str], run_now: datetime
    ) -> Indicator:
        ind = Indicator(
            id=new_id(),
            scope=source.scope,
            observable_type=obs.type.value,
            value=obs.value,
            pattern=pattern_for(obs),
            name=f"{obs.type.value}: {obs.value}"[:MAX_NAME],
            stix_id=indicator_stix_id(source.scope, obs.type.value, obs.value),
            stix_created=run_now,
            stix_modified=run_now,
            version=0,  # becomes 1 on the first refresh
            frameworks=[],
            labels=[],
            attack_techniques=[],
            confidence=0,
            confidence_rationale=[],
            tier=Tier.QUARANTINE.value,
            flags=list(flags),
            valid_from=run_now,
            status=IndicatorStatus.ACTIVE.value,
            approval_status=ApprovalStatus.PENDING.value,
            revoked=False,
            needs_reconciliation=False,
            tlp=source.tlp.value,
            redistribution=source.license.redistribution.value,
            created_at=run_now,
            updated_at=run_now,
        )
        ind.assertions = []
        self.session.add(ind)
        return ind

    def _upsert_assertion(
        self,
        source: SourceDefinition,
        ind: Indicator,
        a: SourceAssertion,
        res: Any,
        artifact_id: str | None,
        run_now: datetime,
        stats: IngestStats,
    ) -> None:
        content_hash = a.content_hash()
        existing = next(
            (x for x in ind.assertions if x.source_id == source.id and x.upstream_ref == a.upstream_ref), None
        )
        if existing is not None and existing.content_hash == content_hash:
            existing.last_seen_at = run_now
            if existing.missing_since is not None:
                existing.missing_since = None
            stats.assertions_unchanged += 1
            return
        tlp = most_restrictive_tlp([source.tlp, a.tlp])
        normalized = {
            "observable_type": res.observable.type.value,
            "value": res.observable.value,
            "pattern": pattern_for(res.observable),
            "flags": list(res.flags),
            "tlp": tlp.value,
            "name": a.name,
            "description": a.description,
            "first_seen": _iso(_aware(a.first_seen)),
            "last_seen": _iso(_aware(a.last_seen)),
            "upstream_pattern": a.pattern,
            "attack_techniques": sorted(set(a.attack_techniques)),
        }
        fields = {
            "artifact_id": artifact_id,
            "upstream_modified": _aware(a.upstream_modified),
            "content_hash": content_hash,
            "raw": a.raw,
            "normalized": normalized,
            "source_confidence": a.source_confidence,
            "severity": a.severity.value if a.severity else None,
            "frameworks": list(a.frameworks),
            "labels": list(a.labels),
            "indicator_types": sorted(set(a.indicator_types)),
            "evidence": [e.model_dump(mode="json") for e in a.evidence],
            "evidence_keys": a.evidence_keys(),
            "asserted_revoked": a.revoked,
            "valid_from": _aware(a.valid_from),
            "valid_until": _aware(a.valid_until),
            "last_seen_at": run_now,
            "missing_since": None,
            "updated_at": run_now,
        }
        if existing is None:
            assertion = Assertion(
                id=new_id(),
                indicator_id=ind.id,
                source_id=source.id,
                upstream_ref=a.upstream_ref[:500],
                first_seen_at=run_now,
                created_at=run_now,
                active=True,
                **fields,
            )
            ind.assertions.append(assertion)
            self.session.add(assertion)
            stats.assertions_new += 1
            self._pending_links.append((assertion, a))
        else:
            for k, v in fields.items():
                setattr(existing, k, v)
            existing.active = True
            stats.assertions_updated += 1
            self._sync_links(existing, a, is_new=False)
            self._audit(
                "assertion.updated",
                "assertion",
                existing.id,
                {"indicator_id": ind.id, "source_id": source.id, "upstream_ref": a.upstream_ref},
            )

    def _sync_links(self, assertion: Assertion, a: SourceAssertion, *, is_new: bool) -> None:
        wanted: dict[str, tuple[str | None, str | None]] = {}
        for e in a.evidence:
            wanted.setdefault(e.evidence_key[:1000], (e.source_name[:300], e.url[:2000] if e.url else None))
        if not wanted:
            wanted[f"source:{a.source_id}"] = (a.source_id, None)
        if not is_new:
            self.session.flush()
            self.session.execute(delete(EvidenceLink).where(EvidenceLink.assertion_id == assertion.id))
        for key, (name, url) in wanted.items():
            self.session.add(
                EvidenceLink(assertion_id=assertion.id, evidence_key=key, source_name=name, url=url)
            )

    # -------------------------------------------------------------- aggregation
    def _assertion_dates(self, a: Assertion) -> tuple[datetime, datetime]:
        """(first_seen_ref, last_seen_ref) from upstream dates; never ingestion churn."""
        n = a.normalized or {}
        first = _parse_dt(n.get("first_seen")) or a.valid_from or a.upstream_modified or a.first_seen_at
        last = (
            _parse_dt(n.get("last_seen")) or a.upstream_modified or a.valid_from or first or a.first_seen_at
        )
        return first, max(first, last)

    def _refresh(
        self,
        ind: Indicator,
        now: datetime,
        *,
        reason: str,
        stats: IngestStats | None = None,
        reviews: Sequence[Review] | None = None,
        force_version: bool = False,
    ) -> bool:
        """Recompute HAIDR's conclusion from the assertions. Returns True if a new version was made."""
        assertions = list(ind.assertions)
        active = [a for a in assertions if a.active] or assertions
        if not assertions:
            return False
        ordered = sorted(active, key=lambda x: (x.source_id, x.upstream_ref))
        check = validate_observable(ind.observable_type, ind.value, self.policy.validation)
        ind.flags = sorted(set(check.flags))

        ind.frameworks = sorted({f for a in active for f in (a.frameworks or [])})
        ind.labels = sorted({lbl for a in active for lbl in (a.labels or [])})
        ind.attack_techniques = sorted(
            {t for a in active for t in ((a.normalized or {}).get("attack_techniques") or [])}
        )
        sev = [a.severity for a in active if a.severity in SEVERITY_ORDER]
        ind.severity = max(sev, key=SEVERITY_ORDER.index) if sev else None
        name = next((a.normalized.get("name") for a in ordered if (a.normalized or {}).get("name")), None)
        ind.name = (name or f"{ind.observable_type}: {ind.value}")[:MAX_NAME]
        desc = next(
            (a.normalized.get("description") for a in ordered if (a.normalized or {}).get("description")),
            None,
        )
        ind.description = desc[:MAX_DESCRIPTION] if desc else None
        ind.tlp = most_restrictive_tlp([(a.normalized or {}).get("tlp") for a in active]).value
        rows = [self._source_row(sid) for sid in {a.source_id for a in active}]
        ind.redistribution = most_restrictive_redistribution(
            [r.redistribution for r in rows if r is not None] or ["unknown"]
        ).value

        dates = [self._assertion_dates(a) for a in active]
        ind.first_seen = min(d[0] for d in dates)
        ind.last_seen = max(d[1] for d in dates)
        ind.valid_from = min((a.valid_from for a in active if a.valid_from), default=ind.first_seen)
        days = self.policy.expiration.validity_days(ind.observable_type)
        ends = [
            a.valid_until if a.valid_until is not None else d[1] + timedelta(days=days)
            for a, d in zip(active, dates, strict=True)
        ]
        ind.valid_until = max(ends)
        withdrawn_at = self._withdrawn_at(ind)
        if withdrawn_at is not None and withdrawn_at < ind.valid_until:
            # An analyst said "false positive" / "reject": end validity at that moment so
            # the change is versioned and consumers of earlier versions stop using it.
            ind.valid_until = withdrawn_at
        if ind.valid_until <= ind.valid_from:
            ind.valid_until = ind.valid_from + timedelta(seconds=1)

        # explicit upstream revocation only when every active source says so
        if not ind.revoked and active and all(a.asserted_revoked for a in active):
            self._apply_revocation(ind, now, reason="all contributing sources revoked it upstream")

        reconcile = any(a.missing_since is not None for a in assertions if a.active)
        ind.needs_reconciliation = reconcile

        # ``approval_status`` is the authoritative analyst decision; review rows are history.
        result = score_indicator(
            ind,
            assertions,
            self.policy,
            sources=self._scoring_sources({a.source_id for a in assertions}),
            now=now,
        )
        ind.confidence = result.score
        ind.tier = result.tier.value
        ind.confidence_rationale = [r.model_dump(mode="json") for r in result.rationale]
        ind.status = self._status_for(ind, now)
        if ind.review_due_at is None:
            ind.review_due_at = now + timedelta(days=self.policy.expiration.review_interval_days)

        opened = self._detect_conflicts(ind, active, now)
        if stats is not None:
            stats.conflicts_opened += opened
        return self._maybe_new_version(ind, active, now, reason=reason, force=force_version)

    def _withdrawn_at(self, ind: Indicator) -> datetime | None:
        """When the negative analyst decision now in force was first made, if any.

        Only ``false_positive`` / ``rejected`` withdraw an indicator. The time is the
        earliest such decision since the last ``approve`` / ``reset``.
        """
        if ind.approval_status not in (ApprovalStatus.FALSE_POSITIVE.value, ApprovalStatus.REJECTED.value):
            return None
        rows = self.session.execute(
            select(Review.decision, Review.created_at).where(
                Review.indicator_id == ind.id,
                Review.decision.in_(("approve", "reset", "false_positive", "reject")),
            )
        ).all()
        stamps = [(d, at) for d, t in rows if (at := _aware(t)) is not None]
        cleared = max((t for d, t in stamps if d in ("approve", "reset")), default=None)
        negatives = [
            t for d, t in stamps if d in ("false_positive", "reject") and (cleared is None or t >= cleared)
        ]
        first = min(negatives, default=None)
        return _ms(first) if first is not None else None

    def _status_for(self, ind: Indicator, now: datetime) -> str:
        if ind.revoked:
            return IndicatorStatus.REVOKED.value
        if ind.valid_until is not None and ind.valid_until <= now:
            return IndicatorStatus.EXPIRED.value
        if ind.tier == Tier.QUARANTINE.value or ind.approval_status == ApprovalStatus.FALSE_POSITIVE.value:
            return IndicatorStatus.QUARANTINED.value
        return IndicatorStatus.ACTIVE.value

    def publishable_payload(
        self, ind: Indicator, assertions: Sequence[Assertion] | None = None
    ) -> dict[str, Any]:
        """The content that publication would emit (see ``PUBLISHABLE_FIELDS``)."""
        assertions = list(ind.assertions) if assertions is None else list(assertions)
        active = [a for a in assertions if a.active] or assertions
        evidence: dict[str, dict[str, Any]] = {}
        for a in sorted(active, key=lambda x: (x.source_id, x.upstream_ref)):
            for e in a.evidence or []:
                key = json.dumps(e, sort_keys=True)
                evidence.setdefault(key, e)
        return {
            "pattern": ind.pattern,
            "name": ind.name,
            "description": ind.description,
            "frameworks": list(ind.frameworks or []),
            "labels": list(ind.labels or []),
            "attack_techniques": list(ind.attack_techniques or []),
            "confidence": ind.confidence,
            "tier": ind.tier,
            "severity": ind.severity,
            "flags": sorted(ind.flags or []),
            "tlp": ind.tlp,
            "valid_from": _iso(ind.valid_from),
            "valid_until": _iso(ind.valid_until),
            "first_seen": _iso(ind.first_seen),
            "last_seen": _iso(ind.last_seen),
            "revoked": bool(ind.revoked),
            "sources": sorted({a.source_id for a in active}),
            "evidence": [evidence[k] for k in sorted(evidence)],
            "confidence_rationale": list(ind.confidence_rationale or []),
        }

    def _maybe_new_version(
        self, ind: Indicator, active: Sequence[Assertion], now: datetime, *, reason: str, force: bool = False
    ) -> bool:
        payload = self.publishable_payload(ind, active)
        digest = _canonical_hash(payload)
        if digest == ind.published_hash and not force:
            return False
        first = ind.version == 0
        ind.version = (ind.version or 0) + 1
        if first:
            ind.stix_created = _ms(now)
            ind.stix_modified = _ms(now)
        else:
            # STIX requires each new version's modified to be strictly later.
            ind.stix_modified = max(_ms(now), ind.stix_modified + timedelta(milliseconds=1))
        ind.published_hash = digest
        ind.updated_at = now
        self.session.add(
            IndicatorVersion(
                indicator_id=ind.id,
                version=ind.version,
                stix_modified=ind.stix_modified,
                snapshot=payload,
                change_reason=("created" if first else reason)[:200],
                actor=self.actor,
                created_at=now,
            )
        )
        self._audit(
            "indicator.created" if first else "indicator.versioned",
            "indicator",
            ind.id,
            {
                "stix_id": ind.stix_id,
                "version": ind.version,
                "reason": reason,
                "confidence": ind.confidence,
                "tier": ind.tier,
                "status": ind.status,
            },
        )
        return True

    def _detect_conflicts(self, ind: Indicator, active: Sequence[Assertion], now: datetime) -> int:
        """Open, update or auto-resolve conflicts. Returns the number newly opened."""
        opened = 0
        found: dict[str, dict[str, Any]] = {}
        revoked_by = sorted({a.source_id for a in active if a.asserted_revoked})
        live_by = sorted({a.source_id for a in active if not a.asserted_revoked})
        if revoked_by and live_by:
            found["revoked_vs_active"] = {"revoked_by": revoked_by, "active_in": live_by}
        types = {t for a in active for t in (a.indicator_types or [])}
        if "benign" in types and types & _MALICIOUS_TYPES:
            found["benign_vs_malicious"] = {
                "benign": sorted({a.source_id for a in active if "benign" in (a.indicator_types or [])}),
                "malicious": sorted(
                    {a.source_id for a in active if set(a.indicator_types or []) & _MALICIOUS_TYPES}
                ),
            }
        confs = [(a.source_id, a.source_confidence) for a in active if a.source_confidence is not None]
        if confs:
            hi = max(c for _, c in confs)
            lo = min(c for _, c in confs)
            if hi - lo > self.policy.conflicts.confidence_spread:
                found["confidence_spread"] = {"min": lo, "max": hi, "by_source": dict(sorted(confs))}
        if self.policy.conflicts.detect_framework_disagreement:
            per_source: dict[str, set[str]] = {}
            for a in active:
                if a.frameworks:
                    per_source.setdefault(a.source_id, set()).update(a.frameworks)
            sets = list(per_source.values())
            disjoint = any(not (sets[i] & sets[j]) for i in range(len(sets)) for j in range(i + 1, len(sets)))
            if len(sets) > 1 and disjoint:
                found["framework_disagreement"] = {k: sorted(v) for k, v in sorted(per_source.items())}

        open_rows = (
            self.session.execute(
                select(Conflict).where(Conflict.indicator_id == ind.id, Conflict.status == "open")
            )
            .scalars()
            .all()
            if ind.version
            else []
        )
        by_kind = {c.kind: c for c in open_rows}
        for kind, details in found.items():
            row = by_kind.get(kind)
            if row is None:
                c = Conflict(indicator_id=ind.id, kind=kind, details=details, status="open", created_at=now)
                self.session.add(c)
                self.session.flush()
                self._audit("conflict.opened", "conflict", c.id, {"indicator_id": ind.id, "kind": kind})
                opened += 1
            elif row.details != details:
                row.details = details
        for kind, row in by_kind.items():
            if kind not in found:
                row.status = "resolved"
                row.resolved_at = now
                row.resolved_by = "system"
                row.resolution = "condition no longer present"
                self._audit(
                    "conflict.auto_resolved", "conflict", row.id, {"indicator_id": ind.id, "kind": kind}
                )
        return opened

    def _flag_missing(self, source_id: str, run_now: datetime) -> int:
        """Assertions of ``source_id`` not seen in a complete snapshot -> reconciliation."""
        self.session.flush()
        missing = (
            self.session.execute(
                select(Assertion).where(
                    Assertion.source_id == source_id,
                    Assertion.last_seen_at < run_now,
                    Assertion.missing_since.is_(None),
                    Assertion.active.is_(True),
                )
            )
            .scalars()
            .all()
        )
        indicator_ids = set()
        for a in missing:
            a.missing_since = run_now
            indicator_ids.add(a.indicator_id)
        for ind_id in sorted(indicator_ids):
            ind = self.session.get(Indicator, ind_id)
            if ind is not None and not ind.needs_reconciliation:
                ind.needs_reconciliation = True
                self._audit(
                    "indicator.reconciliation_flagged",
                    "indicator",
                    ind_id,
                    {"source_id": source_id, "reason": "absent from a complete upstream snapshot"},
                )
        return len(missing)

    # ------------------------------------------------------------------ objects
    def ingest_objects(
        self, source: SourceDefinition, objects: Iterable[SourceObject], *, complete_snapshot: bool = False
    ) -> IngestStats:
        """Ingest non-indicator STIX objects (behavioural intelligence), verbatim."""
        if source.mode is not SourceMode.INGEST:
            raise ValueError(f"source {source.id} is in {source.mode.value} mode and cannot be ingested")
        self.upsert_source(source)
        run_now = _ms(self.now)
        stats = IngestStats()
        for o in objects:
            stats.objects_seen += 1
            try:
                self._ingest_object(source, o, run_now, stats)
            except SQLAlchemyError:
                raise  # database failures abort the run; the caller rolls back
            except Exception as exc:  # noqa: BLE001 - one bad object must not abort the run
                self._reject(stats, o, f"error: {exc}")
        self.session.flush()
        if complete_snapshot:
            res = self.session.execute(
                update(StixObjectRecord)
                .where(
                    StixObjectRecord.source_id == source.id,
                    StixObjectRecord.last_seen_at < run_now,
                    StixObjectRecord.missing_since.is_(None),
                )
                .values(missing_since=run_now)
            )
            stats.reconciliation_flagged += res.rowcount or 0  # type: ignore[attr-defined]
        return stats

    def _ingest_object(
        self, source: SourceDefinition, o: SourceObject, run_now: datetime, stats: IngestStats
    ) -> None:
        obj = o.object
        if o.stix_type not in STANDARD_OBJECT_TYPES:
            self._reject(stats, o, f"non-standard or unsupported STIX type {o.stix_type!r}")
            return
        if obj.get("type") != o.stix_type or obj.get("id") != o.stix_id or not _STIX_ID.match(o.stix_id):
            self._reject(stats, o, "object id/type do not match the declared values")
            return
        if not o.stix_id.startswith(o.stix_type + "--"):
            self._reject(stats, o, "id prefix does not match type")
            return
        tlp = most_restrictive_tlp([source.tlp, o.tlp]).value
        digest = _canonical_hash(obj)
        row = self.session.execute(
            select(StixObjectRecord).where(
                StixObjectRecord.scope == source.scope,
                StixObjectRecord.stix_id == o.stix_id,
                StixObjectRecord.source_id == source.id,
            )
        ).scalar_one_or_none()
        modified = _aware(o.modified) or _parse_dt(obj.get("modified"))
        if row is None:
            row = StixObjectRecord(
                scope=source.scope,
                source_id=source.id,
                stix_id=o.stix_id,
                stix_type=o.stix_type,
                name=(obj.get("name") or None),
                stix_modified=modified,
                object=obj,
                content_hash=digest,
                frameworks=list(o.frameworks),
                tlp=tlp,
                approval_status=ApprovalStatus.PENDING.value,
                revoked=bool(obj.get("revoked", False)),
                first_seen_at=run_now,
                last_seen_at=run_now,
                created_at=run_now,
                updated_at=run_now,
            )
            self.session.add(row)
            self.session.flush()
            stats.assertions_new += 1
            self._audit(
                "object.created", "stix_object", row.id, {"stix_id": o.stix_id, "source_id": source.id}
            )
        elif row.content_hash == digest:
            row.last_seen_at = run_now
            row.missing_since = None
            stats.assertions_unchanged += 1
        else:
            revoked = bool(obj.get("revoked", False))
            previous_approval = row.approval_status
            row.object = obj
            row.content_hash = digest
            row.stix_modified = modified
            row.name = obj.get("name") or None
            row.frameworks = list(o.frameworks)
            row.tlp = tlp
            row.revoked = revoked
            row.last_seen_at = run_now
            row.missing_since = None
            row.updated_at = run_now
            # Publish only what an analyst approved: changed content goes back to review.
            # An upstream revocation keeps its approval so the retraction still propagates.
            if previous_approval == ApprovalStatus.APPROVED.value and not revoked:
                row.approval_status = ApprovalStatus.PENDING.value
            stats.assertions_updated += 1
            self._audit(
                "object.updated",
                "stix_object",
                row.id,
                {
                    "stix_id": o.stix_id,
                    "source_id": source.id,
                    "approval": {"previous": previous_approval, "current": row.approval_status},
                },
            )

    # -------------------------------------------------------- analyst actions
    def _get(self, indicator_id: str) -> Indicator:
        ind = self.session.get(Indicator, indicator_id)
        if ind is None:
            ind = self.session.execute(
                select(Indicator).where(Indicator.stix_id == indicator_id)
            ).scalar_one_or_none()
        if ind is None:
            raise LookupError(f"indicator {indicator_id} not found")
        return ind

    @staticmethod
    def _state(ind: Indicator) -> dict[str, Any]:
        return {
            "approval_status": ind.approval_status,
            "status": ind.status,
            "confidence": ind.confidence,
            "tier": ind.tier,
            "revoked": ind.revoked,
            "version": ind.version,
        }

    def review(
        self,
        indicator_id: str,
        *,
        decision: str,
        analyst: str,
        reason: str,
        review_due_at: datetime | None = None,
    ) -> Indicator:
        """Record an analyst decision: approve, reject, false_positive or reset."""
        decision = decision.strip().lower().replace("-", "_")
        if decision not in REVIEW_DECISIONS:
            raise ValueError(f"decision must be one of {sorted(REVIEW_DECISIONS)}")
        if not analyst or not analyst.strip():
            raise ValueError("analyst identity is required")
        if not reason or not reason.strip():
            raise ValueError("a reason is required")
        ind = self._get(indicator_id)
        if ind.revoked and decision == "approve":
            raise ValueError("a revoked indicator cannot be approved")
        now = self.now
        prev = self._state(ind)
        ind.approval_status = REVIEW_DECISIONS[decision].value
        review = Review(
            indicator_id=ind.id,
            decision=decision,
            analyst=analyst.strip()[:200],
            reason=reason.strip(),
            previous_state=prev,
            created_at=now,
        )
        self.session.add(review)
        self.session.flush()
        ind.review_due_at = _aware(review_due_at) or (
            now + timedelta(days=self.policy.expiration.review_interval_days)
        )
        self._refresh(ind, now, reason=f"review:{decision}")
        self._audit(
            f"indicator.review.{decision}",
            "indicator",
            ind.id,
            {"analyst": analyst, "reason": reason, "previous": prev, "current": self._state(ind)},
        )
        return ind

    def review_object(
        self, object_id: str, *, decision: str, analyst: str, reason: str
    ) -> list[StixObjectRecord]:
        """Record an analyst decision on a behavioural STIX object.

        ``object_id`` is a registry row id or a STIX id. A STIX id applies the
        decision to every source's copy of that object (all scopes must agree, so a
        private copy is never approved through a public one by accident).
        """
        decision = decision.strip().lower().replace("-", "_")
        if decision not in REVIEW_DECISIONS:
            raise ValueError(f"decision must be one of {sorted(REVIEW_DECISIONS)}")
        if not analyst or not analyst.strip():
            raise ValueError("analyst identity is required")
        if not reason or not reason.strip():
            raise ValueError("a reason is required")
        row = self.session.get(StixObjectRecord, object_id)
        rows = (
            [row]
            if row is not None
            else list(
                self.session.execute(
                    select(StixObjectRecord)
                    .where(StixObjectRecord.stix_id == object_id)
                    .order_by(StixObjectRecord.source_id)
                ).scalars()
            )
        )
        if not rows:
            raise LookupError(f"STIX object {object_id} not found")
        if len({r.scope for r in rows}) > 1:
            raise ValueError(f"{object_id} exists in several scopes; review each copy by its registry id")
        now = self.now
        status = REVIEW_DECISIONS[decision].value
        for r in rows:
            previous = r.approval_status
            r.approval_status = status
            r.updated_at = now
            self.session.add(
                Review(
                    stix_object_id=r.id,
                    decision=decision,
                    analyst=analyst.strip()[:200],
                    reason=reason.strip(),
                    previous_state={"approval_status": previous},
                    created_at=now,
                )
            )
            self._audit(
                f"object.review.{decision}",
                "stix_object",
                r.id,
                {
                    "stix_id": r.stix_id,
                    "analyst": analyst,
                    "reason": reason,
                    "previous": previous,
                    "current": status,
                },
            )
        self.session.flush()
        return rows

    def _apply_revocation(self, ind: Indicator, now: datetime, *, reason: str) -> None:
        ind.revoked = True
        ind.revoked_at = now
        ind.revocation_reason = reason[:2000]
        ind.status = IndicatorStatus.REVOKED.value
        self._audit("indicator.revoked", "indicator", ind.id, {"reason": reason, "stix_id": ind.stix_id})

    def revoke(self, indicator_id: str, *, analyst: str, reason: str) -> Indicator:
        """Explicitly revoke an indicator. Produces a new STIX version. Idempotent."""
        if not analyst or not analyst.strip() or not reason or not reason.strip():
            raise ValueError("analyst and reason are required")
        ind = self._get(indicator_id)
        if ind.revoked:
            return ind
        now = self.now
        prev = self._state(ind)
        self.session.add(
            Review(
                indicator_id=ind.id,
                decision="revoke",
                analyst=analyst.strip()[:200],
                reason=reason.strip(),
                previous_state=prev,
                created_at=now,
            )
        )
        self._apply_revocation(ind, now, reason=f"{analyst}: {reason}")
        self._refresh(ind, now, reason="revoked")
        return ind

    def resolve_reconciliation(
        self, indicator_id: str, *, action: str, analyst: str, reason: str
    ) -> Indicator:
        """Analyst resolution of a reconciliation flag: keep, withdraw (drop missing claims) or revoke."""
        if action not in ("keep", "withdraw", "revoke"):
            raise ValueError("action must be keep, withdraw or revoke")
        if not analyst.strip() or not reason.strip():
            raise ValueError("analyst and reason are required")
        ind = self._get(indicator_id)
        now = self.now
        if action == "revoke":
            return self.revoke(ind.id, analyst=analyst, reason=reason)
        for a in ind.assertions:
            if a.missing_since is not None:
                if action == "withdraw":
                    a.active = False
                else:
                    a.missing_since = None
        if action == "withdraw" and not any(a.active for a in ind.assertions):
            # nothing asserts it any more: keep the record, quarantine it for review
            ind.approval_status = ApprovalStatus.PENDING.value
        self._refresh(ind, now, reason=f"reconciliation:{action}")
        ind.needs_reconciliation = False
        self._audit(
            "indicator.reconciliation_resolved",
            "indicator",
            ind.id,
            {"action": action, "analyst": analyst, "reason": reason},
        )
        return ind

    def resolve_conflict(self, conflict_id: str, *, analyst: str, resolution: str) -> Conflict:
        if not analyst.strip() or not resolution.strip():
            raise ValueError("analyst and resolution are required")
        c = self.session.get(Conflict, conflict_id)
        if c is None:
            raise LookupError(f"conflict {conflict_id} not found")
        c.status = "resolved"
        c.resolved_at = self.now
        c.resolved_by = analyst.strip()[:200]
        c.resolution = resolution.strip()
        self._audit("conflict.resolved", "conflict", c.id, {"analyst": analyst, "resolution": resolution})
        return c

    # ----------------------------------------------------------- maintenance
    def expire(self) -> int:
        """Mark indicators past ``valid_until`` as expired. Returns how many changed."""
        now = self.now
        rows = (
            self.session.execute(
                select(Indicator).where(
                    Indicator.status.in_([IndicatorStatus.ACTIVE.value, IndicatorStatus.QUARANTINED.value]),
                    Indicator.revoked.is_(False),
                    Indicator.valid_until.is_not(None),
                    Indicator.valid_until <= now,
                )
            )
            .scalars()
            .all()
        )
        for ind in rows:
            ind.status = IndicatorStatus.EXPIRED.value
            ind.updated_at = now
        if rows:
            self._audit(
                "indicator.expired",
                "indicator",
                None,
                {"count": len(rows), "ids": [i.id for i in rows[:200]]},
            )
        return len(rows)

    def rescore_all(self, *, batch: int = BATCH_SIZE) -> int:
        """Re-score every non-revoked indicator (recency decay, policy changes).

        Returns the number of indicators that received a new STIX version.
        """
        now = _ms(self.now)
        changed = 0
        ids = self.session.execute(select(Indicator.id).where(Indicator.revoked.is_(False))).scalars().all()
        for chunk in _chunks(ids, batch):
            inds = self.session.execute(
                select(Indicator).where(Indicator.id.in_(chunk)).options(selectinload(Indicator.assertions))
            ).scalars()
            for ind in inds:
                if self._refresh(ind, now, reason="rescore"):
                    changed += 1
            self.session.flush()
        self._audit("indicator.rescored", "indicator", None, {"count": len(ids), "new_versions": changed})
        return changed

    def counts(self) -> dict[str, int]:
        rows = self.session.execute(select(Indicator.status, func.count()).group_by(Indicator.status)).all()
        return {str(status): int(n) for status, n in rows}


def _parse_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return _aware(value)
    try:
        return _aware(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
    except ValueError:
        return None


def source_definitions(defs: Iterable[SourceDefinition]) -> Mapping[str, SourceDefinition]:
    """Index source definitions by id (helper for callers)."""
    return {d.id: d for d in defs}


__all__ = ["PUBLISHABLE_FIELDS", "RegistryService", "source_definitions"]
