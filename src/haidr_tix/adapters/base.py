"""Platform adapter interface (Phase 8).

A platform adapter turns publication-ready :class:`~haidr_tix.domain.ExportRecord`
objects into a *reviewable package* for one security platform: configuration
fragments, import files and command scripts that a human reviews and deploys.

Every adapter provides the same lifecycle:

1. ``validate_config`` checks adapter configuration.
2. ``compatibility`` lists unsupported records and limit problems before building.
3. ``transform`` selects eligible records and builds a :class:`Proposal`. Enforcement
   adapters accept only approved, high-tier records without enforcement-blocking
   flags. Revoked and expired records are never proposed.
4. ``diff`` compares the proposal with the platform's *current state* (a file the
   operator exports from the platform) and returns a :class:`ChangeSet`.
5. ``plan_rollback`` produces the inverse change set plus a snapshot of the
   current state.
6. ``write_package`` writes the artifacts, ``proposal.json``, ``REVIEW.md`` and a
   ``SHA256SUMS`` file.

Adapters never call a cloud or vendor API. Write mode is disabled by default, and
``apply`` refuses to run in this release even when enabled: unverified intelligence
must never be synced blindly into a blocking policy.
"""

from __future__ import annotations

import csv
import hashlib
import importlib
import io
import json
from abc import ABC, abstractmethod
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from haidr_tix import __version__
from haidr_tix.domain import TLP, ApprovalStatus, ExportRecord, IndicatorStatus, ObservableType, Tier
from haidr_tix.validation.rules import ENFORCEMENT_BLOCKING_FLAGS

if TYPE_CHECKING:  # pragma: no cover
    from sqlalchemy.orm import Session

AdapterMode = Literal["enforcement", "detection", "export"]

#: Flags that make a record too noisy or unsafe even for detection-only packages.
DETECTION_EXCLUDED_FLAGS = frozenset(
    {
        "protected",
        "non_routable",
        "documentation_address",
        "reserved_name",
        "generic_user_agent",
        "legitimate_scanner",
    }
)
#: Default minimum confidence per adapter mode (overridable in config).
DEFAULT_MIN_CONFIDENCE: dict[str, int] = {"enforcement": 80, "detection": 50, "export": 0}
#: TLP 2.0 order, least to most restrictive.
TLP_ORDER: dict[TLP, int] = {TLP.CLEAR: 0, TLP.GREEN: 1, TLP.AMBER: 2, TLP.AMBER_STRICT: 3, TLP.RED: 4}
MAX_CURRENT_STATE_BYTES = 50 * 1024 * 1024
REVIEW_TABLE_MAX_ROWS = 500


# ------------------------------------------------------------------ errors
class AdapterError(Exception):
    """Invalid adapter configuration, input or current state."""


class WriteDisabledError(AdapterError):
    """Raised by ``apply``: live writes are disabled or not implemented."""


# ------------------------------------------------------------------ models
class AdapterConfig(BaseModel):
    """Options shared by every adapter. Adapters subclass this for their own options."""

    model_config = ConfigDict(extra="forbid")

    min_confidence: int | None = Field(
        default=None, ge=0, le=100, description="Defaults: enforcement 80, detection 50, export 0"
    )
    default_ttl_days: int = Field(
        default=30, ge=1, le=365, description="Expiry applied when the indicator has no valid_until"
    )
    max_ttl_days: int = Field(
        default=180, ge=1, le=730, description="Entries are re-validated at least this often"
    )
    managed_exclusively: bool = Field(
        default=True,
        description="The target object (IP set, address group, list...) is dedicated to HAIDR-TIX. "
        "When false, entries HAIDR-TIX does not know about are never proposed for removal.",
    )
    name_prefix: str = Field(default="haidr-tix", pattern=r"^[a-z][a-z0-9-]{1,40}$")
    include_types: list[ObservableType] | None = None
    require_approved: bool = True
    max_tlp: TLP = Field(
        default=TLP.AMBER_STRICT,
        description="Records marked above this TLP are excluded (TLP:RED needs an explicit opt-in)",
    )
    write_enabled: bool = Field(default=False, description="Must stay false; live writes are not implemented")


class ProposalEntry(BaseModel):
    stix_id: str
    indicator_id: str
    observable_type: ObservableType
    value: str
    platform_value: str
    target: str
    confidence: int
    tier: Tier
    expires_at: datetime
    expiry_source: Literal["upstream", "default_ttl", "capped"]
    rationale: str
    frameworks: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)


class ExcludedEntry(BaseModel):
    stix_id: str
    value: str
    observable_type: ObservableType
    reason: str
    removal_candidate: bool = Field(
        default=False, description="If present on the platform, propose removal (revoked/expired/rejected)"
    )
    platform_value: str | None = None


class Artifact(BaseModel):
    path: str
    content: str
    description: str = ""
    media_type: str = "text/plain"

    @field_validator("path")
    @classmethod
    def _safe_path(cls, v: str) -> str:
        p = PurePosixPath(v)
        if p.is_absolute() or ".." in p.parts or not v or "\\" in v or v.startswith("."):
            raise ValueError(f"unsafe artifact path {v!r}")
        return str(p)


class CompatibilityIssue(BaseModel):
    stix_id: str
    value: str
    observable_type: ObservableType
    reason: str


class CompatibilityReport(BaseModel):
    platform: str
    total: int
    supported: int
    unsupported: list[CompatibilityIssue] = Field(default_factory=list)
    limit_warnings: list[str] = Field(default_factory=list)
    limit_errors: list[str] = Field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.limit_errors


class BuildResult(BaseModel):
    """What ``PlatformAdapter.build`` returns."""

    entries: list[ProposalEntry] = Field(default_factory=list)
    artifacts: list[Artifact] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    excluded: list[ExcludedEntry] = Field(default_factory=list)
    limits: dict[str, Any] = Field(default_factory=dict)


class Proposal(BaseModel):
    proposal_id: str
    platform: str
    title: str
    mode: AdapterMode
    adapter_status: str
    haidr_tix_version: str = __version__
    generated_at: datetime
    dry_run: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    entries: list[ProposalEntry] = Field(default_factory=list)
    excluded: list[ExcludedEntry] = Field(default_factory=list)
    desired: dict[str, list[str]] = Field(default_factory=dict)
    artifacts: list[Artifact] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    limits: dict[str, Any] = Field(default_factory=dict)
    deployment_steps: list[str] = Field(default_factory=list)
    rollback_steps: list[str] = Field(default_factory=list)
    attributions: list[str] = Field(default_factory=list)


class CurrentState(BaseModel):
    """The platform's current entries per target, exported by the operator."""

    targets: dict[str, list[str]] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    source: str | None = None


class TargetChange(BaseModel):
    add: list[str] = Field(default_factory=list)
    remove: list[str] = Field(default_factory=list)
    expired_removals: list[str] = Field(default_factory=list)
    unchanged: list[str] = Field(default_factory=list)
    retained_unmanaged: list[str] = Field(default_factory=list)

    @property
    def final(self) -> list[str]:
        """Entries the target holds after applying this change."""
        return sorted(set(self.unchanged) | set(self.add) | set(self.retained_unmanaged))


class ChangeSet(BaseModel):
    platform: str
    proposal_id: str
    targets: dict[str, TargetChange] = Field(default_factory=dict)
    artifacts: list[Artifact] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return all(not (t.add or t.remove or t.expired_removals) for t in self.targets.values())

    def totals(self) -> dict[str, int]:
        return {
            "add": sum(len(t.add) for t in self.targets.values()),
            "remove": sum(len(t.remove) for t in self.targets.values()),
            "expired_removals": sum(len(t.expired_removals) for t in self.targets.values()),
            "unchanged": sum(len(t.unchanged) for t in self.targets.values()),
            "retained_unmanaged": sum(len(t.retained_unmanaged) for t in self.targets.values()),
        }


class RollbackPlan(BaseModel):
    platform: str
    proposal_id: str
    snapshot: CurrentState
    inverse: ChangeSet
    steps: list[str] = Field(default_factory=list)
    artifacts: list[Artifact] = Field(default_factory=list)


# ---------------------------------------------------------------- helpers
def chunked[T](items: Sequence[T], size: int) -> Iterator[list[T]]:
    if size < 1:
        raise ValueError("chunk size must be >= 1")
    for i in range(0, len(items), size):
        yield list(items[i : i + size])


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"


def csv_text(header: Sequence[str], rows: Iterable[Sequence[Any]], *, formula_guard: bool = True) -> str:
    """CSV with a header row. ``formula_guard`` neutralises spreadsheet formulas in cells meant
    for people; switch it off for machine-read lookups, where it would change the values."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(header)
    for row in rows:
        cells = ["" if v is None else str(v) for v in row]
        writer.writerow([_csv_safe(c) for c in cells] if formula_guard else cells)
    return buf.getvalue()


def enforcement_eligible(r: ExportRecord, min_confidence: int | None = None) -> bool:
    """True when a record would pass the enforcement gate (tier high, confidence, no blocking flag)."""
    floor = DEFAULT_MIN_CONFIDENCE["enforcement"] if min_confidence is None else min_confidence
    return r.tier is Tier.HIGH and r.confidence >= floor and not (set(r.flags) & ENFORCEMENT_BLOCKING_FLAGS)


def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection in exported text cells."""
    if value and value[0] in "=+-@\t\r" and not _looks_numeric(value):
        return "'" + value
    return value


def _looks_numeric(value: str) -> bool:
    try:
        float(value)
    except ValueError:
        return False
    return True


def isoformat_z(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_ipv6_value(value: str) -> bool:
    return ":" in value


def host_cidr(value: str) -> str:
    """CIDR form of an IP indicator value (single addresses get /32 or /128)."""
    if "/" in value:
        return value
    return f"{value}/128" if is_ipv6_value(value) else f"{value}/32"


# ------------------------------------------------------------------ adapter
class PlatformAdapter(ABC):
    """Base class for platform adapters. Subclasses implement :meth:`build`."""

    name: ClassVar[str]
    title: ClassVar[str]
    mode: ClassVar[AdapterMode]
    supported_types: ClassVar[frozenset[ObservableType]]
    status: ClassVar[str] = "mock-tested"
    docs_path: ClassVar[str] = ""
    config_model: ClassVar[type[AdapterConfig]] = AdapterConfig

    def __init__(
        self,
        config: Mapping[str, Any] | AdapterConfig | None = None,
        *,
        now: datetime | None = None,
        session: Session | None = None,
        actor: str = "system",
    ) -> None:
        self.config = self.parse_config(config)
        self.now = (now or datetime.now(UTC)).astimezone(UTC)
        self.session = session
        self.actor = actor

    # ------------------------------------------------------------ config
    @classmethod
    def parse_config(cls, config: Mapping[str, Any] | AdapterConfig | None) -> Any:
        if isinstance(config, cls.config_model):
            cfg = config
        else:
            try:
                cfg = cls.config_model.model_validate(dict(config or {}))
            except ValidationError as exc:
                raise AdapterError(f"{cls.name}: invalid configuration: {exc}") from exc
        problems = cls._check_config(cfg)
        if problems:
            raise AdapterError(f"{cls.name}: invalid configuration: " + "; ".join(problems))
        return cfg

    @classmethod
    def validate_config(cls, config: Mapping[str, Any] | None) -> list[str]:
        """Return configuration problems (empty list = valid)."""
        try:
            cfg = cls.config_model.model_validate(dict(config or {}))
        except ValidationError as exc:
            return [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        return cls._check_config(cfg)

    @classmethod
    def _check_config(cls, cfg: Any) -> list[str]:
        return []

    @property
    def min_confidence(self) -> int:
        if self.config.min_confidence is not None:
            return int(self.config.min_confidence)
        return DEFAULT_MIN_CONFIDENCE[self.mode]

    # ---------------------------------------------------------- selection
    def format_value(self, record: ExportRecord) -> str:
        """The value as the platform expects it (override per adapter)."""
        return record.value

    def target_for(self, record: ExportRecord) -> str:
        """Which platform object (IP set, list...) the record belongs to."""
        return record.observable_type.value

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        """Adapter-specific exclusion reason (override)."""
        return None

    def _exclusion(self, r: ExportRecord) -> tuple[str | None, bool]:
        if r.revoked or r.status is IndicatorStatus.REVOKED:
            return "revoked", True
        if (r.valid_until is not None and r.valid_until <= self.now) or r.status is IndicatorStatus.EXPIRED:
            return "expired", True
        if r.status is not IndicatorStatus.ACTIVE:
            return f"status is {r.status.value}", True
        if self.config.require_approved and r.approval_status is not ApprovalStatus.APPROVED:
            removal = r.approval_status in (ApprovalStatus.REJECTED, ApprovalStatus.FALSE_POSITIVE)
            return f"approval status is {r.approval_status.value}", removal
        if TLP_ORDER[r.tlp] > TLP_ORDER[self.config.max_tlp]:
            return f"TLP:{r.tlp.value.upper()} is above max_tlp ({self.config.max_tlp.value})", False
        if r.observable_type not in self.supported_types:
            return f"observable type {r.observable_type.value} is not supported by {self.title}", False
        if self.config.include_types is not None and r.observable_type not in self.config.include_types:
            return "observable type excluded by configuration", False
        if r.confidence < self.min_confidence:
            return f"confidence {r.confidence} below minimum {self.min_confidence}", False
        flags = set(r.flags)
        if self.mode == "enforcement":
            if r.tier is not Tier.HIGH:
                return f"tier {r.tier.value} is not eligible for enforcement (high only)", False
            blocking = sorted(flags & ENFORCEMENT_BLOCKING_FLAGS)
            if blocking:
                return "enforcement-blocking flag(s): " + ", ".join(blocking), True
        elif self.mode == "detection":
            noisy = sorted(flags & DETECTION_EXCLUDED_FLAGS)
            if noisy:
                return "excluded flag(s) for detection: " + ", ".join(noisy), True
        extra = self._extra_exclusion(r)
        if extra:
            return extra, False
        return None, False

    def select(self, records: Iterable[ExportRecord]) -> tuple[list[ExportRecord], list[ExcludedEntry]]:
        selected: list[ExportRecord] = []
        excluded: list[ExcludedEntry] = []
        seen: set[str] = set()
        for r in sorted(records, key=lambda x: (x.stix_id, x.value)):
            if r.stix_id in seen:
                continue
            seen.add(r.stix_id)
            reason, removal = self._exclusion(r)
            if reason is None:
                selected.append(r)
                continue
            platform_value: str | None = None
            if r.observable_type in self.supported_types:
                try:
                    platform_value = self.format_value(r)
                except (ValueError, AdapterError):
                    platform_value = None
            excluded.append(
                ExcludedEntry(
                    stix_id=r.stix_id,
                    value=r.value,
                    observable_type=r.observable_type,
                    reason=reason,
                    removal_candidate=removal,
                    platform_value=platform_value,
                )
            )
        return selected, excluded

    # -------------------------------------------------------- compatibility
    def compatibility(self, records: Iterable[ExportRecord]) -> CompatibilityReport:
        records = list(records)
        unsupported = [
            CompatibilityIssue(
                stix_id=r.stix_id,
                value=r.value,
                observable_type=r.observable_type,
                reason=f"{r.observable_type.value} is not supported by {self.title}",
            )
            for r in records
            if r.observable_type not in self.supported_types
        ]
        for r in records:
            if r.observable_type in self.supported_types:
                extra = self._extra_exclusion(r)
                if extra:
                    unsupported.append(
                        CompatibilityIssue(
                            stix_id=r.stix_id, value=r.value, observable_type=r.observable_type, reason=extra
                        )
                    )
        selected, _ = self.select(records)
        warnings, errors = self._limit_checks(selected)
        return CompatibilityReport(
            platform=self.name,
            total=len(records),
            supported=len(records) - len(unsupported),
            unsupported=unsupported,
            limit_warnings=warnings,
            limit_errors=errors,
        )

    def _limit_checks(self, selected: Sequence[ExportRecord]) -> tuple[list[str], list[str]]:
        """Return (warnings, errors) for platform limits (override)."""
        return [], []

    # ----------------------------------------------------------- transform
    def make_entry(
        self, r: ExportRecord, *, platform_value: str | None = None, note: str = ""
    ) -> ProposalEntry:
        cap = self.now + timedelta(days=self.config.max_ttl_days)
        if r.valid_until is not None:
            expires, source = (r.valid_until, "upstream") if r.valid_until <= cap else (cap, "capped")
        else:
            expires, source = self.now + timedelta(days=self.config.default_ttl_days), "default_ttl"
        parts = [f"{r.tier.value} tier, confidence {r.confidence}"]
        if r.frameworks:
            parts.append("frameworks: " + ", ".join(r.frameworks))
        if r.sources:
            parts.append("sources: " + ", ".join(r.sources))
        if source == "default_ttl":
            parts.append(f"no upstream expiry; {self.config.default_ttl_days}-day default applied")
        elif source == "capped":
            parts.append(f"expiry capped at {self.config.max_ttl_days} days for re-validation")
        if note:
            parts.append(note)
        return ProposalEntry(
            stix_id=r.stix_id,
            indicator_id=r.indicator_id,
            observable_type=r.observable_type,
            value=r.value,
            platform_value=platform_value if platform_value is not None else self.format_value(r),
            target=self.target_for(r),
            confidence=r.confidence,
            tier=r.tier,
            expires_at=expires,
            expiry_source=source,  # type: ignore[arg-type]
            rationale="; ".join(parts),
            frameworks=list(r.frameworks),
            sources=list(r.sources),
        )

    @abstractmethod
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        """Build platform artifacts for already-selected records."""

    def deployment_steps(self) -> list[str]:
        return [
            "Review REVIEW.md and proposal.json.",
            "Deploy the artifacts manually through change control.",
        ]

    def rollback_steps(self) -> list[str]:
        return ["Restore the snapshot in rollback.json (re-add removed entries, remove added entries)."]

    def transform(self, records: Iterable[ExportRecord]) -> Proposal:
        records = list(records)
        selected, excluded = self.select(records)
        result = self.build(selected)
        excluded = sorted([*excluded, *result.excluded], key=lambda e: (e.reason, e.value))
        entries = sorted(result.entries, key=lambda e: (e.target, e.platform_value))
        desired: dict[str, list[str]] = defaultdict(list)
        for e in entries:
            desired[e.target].append(e.platform_value)
        desired_sorted = {k: sorted(set(v)) for k, v in sorted(desired.items())}
        config_dump = self.config.model_dump(mode="json")
        pid_src = json.dumps(
            {"platform": self.name, "desired": desired_sorted, "config": config_dump}, sort_keys=True
        )
        attributions = sorted({a for r in selected for a in r.attributions})
        warnings, errors = self._limit_checks(selected)
        proposal = Proposal(
            proposal_id=hashlib.sha256(pid_src.encode()).hexdigest()[:16],
            platform=self.name,
            title=self.title,
            mode=self.mode,
            adapter_status=self.status,
            generated_at=self.now,
            config=config_dump,
            entries=entries,
            excluded=excluded,
            desired=desired_sorted,
            artifacts=sorted(result.artifacts, key=lambda a: a.path),
            warnings=[*result.warnings, *warnings, *[f"LIMIT EXCEEDED: {e}" for e in errors]],
            limits=result.limits,
            deployment_steps=self.deployment_steps(),
            rollback_steps=self.rollback_steps(),
            attributions=attributions,
        )
        self._audit(
            "transform",
            proposal.proposal_id,
            {
                "entries": len(proposal.entries),
                "excluded": len(proposal.excluded),
                "excluded_reasons": dict(Counter(e.reason.split(":")[0] for e in proposal.excluded)),
            },
        )
        return proposal

    # --------------------------------------------------------- current state
    def normalize_current_value(self, target: str, value: str) -> str:
        return value.strip()

    def parse_current_state(self, data: Any) -> CurrentState:
        """Default format: ``{"targets": {"<target>": [values...]}}`` or ``{"<target>": [...]}``."""
        if isinstance(data, Mapping) and "targets" in data:
            data = data["targets"]
        if not isinstance(data, Mapping):
            raise AdapterError(f"{self.name}: current state must be a JSON object of target -> list")
        targets: dict[str, list[str]] = {}
        for k, v in data.items():
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise AdapterError(f"{self.name}: current state target {k!r} must be a list of strings")
            targets[str(k)] = sorted({self.normalize_current_value(str(k), x) for x in v})
        return CurrentState(targets=targets)

    def load_current_state(self, path: Path) -> CurrentState:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise AdapterError(f"cannot read current state {path}: {exc}") from exc
        if len(raw) > MAX_CURRENT_STATE_BYTES:
            raise AdapterError(f"current state {path} is larger than {MAX_CURRENT_STATE_BYTES} bytes")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AdapterError(f"current state {path} is not valid JSON: {exc}") from exc
        state = self.parse_current_state(data)
        state.source = str(path)
        return state

    # --------------------------------------------------------------- diff
    def diff(self, proposal: Proposal, current: CurrentState) -> ChangeSet:
        if proposal.platform != self.name:
            raise AdapterError(f"proposal is for {proposal.platform}, not {self.name}")
        removal_values = {
            e.platform_value for e in proposal.excluded if e.removal_candidate and e.platform_value
        }
        changes: dict[str, TargetChange] = {}
        for target in sorted(set(proposal.desired) | set(current.targets)):
            want = set(proposal.desired.get(target, []))
            have = {self.normalize_current_value(target, v) for v in current.targets.get(target, [])}
            gone = have - want
            expired = gone & removal_values
            others = gone - expired
            changes[target] = TargetChange(
                add=sorted(want - have),
                remove=sorted(others) if self.config.managed_exclusively else [],
                expired_removals=sorted(expired),
                unchanged=sorted(want & have),
                retained_unmanaged=[] if self.config.managed_exclusively else sorted(others),
            )
        cs = ChangeSet(platform=self.name, proposal_id=proposal.proposal_id, targets=changes)
        cs.artifacts = self.changeset_artifacts(proposal, current, cs)
        self._audit("diff", proposal.proposal_id, cs.totals())
        return cs

    def changeset_artifacts(self, proposal: Proposal, current: CurrentState, cs: ChangeSet) -> list[Artifact]:
        """Platform payloads implementing the change set (override)."""
        return []

    def plan_rollback(self, changeset: ChangeSet, current: CurrentState) -> RollbackPlan:
        inverse = ChangeSet(
            platform=self.name,
            proposal_id=changeset.proposal_id,
            targets={
                t: TargetChange(
                    add=sorted(set(c.remove) | set(c.expired_removals)),
                    remove=list(c.add),
                    unchanged=list(c.unchanged),
                    retained_unmanaged=list(c.retained_unmanaged),
                )
                for t, c in changeset.targets.items()
            },
        )
        plan = RollbackPlan(
            platform=self.name,
            proposal_id=changeset.proposal_id,
            snapshot=current,
            inverse=inverse,
            steps=self.rollback_steps(),
        )
        plan.artifacts = self.rollback_artifacts(changeset, current, plan)
        self._audit("rollback_plan", changeset.proposal_id, inverse.totals())
        return plan

    def rollback_artifacts(
        self, changeset: ChangeSet, current: CurrentState, plan: RollbackPlan
    ) -> list[Artifact]:
        return []

    # ------------------------------------------------------------- output
    def write_package(
        self,
        proposal: Proposal,
        out_dir: Path,
        *,
        changeset: ChangeSet | None = None,
        rollback: RollbackPlan | None = None,
    ) -> list[Path]:
        """Write the reviewable package. Returns the written paths (sorted)."""
        out_dir = out_dir.resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        files: dict[str, str] = {a.path: a.content for a in proposal.artifacts}
        files["proposal.json"] = proposal.model_dump_json(indent=2) + "\n"
        if changeset is not None:
            files["changeset.json"] = changeset.model_dump_json(indent=2) + "\n"
            files.update({f"changeset/{a.path}": a.content for a in changeset.artifacts})
        if rollback is not None:
            files["rollback.json"] = rollback.model_dump_json(indent=2) + "\n"
            files.update({f"rollback/{a.path}": a.content for a in rollback.artifacts})
        files["REVIEW.md"] = self.render_review(proposal, changeset, rollback)
        written: list[Path] = []
        sums: list[str] = []
        for rel in sorted(files):
            target = (out_dir / rel).resolve()
            if not target.is_relative_to(out_dir):
                raise AdapterError(f"artifact path escapes the output directory: {rel}")
            target.parent.mkdir(parents=True, exist_ok=True)
            data = files[rel].encode("utf-8")
            target.write_bytes(data)
            written.append(target)
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
        sums_path = out_dir / "SHA256SUMS"
        sums_path.write_text("\n".join(sums) + "\n", encoding="utf-8")
        written.append(sums_path)
        self._audit("write_package", proposal.proposal_id, {"files": len(written), "out_dir": str(out_dir)})
        return sorted(written)

    def render_review(
        self, proposal: Proposal, changeset: ChangeSet | None = None, rollback: RollbackPlan | None = None
    ) -> str:
        lines = [
            f"# REVIEW REQUIRED: {proposal.title} package",
            "",
            "**Nothing has been applied.** HAIDR-TIX generated these files for a human to review and deploy",
            "through change control. Never deploy unreviewed intelligence into a blocking policy.",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| Platform | `{proposal.platform}` |",
            f"| Mode | {proposal.mode} |",
            f"| Adapter status | {proposal.adapter_status} |",
            f"| Proposal id | `{proposal.proposal_id}` |",
            f"| Generated | {isoformat_z(proposal.generated_at)} |",
            f"| HAIDR-TIX version | {proposal.haidr_tix_version} |",
            f"| Entries proposed | {len(proposal.entries)} |",
            f"| Records excluded | {len(proposal.excluded)} |",
            "",
        ]
        if proposal.warnings:
            lines += ["## Warnings", "", *[f"- {w}" for w in proposal.warnings], ""]
        lines += ["## Proposed entries", ""]
        if proposal.entries:
            lines += [
                "| Target | Value | Type | Confidence | Expires | Rationale |",
                "|---|---|---|---|---|---|",
            ]
            for e in proposal.entries[:REVIEW_TABLE_MAX_ROWS]:
                lines.append(
                    f"| {e.target} | `{_md(e.platform_value)}` | {e.observable_type.value} | {e.confidence} "
                    "| "
                    f"{isoformat_z(e.expires_at)} | {_md(e.rationale)} |"
                )
            if len(proposal.entries) > REVIEW_TABLE_MAX_ROWS:
                lines.append(
                    f"\n{len(proposal.entries) - REVIEW_TABLE_MAX_ROWS} more entries in proposal.json."
                )
        else:
            lines.append("No entries are eligible for this platform.")
        lines += ["", "## Excluded records (by reason)", ""]
        reasons = Counter(e.reason for e in proposal.excluded)
        lines += [f"- {n} x {_md(reason)}" for reason, n in sorted(reasons.items())] or ["- none"]
        lines += ["", "## Expiry", ""]
        lines += [
            "Each entry carries an expiry (`expires_at` in proposal.json). Most platforms have no native",
            "expiry for these objects: re-run `haidr-tix adapters diff` at least daily and apply the",
            "`expired_removals` it reports. Expired, revoked and rejected indicators are never proposed.",
            "",
        ]
        if proposal.limits:
            lines += ["## Platform limits applied", ""]
            lines += [f"- {k}: {v}" for k, v in sorted(proposal.limits.items())]
            lines.append("")
        if changeset is not None:
            t = changeset.totals()
            lines += [
                "## Change against current state",
                "",
                f"- add: {t['add']}, remove: {t['remove']}, expired removals: {t['expired_removals']}, "
                f"unchanged: {t['unchanged']}, retained (unmanaged): {t['retained_unmanaged']}",
                "",
            ]
        lines += [
            "## How to deploy (manual)",
            "",
            *[f"{i}. {s}" for i, s in enumerate(proposal.deployment_steps, 1)],
        ]
        lines += ["", "## Rollback", "", *[f"{i}. {s}" for i, s in enumerate(proposal.rollback_steps, 1)]]
        if rollback is not None:
            lines.append(
                "\nA snapshot of the current state and the inverse change set are in `rollback.json`."
            )
        if proposal.attributions:
            lines += ["", "## Attribution", "", *[f"- {a}" for a in proposal.attributions]]
        lines += ["", "## Artifacts", "", *[f"- `{a.path}`: {a.description}" for a in proposal.artifacts]]
        lines += ["", "Integrity: see `SHA256SUMS` in this directory.", ""]
        return "\n".join(lines)

    # -------------------------------------------------------------- write
    def apply(self, proposal: Proposal, *, approval_token: str | None = None) -> None:
        """Live writes are disabled by default and not implemented in this release."""
        if not self.config.write_enabled:
            raise WriteDisabledError(
                f"{self.name}: write mode is disabled. Deploy the reviewed package manually (see REVIEW.md)."
            )
        if not approval_token:
            raise WriteDisabledError(f"{self.name}: live writes require an explicit approval token.")
        raise WriteDisabledError(
            f"{self.name}: live writes are not implemented in this release. Any future write path must use "
            "scoped credentials, protected-resource exclusions, expiry and a rollback plan."
        )

    # -------------------------------------------------------------- audit
    def _audit(self, action: str, entity_id: str, details: dict[str, Any]) -> None:
        if self.session is None:
            return
        from haidr_tix.governance import audit

        audit.append(
            self.session,
            actor=self.actor,
            action=f"adapter.{self.name}.{action}",
            entity_type="adapter_proposal",
            entity_id=entity_id,
            details=details,
        )


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


# ---------------------------------------------------------------- registry
_REGISTRY: dict[str, type[PlatformAdapter]] = {}
BUILTIN_ADAPTERS = (
    "aws_waf",
    "azure_firewall",
    "azure_waf",
    "cloud_armor",
    "defender_xdr",
    "elastic",
    "generic",
    "misp",
    "opencti",
    "splunk",
    "suricata",
    "wazuh",
)


def register(cls: type[PlatformAdapter]) -> type[PlatformAdapter]:
    """Class decorator registering an adapter under ``cls.name``."""
    if cls.name in _REGISTRY and _REGISTRY[cls.name] is not cls:
        raise AdapterError(f"adapter name {cls.name!r} is already registered")
    _REGISTRY[cls.name] = cls
    return cls


def available_adapters() -> dict[str, type[PlatformAdapter]]:
    for name in BUILTIN_ADAPTERS:
        importlib.import_module(f"haidr_tix.adapters.{name}")
    return dict(sorted(_REGISTRY.items()))


def get_adapter(name: str) -> type[PlatformAdapter]:
    adapters = available_adapters()
    try:
        return adapters[name.replace("-", "_")]
    except KeyError:
        raise AdapterError(f"unknown platform {name!r}; available: {', '.join(adapters)}") from None


def load_records(data: Any) -> list[ExportRecord]:
    """Parse a generic JSON export: a list of records or ``{"records"|"indicators": [...]}``."""
    if isinstance(data, Mapping):
        for key in ("records", "indicators", "objects"):
            if key in data:
                data = data[key]
                break
    if not isinstance(data, list):
        raise AdapterError("input must be a JSON list of export records or {'records': [...]}")
    out: list[ExportRecord] = []
    for i, item in enumerate(data):
        try:
            out.append(ExportRecord.model_validate(item))
        except ValidationError as exc:
            raise AdapterError(f"record {i} is not a valid export record: {exc}") from exc
    return out


def build_platform_packages(
    records: Sequence[ExportRecord],
    out_dir: Path,
    *,
    collection: str,
    platforms: Sequence[str] | None = None,
    now: datetime | None = None,
) -> list[str]:
    """Write a review package per adapter under ``out_dir/<adapter>``; return file paths relative to
    ``out_dir`` (POSIX, sorted).

    Hook used by release exports (``publish export --platforms`` passes
    ``<release>/platforms/<collection>``). Uses default adapter configuration, stays in dry-run and
    applies nothing. An adapter that cannot build writes ``<adapter>/BUILD_FAILED.txt`` with the
    reason, so one platform never blocks a release.
    """
    root = Path(out_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name in platforms or BUILTIN_ADAPTERS:
        cls = get_adapter(name)
        target = root / cls.name
        try:
            adapter = cls(now=now)
            proposal = adapter.transform(records)
            proposal.warnings.append(
                f"Built from collection {collection!r} with default adapter configuration."
            )
            paths = adapter.write_package(proposal, target)
        except AdapterError as exc:
            target.mkdir(parents=True, exist_ok=True)
            failed = target / "BUILD_FAILED.txt"
            failed.write_text(
                f"{cls.title} package was not built for {collection!r}: {exc}\n", encoding="utf-8"
            )
            paths = [failed]
        written += [p.relative_to(root).as_posix() for p in paths]
    return sorted(written)
