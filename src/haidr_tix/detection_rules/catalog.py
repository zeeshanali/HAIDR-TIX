"""Detection-rule catalog: an index of every rule with hashes and validation state.

The catalog is what the dashboard and API show ("available rules, versions,
validation status, supported platforms"). It can be written as JSON and synced to
the ``detection_rules`` table.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.detection_rules.loader import LoadedRule
from haidr_tix.registry.models import DetectionRuleRecord


def validation_status(rule: LoadedRule) -> str:
    if any(f.level == "error" for f in rule.findings):
        return "invalid"
    if rule.findings:
        return "warnings"
    return "valid"


def entry(rule: LoadedRule, root: Path | None = None) -> dict[str, Any]:
    m = rule.meta
    path = (
        rule.path.relative_to(root).as_posix() if root and rule.path.is_relative_to(root) else str(rule.path)
    )
    return {
        "rule_id": m.rule_id,
        "version": m.version,
        "title": m.title,
        "platform": m.platform,
        "format": m.format,
        "source": m.source,
        "source_ref": m.source_ref,
        "sha256": rule.sha256,
        "frameworks": m.frameworks,
        "behavior": m.behavior,
        "required_telemetry": m.required_telemetry,
        "severity": m.severity.value,
        "confidence": m.confidence,
        "attack_techniques": m.attack_techniques,
        "false_positives": m.false_positives,
        "license": m.license,
        "last_update": m.last_update.isoformat(),
        "status": m.status,
        "validation_method": m.validation.method,
        "validation_status": validation_status(rule),
        "findings": [str(f) for f in rule.findings],
        "test_results": [t.model_dump(mode="json") for t in m.test_results],
        "path": path,
    }


def build_catalog(rules: Iterable[LoadedRule], root: Path | None = None) -> list[dict[str, Any]]:
    return sorted((entry(r, root) for r in rules), key=lambda e: (e["platform"], e["rule_id"]))


def write_catalog(entries: list[dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "rules": entries}, indent=2) + "\n", encoding="utf-8")


def sync_to_db(session: Session, entries: list[dict[str, Any]]) -> tuple[int, int]:
    """Upsert catalog entries into ``detection_rules``. Returns ``(created, updated)``."""
    created = updated = 0
    now = datetime.now(UTC)
    for e in entries:
        rec = session.execute(
            select(DetectionRuleRecord).where(
                DetectionRuleRecord.rule_id == e["rule_id"],
                DetectionRuleRecord.version == e["version"],
                DetectionRuleRecord.platform == e["platform"],
            )
        ).scalar_one_or_none()
        if rec is None:
            rec = DetectionRuleRecord(rule_id=e["rule_id"], version=e["version"], platform=e["platform"])
            session.add(rec)
            created += 1
        elif rec.sha256 != e["sha256"] or rec.validation_status != e["validation_status"]:
            updated += 1
        else:
            continue
        rec.rule_format = e["format"]
        rec.title = e["title"]
        rec.source = e["source"]
        rec.source_ref = e["source_ref"]
        rec.sha256 = e["sha256"]
        rec.frameworks = e["frameworks"]
        rec.severity = e["severity"]
        rec.confidence = e["confidence"]
        rec.attack_techniques = e["attack_techniques"]
        rec.required_telemetry = e["required_telemetry"]
        rec.status = e["status"]
        rec.validation_status = e["validation_status"]
        rec.test_results = {"results": e["test_results"], "findings": e["findings"]}
        rec.license = e["license"]
        rec.path = e["path"]
        rec.last_update = now
        rec.meta = {"behavior": e["behavior"], "false_positives": e["false_positives"]}
    session.flush()
    return created, updated
