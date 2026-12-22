"""ARM templates for Microsoft Sentinel scheduled analytics rules.

Output follows the structure Sentinel exports and Sentinel Repositories deploys
(``Microsoft.OperationalInsights/workspaces/providers/alertRules``, kind
``Scheduled``). Rules are generated **disabled** (``enabled: false``): enabling a
rule is a reviewed, per-workspace decision after staging validation.

The ``apiVersion`` default follows the versions Microsoft Learn recommended for
Sentinel Repositories at the time of writing (2025-09-01). Confirm it against
your tenant before production use (ROADMAP OI-9).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from haidr_tix.detection_rules.loader import LoadedRule
from haidr_tix.detection_rules.validators.kql import arm_trigger_operator

DEFAULT_API_VERSION = "2025-09-01"
SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"


def _techniques(ids: list[str]) -> tuple[list[str], list[str]]:
    parents = sorted({t.split(".")[0] for t in ids})
    subs = sorted({t for t in ids if "." in t})
    return parents, subs


def build_arm_template(rule: LoadedRule, *, api_version: str = DEFAULT_API_VERSION) -> dict[str, Any]:
    if rule.sentinel is None:
        raise ValueError(f"{rule.meta.rule_id} is not a Sentinel analytics rule")
    if not rule.ok:
        raise ValueError(f"{rule.meta.rule_id} has validation errors; refusing to build")
    s = rule.sentinel
    guid = str(s["id"])
    techniques, sub_techniques = _techniques(list(s.get("relevantTechniques") or []))
    description = str(s["description"]).strip()
    properties: dict[str, Any] = {
        "displayName": s["name"],
        "description": description,
        "severity": s["severity"],
        "enabled": False,
        "query": str(s["query"]).strip(),
        "queryFrequency": s["queryFrequency"],
        "queryPeriod": s["queryPeriod"],
        "triggerOperator": arm_trigger_operator(s["triggerOperator"]),
        "triggerThreshold": s["triggerThreshold"],
        "suppressionDuration": s.get("suppressionDuration", "PT5H"),
        "suppressionEnabled": bool(s.get("suppressionEnabled", False)),
        "tactics": list(s["tactics"]),
        "techniques": techniques,
        "subTechniques": sub_techniques,
        "entityMappings": s["entityMappings"],
        "incidentConfiguration": s.get(
            "incidentConfiguration",
            {
                "createIncident": True,
                "groupingConfiguration": {
                    "enabled": True,
                    "reopenClosedIncident": False,
                    "lookbackDuration": "PT5H",
                    "matchingMethod": "AllEntities",
                    "groupByEntities": [],
                    "groupByAlertDetails": [],
                    "groupByCustomDetails": [],
                },
            },
        ),
        "eventGroupingSettings": {"aggregationKind": s.get("eventGroupingAggregation", "SingleAlert")},
        "templateVersion": str(s["version"]),
    }
    if s.get("customDetails"):
        properties["customDetails"] = s["customDetails"]
    if s.get("alertDetailsOverride"):
        properties["alertDetailsOverride"] = s["alertDetailsOverride"]
    return {
        "$schema": SCHEMA,
        "contentVersion": "1.0.0.0",
        "metadata": {
            "haidrTix": {
                "ruleId": rule.meta.rule_id,
                "version": rule.meta.version,
                "status": rule.meta.status,
                "validation": rule.meta.validation.notes,
                "sourceSha256": rule.sha256,
                "generatedBy": "haidr-tix detections build",
            }
        },
        "parameters": {"workspace": {"type": "String"}},
        "resources": [
            {
                "id": "[concat(resourceId('Microsoft.OperationalInsights/workspaces/providers', "
                f"parameters('workspace'), 'Microsoft.SecurityInsights'),'/alertRules/{guid}')]",
                "name": f"[concat(parameters('workspace'),'/Microsoft.SecurityInsights/{guid}')]",
                "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                "kind": "Scheduled",
                "apiVersion": api_version,
                "properties": properties,
            }
        ],
    }


def render(template: dict[str, Any]) -> str:
    """Deterministic JSON text (stable across runs and platforms)."""
    return json.dumps(template, indent=2, ensure_ascii=False) + "\n"


def build_all(
    rules: list[LoadedRule], out_dir: Path, *, api_version: str = DEFAULT_API_VERSION, write: bool = True
) -> dict[Path, str]:
    """Render ARM templates for every Sentinel rule; optionally write them to ``out_dir``."""
    rendered: dict[Path, str] = {}
    for rule in sorted((r for r in rules if r.sentinel is not None), key=lambda r: r.meta.rule_id):
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", rule.meta.rule_id)  # portable file names
        path = out_dir / "AnalyticsRules" / f"{safe_name}.json"
        rendered[path] = render(build_arm_template(rule, api_version=api_version))
    if write:
        for path, text in rendered.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    return rendered
