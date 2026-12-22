"""Load and validate the ``detections/`` tree.

Layout::

    detections/
      sentinel/*.yaml          Sentinel analytics rules; HAIDR metadata under the ``haidr`` key
      defender_xdr/*.kql       hunting queries      + <file>.meta.yaml
      sigma/*.yml              Sigma rules          + <file>.meta.yaml
      suricata/*.rules         Suricata rules       + <file>.meta.yaml (selector: {sid: N})
      zeek/*.zeek|*.dat        Zeek scripts / intel + <file>.meta.yaml
      yara/*.yar               YARA rules           + <file>.meta.yaml (selector: {name: X})
      azure_waf/*.json         WAF custom rules     + <file>.meta.yaml (selector: {name: X})
      wazuh/*.xml              Wazuh rules          + <file>.meta.yaml (selector: {id: N})
      upstream/<source>/...    imported upstream rules (same conventions)

Every content file needs metadata; files without it are reported, never ignored.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from haidr_tix.detection_rules.schema import RuleMetadata, SidecarFile
from haidr_tix.detection_rules.validators import azure_waf, kql, sigma, suricata, wazuh, yara, zeek
from haidr_tix.detection_rules.validators.base import Finding, Findings

CONTENT_SUFFIXES = {".yaml", ".yml", ".kql", ".rules", ".zeek", ".dat", ".yar", ".yara", ".json", ".xml"}
#: Non-rule files: documentation, the upstream allow-list, generated catalog and provenance records.
IGNORED_NAMES = {"README.md", "upstreams.yaml", "catalog.json", "PROVENANCE.json", "REFERENCE.json"}
META_SUFFIX = ".meta.yaml"


@dataclass
class LoadedRule:
    meta: RuleMetadata
    path: Path
    content: str
    sentinel: dict[str, Any] | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.meta.platform}:{self.meta.rule_id}"

    @property
    def rule_text(self) -> str:
        """The text of this specific rule (a single sid/rule within multi-rule files)."""
        sel = self.meta.selector
        if self.meta.format == "suricata" and "sid" in sel:
            rules, _ = suricata.parse_rules(self.content)
            for r in rules:
                if r.sid == int(sel["sid"]):
                    return r.raw
        if self.meta.format == "yara" and "name" in sel:
            block = yara.rule_block(self.content, str(sel["name"]))
            if block is not None:
                return block
        if self.meta.format == "wazuh_xml" and "id" in sel:
            m = re.search(rf'<rule\s+id="{int(sel["id"])}".*?</rule>', self.content, re.S)
            if m:
                return m.group(0)
        if self.meta.format == "azure_waf_json" and "name" in sel:
            doc = json.loads(self.content)
            for r in doc.get("customRules", []):
                if r.get("name") == sel["name"]:
                    return json.dumps(r, sort_keys=True, indent=2)
        return self.content

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.rule_text.encode()).hexdigest()

    @property
    def ok(self) -> bool:
        return not any(f.level == "error" for f in self.findings)


def _load_sentinel(path: Path, out: Findings) -> list[LoadedRule]:
    text = path.read_text(encoding="utf-8")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        out.error("yaml", str(exc), str(path))
        return []
    if not isinstance(doc, dict) or "haidr" not in doc:
        out.error("metadata-missing", "Sentinel rule needs a 'haidr' metadata block", str(path))
        return []
    try:
        meta = RuleMetadata.model_validate(doc["haidr"])
    except ValidationError as exc:
        out.error("metadata-invalid", str(exc), str(path))
        return []
    rule = {k: v for k, v in doc.items() if k != "haidr"}
    return [LoadedRule(meta=meta, path=path, content=text, sentinel=rule)]


def _load_sidecar(path: Path, out: Findings) -> list[LoadedRule]:
    meta_path = path.with_name(path.name + META_SUFFIX)
    if not meta_path.exists():
        out.error("metadata-missing", f"missing sidecar metadata {meta_path.name}", str(path))
        return []
    try:
        sidecar = SidecarFile.model_validate(yaml.safe_load(meta_path.read_text(encoding="utf-8")))
    except (yaml.YAMLError, ValidationError) as exc:
        out.error("metadata-invalid", str(exc), str(meta_path))
        return []
    text = path.read_text(encoding="utf-8")
    return [LoadedRule(meta=m, path=path, content=text) for m in sidecar.rules]


def discover(root: Path) -> tuple[list[LoadedRule], Findings]:
    out = Findings()
    loaded: list[LoadedRule] = []
    if not root.is_dir():
        out.error("detections-root", f"{root} is not a directory")
        return loaded, out
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        if path.name in IGNORED_NAMES or path.name.endswith(META_SUFFIX) or path.suffix == ".md":
            continue
        if path.suffix not in CONTENT_SUFFIXES:
            continue
        rel = path.relative_to(root)
        if rel.parts[0] == "sentinel" or (
            len(rel.parts) > 2 and rel.parts[0] == "upstream" and rel.parts[2] == "sentinel"
        ):
            loaded.extend(_load_sentinel(path, out))
        else:
            loaded.extend(_load_sidecar(path, out))
    return loaded, out


def _file_findings(rule: LoadedRule, cache: dict[tuple[Path, str], Findings]) -> Findings:
    key = (rule.path, rule.meta.format)
    if key in cache:
        return cache[key]
    upstream = rule.meta.source != "HAIDR-TIX"
    fmt, text, loc = rule.meta.format, rule.content, str(rule.path)
    if fmt == "kql" and rule.sentinel is not None:
        res = kql.lint_sentinel_rule(rule.sentinel, location=loc)
    elif fmt == "kql":
        res = kql.lint_query(text, platform=rule.meta.platform, location=loc)
    elif fmt == "sigma":
        res = sigma.validate(text, location=loc)
    elif fmt == "suricata":
        res = suricata.validate(text, sid_range=None if upstream else suricata.LOCAL_SID_RANGE, location=loc)
    elif fmt == "zeek":
        res = zeek.validate_script(text, location=loc)
    elif fmt == "zeek_intel":
        res = zeek.validate_intel(text, location=loc)
    elif fmt == "yara":
        res = yara.validate(text, location=loc)
    elif fmt == "azure_waf_json":
        res = azure_waf.validate(text, location=loc)
    elif fmt == "wazuh_xml":
        res = wazuh.validate(
            text, rule_range=(0, 999_999) if upstream else wazuh.LOCAL_RULE_RANGE, location=loc
        )
    else:  # pragma: no cover - schema restricts formats
        res = Findings()
        res.error("format", f"no validator for {fmt}", loc)
    cache[key] = res
    return res


def _selector_findings(rule: LoadedRule) -> Findings:
    out = Findings()
    sel, fmt, loc = rule.meta.selector, rule.meta.format, f"{rule.path}#{rule.meta.rule_id}"
    multi = {"suricata": "sid", "yara": "name", "wazuh_xml": "id", "azure_waf_json": "name"}
    if fmt in multi and multi[fmt] not in sel:
        out.error("selector-missing", f"{fmt} metadata needs selector.{multi[fmt]}", loc)
    elif fmt in multi and rule.rule_text == rule.content:
        out.error("selector-not-found", f"selector {sel} not found in {rule.path.name}", loc)
    if rule.meta.sha256 and rule.meta.sha256 != rule.sha256:
        out.error("sha256-mismatch", "content does not match pinned sha256", loc)
    if rule.sentinel is not None:
        if rule.sentinel.get("name") != rule.meta.title:
            out.error("sentinel-title", "haidr.title must equal the rule name", loc)
        if str(rule.sentinel.get("version")) != rule.meta.version:
            out.error("sentinel-version", "haidr.version must equal the rule version", loc)
        techniques = set(rule.sentinel.get("relevantTechniques") or [])
        if techniques and not techniques <= set(rule.meta.attack_techniques):
            out.error(
                "sentinel-techniques", "relevantTechniques must be listed in haidr.attack_techniques", loc
            )
        try:
            tables, lets = kql.table_references(kql.strip_kql(str(rule.sentinel.get("query", ""))))
            missing = sorted((tables - lets) - set(rule.meta.required_telemetry))
            if missing:
                out.error(
                    "telemetry-undeclared", f"tables used but not in required_telemetry: {missing}", loc
                )
        except kql.KqlSyntaxError:
            pass  # reported by the linter
    if (
        rule.meta.platform in ("sentinel", "defender_xdr")
        and rule.meta.status != "experimental"
        and rule.meta.validation.method not in ("staging-workspace", "production")
    ):
        out.error("kql-status", "KQL rules stay experimental until validated on real telemetry", loc)
    return out


def validate_all(rules: list[LoadedRule]) -> Findings:
    """Validate every loaded rule; per-rule findings are stored on ``rule.findings``."""
    total = Findings()
    cache: dict[tuple[Path, str], Findings] = {}
    seen: dict[str, Path] = {}
    for rule in rules:
        rule.findings = list(_file_findings(rule, cache).items) + list(_selector_findings(rule).items)
        if rule.meta.rule_id in seen:
            rule.findings.append(
                Finding(
                    "error",
                    "rule-id-duplicate",
                    f"rule_id also used in {seen[rule.meta.rule_id]}",
                    str(rule.path),
                )
            )
        seen.setdefault(rule.meta.rule_id, rule.path)
        if rule.sentinel is not None:
            sid = str(rule.sentinel.get("id"))
            if sid in seen:
                rule.findings.append(
                    Finding("error", "sentinel-id-duplicate", f"id {sid} reused", str(rule.path))
                )
            seen.setdefault(sid, rule.path)
        total.items.extend(rule.findings)
    return total


def load_and_validate(root: Path) -> tuple[list[LoadedRule], Findings]:
    rules, discovery = discover(root)
    result = validate_all(rules)
    result.items[:0] = discovery.items
    return rules, result
