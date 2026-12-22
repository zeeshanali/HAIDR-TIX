"""Wazuh CDB lists and custom rules (review-only, detection).

Generates CDB lists (``etc/lists/haidr-tix-*``), a custom rule file that looks up
decoded fields in those lists, and an ``ossec.conf`` snippet. The rules only raise
alerts: this package never enables active response.

:func:`simulate` checks the package against synthetic events using the same field
names and list semantics as the generated rules (exact ``match_key``, per-address
``address_match_key``). It verifies the rule-to-list wiring without a Wazuh
manager. It does not replace ``wazuh-logtest`` on a staging manager.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, ClassVar
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

from pydantic import BaseModel, Field

from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterError,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    Proposal,
    register,
)
from haidr_tix.domain import ExportRecord, ObservableType

LIST_DIR = "etc/lists"
RULES_FILE = "etc/rules/haidr_tix_rules.xml"
LIST_IP, LIST_DOMAIN, LIST_HASH = "haidr-tix-ip", "haidr-tix-domain", "haidr-tix-hash"
RULE_ID_MIN, RULE_ID_MAX = 100000, 120000
_IP_TYPES = (ObservableType.IPV4, ObservableType.IPV6)
_HASH_TYPES = (ObservableType.FILE_MD5, ObservableType.FILE_SHA1, ObservableType.FILE_SHA256)


class WazuhConfig(AdapterConfig):
    rule_id_start: int = Field(default=100500, ge=RULE_ID_MIN, le=RULE_ID_MAX - 10)
    rule_level: int = Field(default=10, ge=3, le=15)
    hash_rule_level: int = Field(default=12, ge=3, le=15)
    max_cidr_expand: int = Field(
        default=256, ge=1, le=4096, description="CIDR ranges are expanded into one CDB key per address"
    )


class WazuhRule(BaseModel):
    id: int
    level: int
    if_group: str
    field: str
    lookup: str
    list_name: str
    description: str


@register
class WazuhAdapter(PlatformAdapter):
    name: ClassVar[str] = "wazuh"
    title: ClassVar[str] = "Wazuh"
    mode: ClassVar[AdapterMode] = "detection"
    supported_types = frozenset({*_IP_TYPES, ObservableType.DOMAIN, *_HASH_TYPES})
    docs_path: ClassVar[str] = "docs/integrations/wazuh.md"
    config_model = WazuhConfig
    config: WazuhConfig

    def format_value(self, record: ExportRecord) -> str:
        if record.observable_type in _IP_TYPES:
            return record.value
        return record.value.lower()

    def target_for(self, record: ExportRecord) -> str:
        if record.observable_type in _IP_TYPES:
            return LIST_IP
        if record.observable_type is ObservableType.DOMAIN:
            return LIST_DOMAIN
        return LIST_HASH

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        if record.observable_type in _IP_TYPES and "/" in record.value:
            size = ipaddress.ip_network(record.value, strict=False).num_addresses
            if size > self.config.max_cidr_expand:
                return f"range has {size} addresses (max_cidr_expand={self.config.max_cidr_expand})"
        return None

    def rules(self) -> list[WazuhRule]:
        s, lvl, hlvl = self.config.rule_id_start, self.config.rule_level, self.config.hash_rule_level
        spec = [
            ("web", "srcip", "address_match_key", LIST_IP, lvl, "web request from a listed IP ($(srcip))"),
            (
                "firewall",
                "srcip",
                "address_match_key",
                LIST_IP,
                lvl,
                "firewall event from a listed IP ($(srcip))",
            ),
            ("firewall", "dstip", "address_match_key", LIST_IP, lvl, "connection to a listed IP ($(dstip))"),
            ("syscheck", "sha256_after", "match_key", LIST_HASH, hlvl, "file with a listed SHA-256"),
            ("syscheck", "sha1_after", "match_key", LIST_HASH, hlvl, "file with a listed SHA-1"),
            ("syscheck", "md5_after", "match_key", LIST_HASH, hlvl, "file with a listed MD5"),
            (
                "sysmon_event_22",
                "win.eventdata.queryName",
                "match_key",
                LIST_DOMAIN,
                lvl,
                "DNS query for a listed domain",
            ),
        ]
        return [
            WazuhRule(id=s + i, level=level, if_group=g, field=f, lookup=lk, list_name=ln, description=d)
            for i, (g, f, lk, ln, level, d) in enumerate(spec)
        ]

    # --------------------------------------------------------------- build
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        entries = []
        keys: dict[str, dict[str, str]] = {LIST_IP: {}, LIST_DOMAIN: {}, LIST_HASH: {}}
        for r in selected:
            entry = self.make_entry(r)
            entries.append(entry)
            value = f"haidr-tix_{r.tier.value}_{r.confidence}"
            if r.observable_type in _IP_TYPES:
                for addr in ipaddress.ip_network(r.value, strict=False):
                    keys[LIST_IP][str(addr)] = value
            else:
                keys[entry.target][entry.platform_value] = value
        rules = self.rules()
        artifacts = [
            Artifact(
                path=f"{LIST_DIR}/{name}",
                content=render_cdb(mapping),
                description=f"CDB list, {len(mapping)} keys",
            )
            for name, mapping in keys.items()
        ]
        artifacts.append(
            Artifact(
                path=RULES_FILE,
                content=render_rules_xml(rules),
                description="Custom rules (alert only, no active response)",
                media_type="application/xml",
            )
        )
        artifacts.append(
            Artifact(
                path="ossec.conf.snippet.xml",
                content=self._ossec_snippet(),
                description="<list> entries for the manager's <ruleset> section",
                media_type="application/xml",
            )
        )
        warnings = [
            "CDB match_key lookups are exact and case-sensitive: keys are lowercase, so DNS queries logged "
            "in "
            "another case will not match. Verify with wazuh-logtest.",
        ]
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            warnings=warnings,
            limits={
                "rule_ids": f"{rules[0].id}-{rules[-1].id}",
                "cdb_keys": {name: len(m) for name, m in keys.items()},
            },
        )

    def _ossec_snippet(self) -> str:
        lines = [
            "<!-- Add these <list> lines inside <ossec_config><ruleset> on the Wazuh manager.",
            "     haidr_tix_rules.xml in etc/rules is loaded by the default <rule_dir>etc/rules</rule_dir>;",
            "     do not add a separate <rule_include> for it (duplicate rule ids). -->",
            "<ruleset>",
        ]
        lines += [f"  <list>{LIST_DIR}/{name}</list>" for name in (LIST_IP, LIST_DOMAIN, LIST_HASH)]
        lines.append("</ruleset>")
        return "\n".join(lines) + "\n"

    def deployment_steps(self) -> list[str]:
        first, last = self.config.rule_id_start, self.config.rule_id_start + len(self.rules()) - 1
        return [
            "Copy etc/lists/haidr-tix-* to /var/ossec/etc/lists/ and etc/rules/haidr_tix_rules.xml to "
            "/var/ossec/etc/rules/ on the manager (owner wazuh:wazuh, mode 660).",
            "Add the <list> lines from ossec.conf.snippet.xml to the manager's <ruleset> section.",
            f"Check that rule ids {first}-{last} do not collide with existing custom rules.",
            "Test with /var/ossec/bin/wazuh-logtest using sample events, then restart wazuh-manager.",
            "Route alerts in group haidr_tix_match to your SIEM or notifications. Do not attach active "
            "response to these rules without a separate review.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Remove etc/rules/haidr_tix_rules.xml and the <list> lines from ossec.conf, then restart the "
            "manager.",
            "To restore a previous list instead, rebuild it from the snapshot in rollback.json and restart.",
        ]


# ------------------------------------------------------------- rendering
def render_rules_xml(rules: Sequence[WazuhRule]) -> str:
    lines = [
        "<!-- HAIDR-TIX (https://tix.haidr.net) custom rules: REVIEW BEFORE DEPLOYING. Alert only; no "
        "active response. -->",
        '<group name="haidr_tix,threat_intel,">',
    ]
    for rule in rules:
        lines += [
            f'  <rule id="{rule.id}" level="{rule.level}">',
            f"    <if_group>{escape(rule.if_group)}</if_group>",
            f"    <list field={quoteattr(rule.field)} lookup={quoteattr(rule.lookup)}>"
            f"{LIST_DIR}/{rule.list_name}</list>",
            f"    <description>HAIDR-TIX: {escape(rule.description)}</description>",
            "    <group>haidr_tix_match,</group>",
            "  </rule>",
        ]
    lines.append("</group>")
    return "\n".join(lines) + "\n"


def _cdb_key(key: str) -> str:
    return f'"{key}"' if ":" in key else key


def render_cdb(mapping: Mapping[str, str]) -> str:
    """Render a CDB list. Keys containing ':' (IPv6) are double-quoted, as Wazuh requires."""
    for k, v in mapping.items():
        if any(c in k + v for c in '\n\r"') or ":" in v:
            raise AdapterError(f"wazuh: CDB key or value contains an unsupported character: {k!r}")
    return "".join(f"{_cdb_key(k)}:{v}\n" for k, v in sorted(mapping.items()))


def parse_cdb(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if line.startswith('"'):
            end = line.find('"', 1)
            if end < 0:
                raise AdapterError(f"wazuh: unterminated quoted key on CDB line {n}")
            key, rest = line[1:end], line[end + 1 :]
            value = rest[1:] if rest.startswith(":") else ""
        else:
            key, _, value = line.partition(":")
        out[key] = value
    return out


# -------------------------------------------------------------- simulation
_COMBINED_LOG = re.compile(
    r'^(?P<srcip>[0-9A-Fa-f:.]+) \S+ \S+ \[[^\]]+\] "(?P<request>[^"]*)" (?P<status>\d{3})\b'
)


def parse_access_log(line: str) -> dict[str, Any] | None:
    """Decode a combined-format access log line into a synthetic event (groups + fields)."""
    m = _COMBINED_LOG.match(line)
    if not m:
        return None
    return {
        "groups": ["web", "accesslog"],
        "fields": {"srcip": m.group("srcip"), "status": m.group("status")},
    }


def _address_match(value: str, keys: Iterable[str]) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    for key in keys:
        try:
            if ipaddress.ip_address(key) == ip:
                return True
        except ValueError:
            continue
    return False


def simulate(proposal: Proposal, events: Iterable[Mapping[str, Any]]) -> list[tuple[int, int]]:
    """Return ``(event index, rule id)`` pairs the generated package would alert on."""
    if proposal.platform != WazuhAdapter.name:
        raise AdapterError("simulate expects a wazuh proposal")
    files = {a.path: a.content for a in proposal.artifacts}
    if RULES_FILE not in files:
        raise AdapterError("wazuh: proposal has no rules file")
    try:
        root = ET.fromstring(files[RULES_FILE])  # noqa: S314 - XML generated by render_rules_xml
    except ET.ParseError as exc:
        raise AdapterError(f"wazuh: rules XML is malformed: {exc}") from exc
    lists = {p.rsplit("/", 1)[-1]: parse_cdb(t) for p, t in files.items() if p.startswith(LIST_DIR + "/")}
    hits: list[tuple[int, int]] = []
    for idx, event in enumerate(events):
        groups = set(event.get("groups", []))
        fields = event.get("fields", {})
        for rule in root.iter("rule"):
            lst = rule.find("list")
            if rule.findtext("if_group") not in groups or lst is None or not lst.text:
                continue
            value = fields.get(lst.get("field", ""))
            if value is None:
                continue
            keys = lists.get(lst.text.rsplit("/", 1)[-1], {})
            if lst.get("lookup") == "address_match_key":
                matched = _address_match(str(value), keys)
            else:
                matched = str(value) in keys
            if matched:
                hits.append((idx, int(rule.get("id", "0"))))
    return hits
