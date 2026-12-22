"""Elastic package: ECS ``threat.indicator.*`` documents and indicator-match rules.

Produces NDJSON documents for a ``logs-ti_haidr_tix.indicator-*`` data stream, a
matching index template, and Kibana indicator-match rule templates that ship
**disabled**. Indicator documents carry ``haidr_tix.valid_until``. The rules only
read indicators that have not expired.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import uuid
from collections.abc import Sequence
from typing import Any, ClassVar

from pydantic import Field

from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    canonical_json,
    isoformat_z,
    register,
)
from haidr_tix.domain import ExportRecord, ObservableType
from haidr_tix.registry.identifiers import HAIDR_STIX_NAMESPACE

_IP = (ObservableType.IPV4, ObservableType.IPV6)
_HASH_FIELD = {
    ObservableType.FILE_MD5: "md5",
    ObservableType.FILE_SHA1: "sha1",
    ObservableType.FILE_SHA256: "sha256",
    ObservableType.FILE_SHA512: "sha512",
}
_ECS_TYPE = {
    ObservableType.IPV4: "ipv4-addr",
    ObservableType.IPV6: "ipv6-addr",
    ObservableType.DOMAIN: "domain-name",
    ObservableType.URL: "url",
}


class ElasticConfig(AdapterConfig):
    data_stream: str = Field(
        default="logs-ti_haidr_tix.indicator-default", pattern=r"^logs-[a-z0-9_.]+-[a-z0-9_]+$"
    )
    source_indices: list[str] = Field(default_factory=lambda: ["logs-*", "filebeat-*", "packetbeat-*"])
    max_cidr_expand: int = Field(default=256, ge=1, le=4096)
    rule_interval: str = Field(default="1h", pattern=r"^\d{1,4}[mh]$")


def ecs_confidence(score: int) -> str:
    if score >= 80:
        return "High"
    if score >= 50:
        return "Medium"
    return "Low"


@register
class ElasticAdapter(PlatformAdapter):
    name: ClassVar[str] = "elastic"
    title: ClassVar[str] = "Elastic Security"
    mode: ClassVar[AdapterMode] = "detection"
    supported_types = frozenset({*_IP, ObservableType.DOMAIN, ObservableType.URL, *_HASH_FIELD})
    docs_path: ClassVar[str] = "docs/integrations/elastic.md"
    config_model = ElasticConfig
    config: ElasticConfig

    def format_value(self, record: ExportRecord) -> str:
        if record.observable_type in _IP or record.observable_type is ObservableType.URL:
            return record.value
        return record.value.lower()

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        if record.observable_type in _IP and "/" in record.value:
            size = ipaddress.ip_network(record.value, strict=False).num_addresses
            if size > self.config.max_cidr_expand:
                return f"range has {size} addresses (max_cidr_expand={self.config.max_cidr_expand})"
        return None

    def documents(self, r: ExportRecord, expires: str) -> list[dict[str, Any]]:
        indicator: dict[str, Any] = {
            "type": _ECS_TYPE.get(r.observable_type, "file"),
            "confidence": ecs_confidence(r.confidence),
            "marking": {"tlp": r.tlp.value.upper()},
            "provider": "HAIDR-TIX",
            "description": r.description or r.name,
            "modified_at": isoformat_z(r.modified),
        }
        if r.first_seen:
            indicator["first_seen"] = isoformat_z(r.first_seen)
        if r.last_seen:
            indicator["last_seen"] = isoformat_z(r.last_seen)
        refs = [ev.url for ev in r.evidence if ev.url]
        if refs:
            indicator["reference"] = refs[0]
        base = {
            "@timestamp": isoformat_z(self.now),
            "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]},
            "threat": {"feed": {"name": "HAIDR-TIX"}},
            "tags": ["haidr-tix", *r.frameworks],
            "haidr_tix": {
                "stix_id": r.stix_id,
                "confidence_score": r.confidence,
                "tier": r.tier.value,
                "severity": r.severity.value if r.severity else None,
                "flags": list(r.flags),
                "frameworks": list(r.frameworks),
                "attack_techniques": list(r.attack_techniques),
                "valid_until": expires,
                "sources": list(r.sources),
            },
        }
        if r.observable_type in _IP:
            values = [str(a) for a in ipaddress.ip_network(r.value, strict=False)]
            return [_with(base, indicator, {"ip": v}) for v in values]
        if r.observable_type is ObservableType.DOMAIN:
            return [_with(base, indicator, {"url": {"domain": self.format_value(r)}})]
        if r.observable_type is ObservableType.URL:
            return [_with(base, indicator, {"url": {"full": r.value, "original": r.value}})]
        return [
            _with(base, indicator, {"file": {"hash": {_HASH_FIELD[r.observable_type]: self.format_value(r)}}})
        ]

    # --------------------------------------------------------------- build
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        entries = [self.make_entry(r) for r in selected]
        docs: list[dict[str, Any]] = []
        for r, e in zip(selected, entries, strict=True):
            docs += self.documents(r, isoformat_z(e.expires_at))
        plain = "".join(json.dumps(d, sort_keys=True, ensure_ascii=False) + "\n" for d in docs)
        action = json.dumps({"create": {"_index": self.config.data_stream}})
        bulk = "".join(f"{action}\n{json.dumps(d, sort_keys=True, ensure_ascii=False)}\n" for d in docs)
        artifacts = [
            Artifact(
                path="indicators.ndjson",
                content=plain,
                media_type="application/x-ndjson",
                description=f"{len(docs)} ECS threat.indicator documents",
            ),
            Artifact(
                path="indicators.bulk.ndjson",
                content=bulk,
                media_type="application/x-ndjson",
                description="Same documents with _bulk create actions",
            ),
            Artifact(
                path="index-template.json",
                content=canonical_json(self.index_template()),
                media_type="application/json",
                description="Composable index template for the data stream",
            ),
            Artifact(
                path="rules/indicator-match.ndjson",
                content=self.rules_ndjson(),
                media_type="application/x-ndjson",
                description="Kibana rule import file (rules disabled)",
            ),
        ]
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            warnings=[
                "Indicator-match rules ship with enabled=false. Enable them after checking that source "
                "indices map the ECS fields they match on."
            ],
            limits={"documents": len(docs)},
        )

    def index_template(self) -> dict[str, Any]:
        pattern = self.config.data_stream.rsplit("-", 1)[0] + "-*"
        kw = {"type": "keyword"}
        return {
            "index_patterns": [pattern],
            "data_stream": {},
            "priority": 250,
            "template": {
                "mappings": {
                    "dynamic": True,
                    "properties": {
                        "@timestamp": {"type": "date"},
                        "event": {"properties": {"kind": kw, "category": kw, "type": kw}},
                        "tags": kw,
                        "threat": {
                            "properties": {
                                "feed": {"properties": {"name": kw}},
                                "indicator": {
                                    "properties": {
                                        "type": kw,
                                        "ip": {"type": "ip"},
                                        "confidence": kw,
                                        "provider": kw,
                                        "description": {"type": "text"},
                                        "reference": kw,
                                        "first_seen": {"type": "date"},
                                        "last_seen": {"type": "date"},
                                        "modified_at": {"type": "date"},
                                        "marking": {"properties": {"tlp": kw}},
                                        "url": {"properties": {"domain": kw, "full": kw, "original": kw}},
                                        "file": {
                                            "properties": {
                                                "hash": {
                                                    "properties": dict.fromkeys(_HASH_FIELD.values(), kw)
                                                }
                                            }
                                        },
                                    }
                                },
                            }
                        },
                        "haidr_tix": {
                            "properties": {
                                "stix_id": kw,
                                "confidence_score": {"type": "integer"},
                                "tier": kw,
                                "severity": kw,
                                "flags": kw,
                                "frameworks": kw,
                                "attack_techniques": kw,
                                "valid_until": {"type": "date"},
                                "sources": kw,
                            }
                        },
                    },
                }
            },
            "_meta": {"managed_by": "haidr-tix", "description": "HAIDR-TIX indicator documents"},
        }

    def rules_ndjson(self) -> str:
        cfg = self.config
        threat_index = [cfg.data_stream.rsplit("-", 1)[0] + "-*"]
        specs = [
            (
                "IP",
                "source.ip:* or destination.ip:*",
                "threat.indicator.ip:*",
                [("source.ip", "threat.indicator.ip"), ("destination.ip", "threat.indicator.ip")],
            ),
            (
                "domain",
                "dns.question.name:* or url.domain:*",
                "threat.indicator.url.domain:*",
                [
                    ("dns.question.name", "threat.indicator.url.domain"),
                    ("url.domain", "threat.indicator.url.domain"),
                ],
            ),
            ("URL", "url.full:*", "threat.indicator.url.full:*", [("url.full", "threat.indicator.url.full")]),
            (
                "file hash",
                "file.hash.sha256:* or file.hash.sha1:* or file.hash.md5:*",
                "threat.indicator.file.hash.sha256:* or threat.indicator.file.hash.sha1:* or "
                "threat.indicator.file.hash.md5:*",
                [(f"file.hash.{h}", f"threat.indicator.file.hash.{h}") for h in ("sha256", "sha1", "md5")],
            ),
        ]
        lines = []
        for label, query, threat_query, mappings in specs:
            rule = {
                "rule_id": str(uuid.uuid5(HAIDR_STIX_NAMESPACE, f"elastic-rule:{label}")),
                "name": f"HAIDR-TIX indicator match ({label})",
                "description": f"Matches events against HAIDR-TIX {label} indicators that have not expired. "
                "Generated by HAIDR-TIX (https://tix.haidr.net); review before enabling.",
                "type": "threat_match",
                "enabled": False,
                "language": "kuery",
                "index": list(cfg.source_indices),
                "query": query,
                "threat_index": threat_index,
                "threat_query": f'({threat_query}) and haidr_tix.valid_until >= "now"',
                "threat_language": "kuery",
                "threat_indicator_path": "threat.indicator",
                "threat_mapping": [
                    {"entries": [{"field": f, "type": "mapping", "value": v}]} for f, v in mappings
                ],
                "interval": cfg.rule_interval,
                "from": f"now-{cfg.rule_interval}",
                "risk_score": 73,
                "severity": "high",
                "tags": ["HAIDR-TIX", "Threat Intel"],
                "max_signals": 100,
                "version": 1,
            }
            lines.append(json.dumps(rule, sort_keys=True))
        return "\n".join(lines) + "\n"

    def deployment_steps(self) -> list[str]:
        return [
            "PUT _index_template/haidr-tix-indicators with index-template.json.",
            "Load the documents: POST _bulk with indicators.bulk.ndjson (Content-Type: "
            "application/x-ndjson), "
            "using an API key limited to the indicator data stream.",
            "Import rules/indicator-match.ndjson in Kibana (Security > Rules > Import). The rules stay "
            "disabled.",
            "Enable one rule at a time after checking match volume in a preview.",
            "Reload daily. Old documents persist, but the rules ignore any with haidr_tix.valid_until in "
            "the past.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Disable the HAIDR-TIX rules in Kibana.",
            f"Delete the data stream {self.config.data_stream} (or roll it over) and reload the previous "
            "package.",
        ]


def _with(base: dict[str, Any], indicator: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(base)
    doc["threat"]["indicator"] = {**indicator, **extra}
    return doc
