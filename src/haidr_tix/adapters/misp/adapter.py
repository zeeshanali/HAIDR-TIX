"""MISP package: an event JSON plus a static MISP feed (manifest, event, hashes.csv).

UUIDs are deterministic (UUIDv5), so a rebuilt feed updates the same event in MISP
rather than creating a new one. The event's distribution is 0 (your organisation
only). Widen sharing inside MISP after review. ``to_ids`` is set only for records
that pass the enforcement gate (tier high, confidence >= 80, no
enforcement-blocking flag), so MISP's IDS exports stay conservative.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Sequence
from typing import Any, ClassVar, Literal

from pydantic import Field

from haidr_tix.adapters.base import (
    TLP_ORDER,
    AdapterConfig,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    ProposalEntry,
    canonical_json,
    enforcement_eligible,
    isoformat_z,
    register,
)
from haidr_tix.domain import TLP, ExportRecord, ObservableType
from haidr_tix.registry.identifiers import HAIDR_STIX_NAMESPACE

_ATTR: dict[ObservableType, tuple[str, str]] = {
    ObservableType.DOMAIN: ("domain", "Network activity"),
    ObservableType.URL: ("url", "Network activity"),
    ObservableType.FILE_MD5: ("md5", "Payload delivery"),
    ObservableType.FILE_SHA1: ("sha1", "Payload delivery"),
    ObservableType.FILE_SHA256: ("sha256", "Payload delivery"),
    ObservableType.FILE_SHA512: ("sha512", "Payload delivery"),
    ObservableType.USER_AGENT: ("user-agent", "Network activity"),
    ObservableType.STIX_PATTERN: ("stix2-pattern", "Payload installation"),
}


class MispConfig(AdapterConfig):
    event_info: str = Field(default="HAIDR-TIX threat intelligence", min_length=3, max_length=200)
    org_name: str = Field(default="HAIDR-TIX", min_length=2, max_length=80)
    ip_attribute_type: Literal["ip-src", "ip-dst"] = Field(
        default="ip-src",
        description="ip-src for attack sources (scanners, probes), ip-dst for C2/destinations",
    )
    threat_level_id: Literal[1, 2, 3, 4] = 2


def _uuid(kind: str, key: str) -> str:
    return str(uuid.uuid5(HAIDR_STIX_NAMESPACE, f"misp-{kind}:{key}"))


@register
class MispAdapter(PlatformAdapter):
    name: ClassVar[str] = "misp"
    title: ClassVar[str] = "MISP"
    mode: ClassVar[AdapterMode] = "export"
    supported_types = frozenset(ObservableType)
    docs_path: ClassVar[str] = "docs/integrations/misp.md"
    config_model = MispConfig
    config: MispConfig

    def attribute_type(self, r: ExportRecord) -> tuple[str, str]:
        if r.observable_type in (ObservableType.IPV4, ObservableType.IPV6):
            return self.config.ip_attribute_type, "Network activity"
        return _ATTR[r.observable_type]

    def attribute(self, r: ExportRecord, e: ProposalEntry, ts: str) -> dict[str, Any]:
        atype, category = self.attribute_type(r)
        prefix_ua = r.observable_type is ObservableType.USER_AGENT and r.value.endswith("*")
        to_ids = (
            enforcement_eligible(r) and r.observable_type is not ObservableType.STIX_PATTERN and not prefix_ua
        )
        comment = [f"confidence {r.confidence} ({r.tier.value})", f"expires {isoformat_z(e.expires_at)}"]
        if prefix_ua:
            comment.append("prefix match (trailing *)")
        if r.flags:
            comment.append("flags: " + ", ".join(r.flags))
        if r.attack_techniques:
            comment.append("ATT&CK: " + ", ".join(r.attack_techniques))
        attr: dict[str, Any] = {
            "uuid": _uuid("attribute", r.stix_id),
            "type": atype,
            "category": category,
            "value": r.value,
            "to_ids": to_ids,
            "distribution": "5",
            "comment": "; ".join(comment)[:1000],
            "timestamp": ts,
            "deleted": False,
            "disable_correlation": False,
            "Tag": [
                {"name": f"tlp:{r.tlp.value}"},
                *[{"name": f'haidr-tix:framework="{f}"'} for f in r.frameworks],
            ],
        }
        if r.first_seen:
            attr["first_seen"] = isoformat_z(r.first_seen)
        if r.last_seen and (r.first_seen is None or r.last_seen >= r.first_seen):
            attr["last_seen"] = isoformat_z(r.last_seen)
        return attr

    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        cfg = self.config
        entries = [self.make_entry(r) for r in selected]
        ts = str(int(self.now.timestamp()))
        event_uuid = _uuid("event", f"{cfg.org_name}|{cfg.event_info}")
        orgc = {"name": cfg.org_name, "uuid": _uuid("org", cfg.org_name)}
        attributes = [self.attribute(r, e, ts) for r, e in zip(selected, entries, strict=True)]
        max_tlp = max((r.tlp for r in selected), key=lambda t: TLP_ORDER[t], default=TLP.CLEAR)
        tags = [{"name": f"tlp:{max_tlp.value}"}, {"name": "haidr-tix"}]
        event = {
            "Event": {
                "uuid": event_uuid,
                "info": cfg.event_info,
                "date": self.now.date().isoformat(),
                "threat_level_id": str(cfg.threat_level_id),
                "analysis": "2",
                "distribution": "0",
                "published": False,
                "timestamp": ts,
                "publish_timestamp": "0",
                "Orgc": orgc,
                "Tag": tags,
                "Attribute": attributes,
            }
        }
        manifest = {
            event_uuid: {
                "Orgc": orgc,
                "Tag": tags,
                "info": cfg.event_info,
                "date": self.now.date().isoformat(),
                "analysis": 2,
                "threat_level_id": cfg.threat_level_id,
                "timestamp": int(ts),
            }
        }
        hashes = "".join(
            f"{hashlib.md5(a['value'].encode(), usedforsecurity=False).hexdigest()},{event_uuid}\n"
            for a in attributes
        )
        artifacts = [
            Artifact(
                path="event.json",
                content=canonical_json(event),
                media_type="application/json",
                description="MISP event for manual import (Events > Import from > MISP JSON)",
            ),
            Artifact(
                path="feed/manifest.json",
                content=canonical_json(manifest),
                media_type="application/json",
                description="MISP feed manifest",
            ),
            Artifact(
                path=f"feed/{event_uuid}.json",
                content=canonical_json(event),
                media_type="application/json",
                description="MISP feed event",
            ),
            Artifact(
                path="feed/hashes.csv",
                content=hashes,
                media_type="text/csv",
                description="Feed correlation hashes (md5 of value, event uuid)",
            ),
        ]
        warnings = []
        if any(TLP_ORDER[r.tlp] >= TLP_ORDER[TLP.AMBER] for r in selected):
            warnings.append(
                f"Event carries tlp:{max_tlp.value}. Do not serve this feed beyond the recipients that TLP "
                "allows."
            )
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            warnings=warnings,
            limits={"attributes": len(attributes), "to_ids": sum(1 for a in attributes if a["to_ids"])},
        )

    def deployment_steps(self) -> list[str]:
        return [
            "Option A: in MISP, Events > Import from > MISP JSON, and select event.json. The event arrives "
            "unpublished with distribution 0.",
            "Option B: serve feed/ over HTTPS on an internal host and add it in Sync Actions > Feeds "
            "(source format: MISP feed). Leave the feed disabled until you have reviewed a fetch.",
            "Review to_ids flags and tags. Publish or widen distribution only after review.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Re-import the previous package's event.json (same event UUID), or delete the HAIDR-TIX event.",
            "For feeds, replace feed/ with the previous package and re-fetch.",
        ]
