"""Splunk app package: lookups, transforms, macros and disabled CIM searches.

The package is a small Splunk app (``haidr_tix_ti``) holding one lookup per
indicator kind. IPs use ``CIDR`` matching and user agents use ``WILDCARD``
matching. Every saved search ships **disabled**. Searches run on the CIM data
models (Network_Traffic, Web, Network_Resolution, Endpoint) and drop matches
whose ``expires`` time has passed.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from pydantic import Field

from haidr_tix import __version__
from haidr_tix.adapters.base import (
    AdapterConfig,
    AdapterMode,
    Artifact,
    BuildResult,
    PlatformAdapter,
    csv_text,
    host_cidr,
    register,
)
from haidr_tix.domain import ExportRecord, ObservableType

APP = "haidr_tix_ti"
_HASHES = (
    ObservableType.FILE_MD5,
    ObservableType.FILE_SHA1,
    ObservableType.FILE_SHA256,
    ObservableType.FILE_SHA512,
)
#: lookup name -> (key field, match_type or None)
LOOKUPS: dict[str, tuple[str, str | None]] = {
    "haidr_tix_ip": ("ip", "CIDR(ip)"),
    "haidr_tix_domain": ("domain", None),
    "haidr_tix_url": ("url", None),
    "haidr_tix_hash": ("file_hash", None),
    "haidr_tix_useragent": ("http_user_agent", "WILDCARD(http_user_agent)"),
}
EXTRA_COLUMNS = ("stix_id", "confidence", "tier", "severity", "tlp", "expires")


class SplunkConfig(AdapterConfig):
    cron_schedule: str = Field(default="*/15 * * * *", pattern=r"^[0-9*/,\- ]{9,64}$")
    earliest_time: str = Field(default="-20m", pattern=r"^-\d{1,4}[smhd]$")
    summaries_only: bool = True


def _lookup_for(otype: ObservableType) -> str:
    if otype in (ObservableType.IPV4, ObservableType.IPV6):
        return "haidr_tix_ip"
    if otype is ObservableType.DOMAIN:
        return "haidr_tix_domain"
    if otype is ObservableType.URL:
        return "haidr_tix_url"
    if otype is ObservableType.USER_AGENT:
        return "haidr_tix_useragent"
    return "haidr_tix_hash"


@register
class SplunkAdapter(PlatformAdapter):
    name: ClassVar[str] = "splunk"
    title: ClassVar[str] = "Splunk"
    mode: ClassVar[AdapterMode] = "detection"
    supported_types = frozenset(
        {
            ObservableType.IPV4,
            ObservableType.IPV6,
            ObservableType.DOMAIN,
            ObservableType.URL,
            ObservableType.USER_AGENT,
            *_HASHES,
        }
    )
    docs_path: ClassVar[str] = "docs/integrations/splunk.md"
    config_model = SplunkConfig
    config: SplunkConfig

    def format_value(self, record: ExportRecord) -> str:
        if record.observable_type in (ObservableType.IPV4, ObservableType.IPV6):
            return host_cidr(record.value)
        if record.observable_type in (ObservableType.DOMAIN, *_HASHES):
            return record.value.lower()
        return record.value

    def target_for(self, record: ExportRecord) -> str:
        return _lookup_for(record.observable_type)

    def _extra_exclusion(self, record: ExportRecord) -> str | None:
        if record.observable_type is ObservableType.USER_AGENT and "*" in record.value.rstrip("*"):
            return "user agent contains '*' inside the value; WILDCARD lookups cannot escape it"
        return None

    # --------------------------------------------------------------- build
    def build(self, selected: Sequence[ExportRecord]) -> BuildResult:
        entries = [self.make_entry(r) for r in selected]
        by_lookup: dict[str, list[tuple[str, ...]]] = {name: [] for name in LOOKUPS}
        for r, e in zip(selected, entries, strict=True):
            by_lookup[e.target].append(
                (
                    e.platform_value,
                    r.stix_id,
                    str(r.confidence),
                    r.tier.value,
                    r.severity.value if r.severity else "",
                    r.tlp.value,
                    str(int(e.expires_at.timestamp())),
                )
            )
        artifacts = [
            Artifact(
                path=f"{APP}/lookups/{name}.csv",
                content=csv_text((key, *EXTRA_COLUMNS), sorted(set(rows)), formula_guard=False),
                media_type="text/csv",
                description=f"Lookup with {len(set(rows))} rows",
            )
            for name, rows in by_lookup.items()
            for key in [LOOKUPS[name][0]]
        ]
        artifacts += [
            Artifact(path=f"{APP}/default/app.conf", content=_APP_CONF.format(version=__version__)),
            Artifact(path=f"{APP}/default/transforms.conf", content=render_transforms()),
            Artifact(path=f"{APP}/default/macros.conf", content=render_macros()),
            Artifact(
                path=f"{APP}/default/savedsearches.conf",
                content=self.render_savedsearches(),
                description="Correlation searches, all disabled",
            ),
            Artifact(path=f"{APP}/metadata/default.meta", content=_DEFAULT_META),
        ]
        return BuildResult(
            entries=entries,
            artifacts=artifacts,
            warnings=["All saved searches ship with disabled = 1. Enable them one at a time after review."],
            limits={"lookup_rows": {n: len(set(r)) for n, r in by_lookup.items()}},
        )

    def render_savedsearches(self) -> str:
        cfg = self.config
        so = "true" if cfg.summaries_only else "false"
        tstats = (
            f"| tstats summariesonly={so} allow_old_summaries=true count min(_time) as firstTime max(_time) "
            "as lastTime"
        )
        searches = {
            "HAIDR-TIX - Traffic with listed IP": (
                f"{tstats} from datamodel=Network_Traffic.All_Traffic by All_Traffic.src All_Traffic.dest "
                'All_Traffic.dest_port All_Traffic.action | rename "All_Traffic.*" as * '
                "| `haidr_tix_ip_enrich(src)` | `haidr_tix_ip_enrich(dest)` "
                "| where `haidr_tix_active(src)` OR `haidr_tix_active(dest)`"
            ),
            "HAIDR-TIX - Web request from listed IP or user agent": (
                f"{tstats} from datamodel=Web.Web by Web.src Web.dest Web.http_user_agent Web.status "
                '| rename "Web.*" as * | `haidr_tix_ip_enrich(src)` | `haidr_tix_ua_enrich(http_user_agent)` '
                "| where `haidr_tix_active(src)` OR `haidr_tix_active(http_user_agent)`"
            ),
            "HAIDR-TIX - Web request to listed URL": (
                f"{tstats} from datamodel=Web.Web by Web.src Web.dest Web.url "
                '| rename "Web.*" as * | `haidr_tix_url_enrich(url)` | where `haidr_tix_active(url)`'
            ),
            "HAIDR-TIX - DNS query for listed domain": (
                f"{tstats} from datamodel=Network_Resolution.DNS by DNS.src DNS.query "
                '| rename "DNS.*" as * | eval query=lower(rtrim(query, ".")) '
                "| `haidr_tix_domain_enrich(query)` | where `haidr_tix_active(query)`"
            ),
            "HAIDR-TIX - File with listed hash": (
                f"{tstats} from datamodel=Endpoint.Filesystem by Filesystem.dest Filesystem.file_path "
                'Filesystem.file_hash | rename "Filesystem.*" as * | eval file_hash=lower(file_hash) '
                "| `haidr_tix_hash_enrich(file_hash)` | where `haidr_tix_active(file_hash)`"
            ),
        }
        lines = ["# HAIDR-TIX correlation searches. All disabled: review, then enable one at a time.", ""]
        for name, search in searches.items():
            lines += [
                f"[{name}]",
                "disabled = 1",
                "description = Generated by HAIDR-TIX (https://tix.haidr.net). Matches CIM data against "
                "HAIDR-TIX lookups. Alert "
                "only.",
                f"search = {search}",
                "enableSched = 1",
                f"cron_schedule = {cfg.cron_schedule}",
                f"dispatch.earliest_time = {cfg.earliest_time}",
                "dispatch.latest_time = now",
                "counttype = number of events",
                "relation = greater than",
                "quantity = 0",
                "alert.track = 1",
                "alert.severity = 4",
                "alert.suppress = 1",
                "alert.suppress.period = 1h",
                "",
            ]
        return "\n".join(lines)

    def deployment_steps(self) -> list[str]:
        return [
            f"Copy the {APP}/ directory to $SPLUNK_HOME/etc/apps/ on the search head (or package it with "
            f"`tar czf {APP}.tgz {APP}` for Splunk Cloud app vetting).",
            "Restart Splunk or reload the app. Check the lookups with `| inputlookup haidr_tix_ip`.",
            "Make sure the CIM data models are accelerated, or set summaries_only=false in the adapter "
            "config.",
            "Enable one saved search at a time and watch its volume for a week before routing it to "
            "responders.",
            "Rebuild the package at least daily so expired and revoked rows drop out of the lookups.",
        ]

    def rollback_steps(self) -> list[str]:
        return [
            "Disable the HAIDR-TIX saved searches.",
            "Restore the previous lookups/*.csv from the earlier package, or remove the app directory.",
        ]


def render_transforms() -> str:
    lines = ["# HAIDR-TIX lookup definitions", ""]
    for name, (_key, match_type) in LOOKUPS.items():
        lines += [f"[{name}]", f"filename = {name}.csv", "case_sensitive_match = false", "max_matches = 1"]
        if match_type:
            lines.append(f"match_type = {match_type}")
        lines.append("")
    return "\n".join(lines)


def render_macros() -> str:
    lines = ["# HAIDR-TIX enrichment macros", ""]
    enrich = {
        "haidr_tix_ip_enrich": ("haidr_tix_ip", "ip"),
        "haidr_tix_domain_enrich": ("haidr_tix_domain", "domain"),
        "haidr_tix_url_enrich": ("haidr_tix_url", "url"),
        "haidr_tix_hash_enrich": ("haidr_tix_hash", "file_hash"),
        "haidr_tix_ua_enrich": ("haidr_tix_useragent", "http_user_agent"),
    }
    for macro, (lookup, key) in enrich.items():
        outputs = " ".join(f"{c} AS $field$_ti_{c}" for c in EXTRA_COLUMNS)
        lines += [
            f"[{macro}(1)]",
            "args = field",
            f"definition = lookup {lookup} {key} AS $field$ OUTPUTNEW {outputs}",
            "iseval = 0",
            "",
        ]
    lines += [
        "[haidr_tix_active(1)]",
        "args = field",
        "definition = (isnotnull($field$_ti_stix_id) AND tonumber($field$_ti_expires) > now())",
        "iseval = 0",
        "",
    ]
    return "\n".join(lines)


_APP_CONF = """\
[install]
is_configured = false

[ui]
is_visible = false
label = HAIDR-TIX Threat Intelligence

[launcher]
author = HAIDR-TIX
description = HAIDR-TIX (https://tix.haidr.net) lookups and disabled correlation searches. Review first.
version = {version}

[package]
id = haidr_tix_ti
check_for_updates = false
"""

_DEFAULT_META = """\
[]
access = read : [ * ], write : [ admin, sc_admin ]
export = none

[lookups]
export = system

[transforms]
export = system

[macros]
export = system
"""
