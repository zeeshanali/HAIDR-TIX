"""Prometheus metrics (names are part of the operational contract; see docs).

Long-running services expose ``REGISTRY`` at ``/metrics``. Batch jobs call
``write_textfile`` so node-exporter's textfile collector can pick them up.
"""

from __future__ import annotations

from pathlib import Path

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, write_to_textfile

REGISTRY = CollectorRegistry(auto_describe=True)

SOURCE_FETCH_TOTAL = Counter(
    "haidr_tix_source_fetch_total",
    "Source fetch attempts by outcome",
    ["source", "outcome"],
    registry=REGISTRY,
)
SOURCE_LAST_SUCCESS = Gauge(
    "haidr_tix_source_last_success_timestamp_seconds",
    "Unix time of last successful fetch",
    ["source"],
    registry=REGISTRY,
)
SOURCE_CONSECUTIVE_FAILURES = Gauge(
    "haidr_tix_source_consecutive_failures", "Consecutive failed fetches", ["source"], registry=REGISTRY
)
ASSERTIONS_INGESTED_TOTAL = Counter(
    "haidr_tix_assertions_ingested_total",
    "Assertions processed by result",
    ["source", "result"],
    registry=REGISTRY,
)
INDICATORS = Gauge(
    "haidr_tix_indicators",
    "Indicators by scope, status and tier",
    ["scope", "status", "tier"],
    registry=REGISTRY,
)
PUBLICATION_TOTAL = Counter(
    "haidr_tix_publication_total",
    "Publications by target, collection and outcome",
    ["target", "collection", "outcome"],
    registry=REGISTRY,
)
JOB_DURATION = Histogram(
    "haidr_tix_job_duration_seconds",
    "Job duration",
    ["job"],
    registry=REGISTRY,
    buckets=(1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600),
)
JOB_LAST_STATUS = Gauge(
    "haidr_tix_job_last_success", "1 if the job's last run succeeded, else 0", ["job"], registry=REGISTRY
)
LOCK_SKIPS_TOTAL = Counter(
    "haidr_tix_lock_skips_total",
    "Jobs skipped because the single-writer lock was held",
    ["job"],
    registry=REGISTRY,
)


def write_textfile(path: Path | None) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    write_to_textfile(str(path), REGISTRY)
