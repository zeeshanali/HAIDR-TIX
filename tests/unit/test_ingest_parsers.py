"""Parsers on synthetic fixtures; malformed records are isolated, never fatal."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from haidr_tix.domain import TLP, ObservableType
from haidr_tix.parsers.common import ParseError, confidence_value, map_type, parse_timestamp
from haidr_tix.parsers.registry import PARSERS, UNPARSED_FORMATS, get_parser, parse_artifact
from haidr_tix.parsers.stix import load_objects

CSV_MAPPING = {
    "value": "value",
    "type": "type",
    "frameworks": "framework",
    "confidence": "confidence",
    "reference_url": "reference",
    "reference_name": "source",
    "first_seen": "first_seen",
    "valid_until": "review_by",
}


def _read(fixtures_dir: Path, rel: str) -> bytes:
    return (fixtures_dir / rel).read_bytes()


# ------------------------------------------------------------------ STIX
def test_stix_bundle_parser(fixtures_dir: Path) -> None:
    r = parse_artifact(
        "stix2.1-bundle", _read(fixtures_dir, "stix/agentic-attack-detections-synthetic.json"), source_id="s"
    )
    assert (r.records_seen, len(r.assertions), len(r.objects), r.skipped, r.error_count) == (26, 13, 8, 1, 4)
    by_value = {a.value: a for a in r.assertions}

    ua = by_value["synthetic-enrich/1.0"]
    assert ua.observable_type is ObservableType.USER_AGENT
    assert ua.frameworks == ["artex"]  # label and "indicates" relationship de-duplicated
    assert ua.source_confidence == 85 and ua.severity is None
    assert ua.evidence[0].url == "https://research.example.com/report-1"

    assert by_value["synthetic-fetch/*"].observable_type is ObservableType.USER_AGENT  # LIKE prefix
    ip = by_value["192.0.2.10"]
    assert ip.valid_until is not None and ip.valid_until.year == 2027
    md5 = next(a for a in r.assertions if a.observable_type is ObservableType.FILE_MD5)
    assert md5.frameworks == ["cyberstrikeai", "artex"]  # relationship adds a framework
    att = by_value["stage.example.net"]
    assert att.attack_techniques == ["T1190"] and att.tlp is TLP.GREEN
    assert all(e.source_name != "mitre-attack" for e in att.evidence)
    assert by_value["203.0.113.99"].revoked
    patterns = [a for a in r.assertions if a.observable_type is ObservableType.STIX_PATTERN]
    assert len(patterns) == 2 and all(a.pattern == a.value for a in patterns)

    joined = " | ".join(r.errors)
    for msg in ("has no pattern", "invalid or missing id", "unsupported pattern_type", "not a JSON object"):
        assert msg in joined
    assert {o.stix_type for o in r.objects} == {"identity", "tool", "intrusion-set", "relationship"}


def test_stix_accepts_envelope_list_and_single_object() -> None:
    ind = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
        "pattern": "[domain-name:value = 'x.example.com']",
        "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00Z",
    }
    for doc in ({"more": False, "objects": [ind]}, [ind], ind):
        r = parse_artifact("stix", json.dumps(doc).encode(), source_id="s")
        assert [a.value for a in r.assertions] == ["x.example.com"]


@pytest.mark.parametrize("content", [b"not json", b"\xff\xfe", b'"a string"', b"42"])
def test_stix_unparseable_document_raises(content: bytes) -> None:
    with pytest.raises(ParseError):
        parse_artifact("stix2.1-bundle", content, source_id="s")


def test_stix_object_limit() -> None:
    doc = {"type": "bundle", "objects": [{"type": "x"}] * 11}
    with pytest.raises(ParseError):
        load_objects(json.dumps(doc).encode(), max_objects=10)


def test_stix_bad_confidence_falls_back_to_label() -> None:
    ind = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
        "pattern": "[ipv4-addr:value = '192.0.2.1']",
        "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00Z",
        "confidence": 900,
        "labels": ["example", "low"],
    }
    r = parse_artifact("stix", json.dumps([ind]).encode(), source_id="s")
    assert r.assertions[0].source_confidence == 30


# ------------------------------------------------------------------ CSV
def test_csv_parser(fixtures_dir: Path) -> None:
    r = parse_artifact(
        "csv", _read(fixtures_dir, "csv/indicators.csv"), source_id="c", options={"mapping": CSV_MAPPING}
    )
    assert (r.records_seen, len(r.assertions), r.error_count) == (8, 6, 2)
    types = {a.observable_type for a in r.assertions}
    assert ObservableType.USER_AGENT in types and ObservableType.IPV6 in types
    first = r.assertions[0]
    assert first.value == "192.0.2.44" and first.frameworks == ["artex"] and first.source_confidence == 60
    assert first.valid_until is not None and first.evidence[0].source_name == "Example Research"
    assert any("mutex" in e for e in r.errors) and any("no value" in e for e in r.errors)


def test_csv_without_header_needs_columns() -> None:
    with pytest.raises(ParseError):
        parse_artifact("csv", b"192.0.2.1,ipv4\n", source_id="c", options={"has_header": False})
    r = parse_artifact(
        "csv", b"192.0.2.1,ipv4\n", source_id="c", options={"has_header": False, "columns": ["value", "type"]}
    )
    assert r.assertions[0].value == "192.0.2.1"


def test_csv_row_limit() -> None:
    body = "value,type\n" + "".join(f"192.0.2.{i},ipv4\n" for i in range(20))
    with pytest.raises(ParseError):
        parse_artifact("csv", body.encode(), source_id="c", options={"max_rows": 5})


# ------------------------------------------------------------------ ECS
def test_ecs_ndjson_parser(fixtures_dir: Path) -> None:
    r = parse_artifact("ecs-ndjson", _read(fixtures_dir, "ecs/indicators.ndjson"), source_id="e")
    assert len(r.assertions) == 5 and r.error_count == 2
    assert r.records_seen == 7  # bulk action lines are not records; the invalid line is
    nested = next(a for a in r.assertions if a.observable_type is ObservableType.URL)
    assert nested.value == "https://c2.example.net/beacon" and nested.source_confidence == 30
    ua = next(a for a in r.assertions if a.observable_type is ObservableType.USER_AGENT)
    assert ua.value == "synthetic-agent/3.1"
    assert ua.evidence[0].url == "https://research.example.com/report-6"


# ------------------------------------------------------------------ JSON feed
def test_json_feed_parser() -> None:
    doc = {
        "data": {
            "items": [
                {"ioc": "192.0.2.5", "kind": "ip", "score": "high", "tags": ["artex"]},
                {"ioc": "relay.example.org", "kind": "hostname", "score": 40},
                {"ioc": "", "kind": "ip"},
                {"ioc": "x", "kind": "registry-key"},
            ]
        }
    }
    opts = {
        "items_path": "data.items",
        "mapping": {"value": "ioc", "type": "kind", "confidence": "score", "frameworks": "tags"},
    }
    r = parse_artifact("json", json.dumps(doc).encode(), source_id="j", options=opts)
    assert [a.value for a in r.assertions] == ["192.0.2.5", "relay.example.org"]
    assert r.assertions[0].source_confidence == 85 and r.assertions[1].source_confidence == 40
    assert r.error_count == 2


def test_json_feed_items_path_must_be_a_list() -> None:
    with pytest.raises(ParseError):
        parse_artifact("json", b'{"data": {"items": 3}}', source_id="j", options={"items_path": "data.items"})


# ------------------------------------------------------------------ curated
def test_curated_parser(fixtures_dir: Path) -> None:
    r = parse_artifact("curated-yaml", _read(fixtures_dir, "curated/synthetic-aof.yaml"), source_id="cur")
    assert len(r.assertions) == 3 and r.error_count == 1
    ua = r.assertions[0]
    assert ua.observable_type is ObservableType.USER_AGENT and ua.value == "synthetic-enrich/*"
    assert ua.attack_techniques == ["T1595.002"] and ua.tlp is TLP.GREEN
    assert ua.valid_until is not None and (ua.valid_until - ua.first_seen).days == 180  # type: ignore[operator]
    assert r.assertions[2].frameworks == ["cyberstrikeai"]


@pytest.mark.parametrize(
    "content",
    [
        b"version: 1\ntitle: x\n",  # missing publisher / retrieved_at
        b"version: 1\ntitle: x\npublisher: y\nretrieved_at: 2026-01-01\nunknown_field: 1\n",
        b"version: 2\ntitle: x\npublisher: y\nretrieved_at: 2026-01-01\n",
        b": : not yaml : [",
        b"!!python/object/apply:os.system ['true']",
    ],
)
def test_curated_schema_violations_raise(content: bytes) -> None:
    with pytest.raises(ParseError):
        parse_artifact("curated-yaml", content, source_id="cur")


def test_example_curated_file_is_valid() -> None:
    root = Path(__file__).resolve().parents[2]
    r = parse_artifact("curated-yaml", (root / "config/curated/example.yaml").read_bytes(), source_id="ex")
    assert len(r.assertions) == 4 and r.error_count == 0


# ------------------------------------------------------------------ registry / helpers
def test_parser_registry() -> None:
    assert set(PARSERS) >= {
        "stix2.1-bundle",
        "csv",
        "ecs-ndjson",
        "json",
        "curated-yaml",
        "taxii2.1-envelope",
    }
    assert "html" in UNPARSED_FORMATS
    with pytest.raises(ParseError):
        get_parser("pdf")


def test_type_and_value_helpers() -> None:
    assert map_type("ip", "2001:db8::1") is ObservableType.IPV6
    assert map_type("ip", "192.0.2.1") is ObservableType.IPV4
    assert map_type("mutex", "x") is None
    assert confidence_value("High") == 85
    assert confidence_value("150") is None
    assert confidence_value(True) is None
    ts = parse_timestamp("2026-12-01")
    assert ts is not None and ts.tzinfo is not None
    assert parse_timestamp("not a date") is None
