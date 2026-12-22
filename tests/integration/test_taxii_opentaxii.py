"""Interoperability tests against a real local OpenTAXII 2.1 server.

Start the staging server and export its settings first:

    scripts/staging_taxii.sh setup && scripts/staging_taxii.sh start
    eval "$(scripts/staging_taxii.sh env)"
    .venv/bin/pytest -m integration tests/integration/test_taxii_opentaxii.py

Only synthetic objects are published, and only to a loopback server.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.domain import ObservableType
from haidr_tix.publishing.serialization import canonical_dumps, stix_timestamp, truncate_ms
from haidr_tix.publishing.stix import build_bundle
from haidr_tix.publishing.validation import validate_stix_bundle
from haidr_tix.registry.models import Publication
from haidr_tix.taxii.checkpoints import CheckpointStore
from haidr_tix.taxii.publisher import Taxii2ClientPublisher, object_key
from haidr_tix.taxii.transport import MEDIA_TYPE_TAXII_V21, Taxii2ClientTransport, TaxiiAuthError, _is_local
from haidr_tix.taxii.workflow import publish_collection
from tests.unit.publishing_helpers import T0, all_type_records, make_record

URL = os.environ.get("HAIDR_TIX_TEST_TAXII_URL", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not URL, reason="HAIDR_TIX_TEST_TAXII_URL not set (start scripts/staging_taxii.sh)"),
]

STAGING = SimpleNamespace(
    name="staging", visibility="private", content="indicators", taxii_collection_id=None, taxii_alias=None
)


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.fail(f"{name} must be set (see scripts/staging_taxii.sh env)")
    return value


@pytest.fixture(scope="module", autouse=True)
def _loopback_only() -> None:
    host = urlsplit(URL).hostname or ""
    if not _is_local(host):
        pytest.fail(f"refusing to run publication tests against non-loopback host {host!r}")


@pytest.fixture(scope="module")
def collection_id() -> str:
    return _env("HAIDR_TIX_TEST_TAXII_COLLECTION_ID")


def _transport(user: str | None, password: str | None) -> Taxii2ClientTransport:
    return Taxii2ClientTransport(
        URL,
        discovery_url=os.environ.get("HAIDR_TIX_TEST_TAXII_DISCOVERY_URL"),
        user=user,
        password=password,
        allow_insecure_localhost=True,
        read_timeout=30,
    )


@pytest.fixture(scope="module")
def writer() -> Taxii2ClientTransport:
    return _transport(_env("HAIDR_TIX_TEST_TAXII_WRITER"), _env("HAIDR_TIX_TEST_TAXII_WRITER_PASSWORD"))


@pytest.fixture(scope="module")
def reader() -> Taxii2ClientTransport:
    return _transport(_env("HAIDR_TIX_TEST_TAXII_READER"), _env("HAIDR_TIX_TEST_TAXII_READER_PASSWORD"))


class CountingTransport:
    """Wraps a transport and counts requests per method."""

    def __init__(self, inner: Taxii2ClientTransport) -> None:
        self.inner = inner
        self.api_root_url = inner.api_root_url
        self.counts: dict[str, int] = {}

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self.inner, name)
        if not callable(attr):
            return attr

        def wrapped(*args: Any, **kwargs: Any) -> Any:
            self.counts[name] = self.counts.get(name, 0) + 1
            return attr(*args, **kwargs)

        return wrapped


def _run_records(version: datetime) -> list[Any]:
    """Every observable type; a fresh version per test run so runs never collide."""
    return [r.model_copy(update={"modified": version}) for r in all_type_records()]


def _ours(objects: list[dict[str, Any]], ids: set[str]) -> list[dict[str, Any]]:
    return [o for o in objects if o["id"] in ids]


# --------------------------------------------------------------------- discovery
def test_discovery_api_root_and_collections(
    writer: Taxii2ClientTransport, reader: Taxii2ClientTransport, collection_id: str
) -> None:
    if writer.discovery_url:
        discovery = writer.discover()
        assert any(URL.endswith(r) or r.endswith(urlsplit(URL).path) for r in discovery["api_roots"])
    info = writer.api_root_info()
    assert MEDIA_TYPE_TAXII_V21 in info["versions"]
    assert info["max_content_length"] == 10 * 1024 * 1024

    w = {c["id"]: c for c in writer.list_collections()}
    r = {c["id"]: c for c in reader.list_collections()}
    assert w[collection_id]["alias"] == "staging"
    assert w[collection_id]["can_write"] is True and w[collection_id]["can_read"] is True
    assert r[collection_id]["can_write"] is False and r[collection_id]["can_read"] is True
    from haidr_tix.taxii.collections import HAIDR_COLLECTIONS, default_collection_id

    assert {default_collection_id(n) for n in HAIDR_COLLECTIONS} <= set(w)
    assert collection_id == default_collection_id("staging")


# --------------------------------------------------------------------- publish + read back
def test_publish_chunked_read_back_idempotency_and_revocation(
    session: Session, writer: Taxii2ClientTransport, reader: Taxii2ClientTransport, collection_id: str
) -> None:
    version = truncate_ms(datetime.now(UTC))
    bundle = build_bundle(_run_records(version), collection=STAGING)
    objects = bundle["objects"]
    indicator_ids = {o["id"] for o in objects if o["type"] == "indicator"}
    assert len(indicator_ids) == 12

    counting = CountingTransport(writer)
    store = CheckpointStore(session, target="taxii:integration", collection="staging")
    # A small envelope limit forces several POSTs against the real server.
    publisher = Taxii2ClientPublisher(
        counting,
        target="integration",
        checkpoints=store,
        poll_interval=0.2,
        timeout=30,
        max_content_length=6000,
    )
    result = publisher.publish(objects, collection_id)
    assert result.outcome == "success", result.errors or result.failures
    assert result.published == result.total == len(objects)
    assert result.chunks > 1 and counting.counts["add_objects"] == result.chunks

    # 1. read back as the reader identity with small pages (TAXII limit/next pagination)
    reading = CountingTransport(reader)
    read_pub = Taxii2ClientPublisher(reading)
    got = _ours(read_pub.read_back(collection_id, page_size=5), indicator_ids)
    assert {o["id"] for o in got} == indicator_ids
    assert reading.counts["get_objects"] > 1
    sent = {o["id"]: o for o in objects}
    for obj in got:  # objects come back unchanged (byte-identical canonical JSON)
        assert canonical_dumps(obj) == canonical_dumps(sent[obj["id"]]), obj["id"]
    report = validate_stix_bundle({"type": "bundle", "id": bundle["id"], "objects": got}, strict=True)
    assert report.ok, report.errors

    # 2. the same read with the plain taxii2-client library (what consumers use)
    from taxii2client.v21 import Collection, as_pages

    client = Collection(
        f"{URL}collections/{collection_id}/",
        user=_env("HAIDR_TIX_TEST_TAXII_READER"),
        password=_env("HAIDR_TIX_TEST_TAXII_READER_PASSWORD"),
    )
    paged: list[dict[str, Any]] = []
    for page in as_pages(client.get_objects, per_request=4, type="indicator"):
        paged.extend(page.get("objects", []))
    assert indicator_ids <= {o["id"] for o in paged}

    # 3. idempotency: checkpoints skip everything; without checkpoints the server dedupes
    again = publisher.publish(objects, collection_id)
    assert again.outcome == "noop" and again.skipped == len(objects)
    blind = Taxii2ClientPublisher(writer, poll_interval=0.2, timeout=30).publish(objects, collection_id)
    assert blind.outcome == "success"
    versions = _ours(read_pub.read_back(collection_id, page_size=50, all_versions=True), indicator_ids)
    mine = [o for o in versions if o["modified"] == stix_timestamp(version)]
    assert len(mine) == len(indicator_ids)  # no duplicate (id, version) pairs on the server

    # 4. revocation is a new version; added_after returns only what changed
    manifest = writer.get_manifest(collection_id, limit=1000)
    newest = max(entry["date_added"] for entry in manifest.get("objects", []))
    target = next(r for r in _run_records(version) if r.observable_type is ObservableType.DOMAIN)
    revoked = target.model_copy(update={"revoked": True, "modified": version + timedelta(seconds=1)})
    revoked_bundle = build_bundle([revoked], collection=STAGING)
    rev = publisher.publish(revoked_bundle["objects"], collection_id)
    assert rev.published == 1 and rev.skipped == len(revoked_bundle["objects"]) - 1

    latest = {o["id"]: o for o in read_pub.read_back(collection_id, page_size=50)}
    assert latest[revoked.stix_id]["revoked"] is True
    history = [o for o in read_pub.read_back(collection_id, all_versions=True) if o["id"] == revoked.stix_id]
    assert {o["modified"] for o in history} >= {stix_timestamp(version), stix_timestamp(revoked.modified)}
    added = read_pub.read_back(collection_id, added_after=newest, page_size=50)
    assert [object_key(o) for o in added] == [
        object_key(next(o for o in revoked_bundle["objects"] if o["id"] == revoked.stix_id))
    ]


# --------------------------------------------------------------------- access control
def test_access_control(reader: Taxii2ClientTransport, collection_id: str) -> None:
    import requests

    probe = build_bundle(
        [make_record(ObservableType.DOMAIN, "acl-probe.example.com", modified=T0)], collection=STAGING
    )
    envelope = canonical_dumps({"objects": probe["objects"]})
    headers = {"Accept": MEDIA_TYPE_TAXII_V21, "Content-Type": MEDIA_TYPE_TAXII_V21}
    url = f"{URL}collections/{collection_id}/objects/"

    # the server itself refuses (not only the client-side can_write check)
    anon = requests.post(url, data=envelope, headers=headers, timeout=10)
    assert anon.status_code in (401, 403)
    as_reader = requests.post(
        url,
        data=envelope,
        headers=headers,
        auth=(_env("HAIDR_TIX_TEST_TAXII_READER"), _env("HAIDR_TIX_TEST_TAXII_READER_PASSWORD")),
        timeout=10,
    )
    # OpenTAXII answers 404 to an authenticated identity without write permission
    # (it does not reveal that the collection exists); RFC-style servers use 403.
    assert as_reader.status_code in (403, 404)

    with pytest.raises(TaxiiAuthError):
        reader.add_objects(collection_id, envelope)
    with pytest.raises(TaxiiAuthError):
        _transport(None, None).list_collections()
    with pytest.raises(TaxiiAuthError):
        _transport(_env("HAIDR_TIX_TEST_TAXII_READER"), "wrong-password-for-test").list_collections()
    anon_discovery = requests.get(URL.split("/taxii2/")[0] + "/taxii2/", headers=headers, timeout=10)
    assert anon_discovery.status_code in (401, 403)  # public_discovery is off

    ids = {o["id"] for o in probe["objects"] if o["type"] == "indicator"}
    assert not _ours(Taxii2ClientPublisher(reader).read_back(collection_id, page_size=200), ids)


# --------------------------------------------------------------------- full workflow
def test_publish_collection_workflow(
    session: Session, writer: Taxii2ClientTransport, collection_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from haidr_tix.governance import eligibility

    version = truncate_ms(datetime.now(UTC))
    records = [make_record(ObservableType.URL, "https://workflow.example.org/stage2", modified=version)]
    monkeypatch.setattr(eligibility, "select_export_records", lambda s, d, **kw: records)
    monkeypatch.setattr(eligibility, "select_stix_objects", lambda s, d, **kw: [])

    out = publish_collection(
        session,
        name="staging",
        definition=STAGING,
        policy=None,
        sources={},
        transport=writer,
        target="integration-workflow",
        actor="integration-test",
        timeout=30,
        poll_interval=0.2,
    )
    assert out.collection_id == collection_id  # resolved by alias against the real server
    assert out.result.outcome == "success"
    pub = session.execute(select(Publication).where(Publication.id == out.publication_id)).scalar_one()
    assert pub.status == "success" and pub.published_count == out.result.published
    again = publish_collection(
        session,
        name="staging",
        definition=STAGING,
        policy=None,
        sources={},
        transport=writer,
        target="integration-workflow",
        timeout=30,
        poll_interval=0.2,
    )
    assert again.result.outcome == "noop"
