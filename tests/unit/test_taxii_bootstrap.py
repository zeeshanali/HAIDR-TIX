"""The OpenTAXII bootstrap script must agree with haidr_tix on every identifier.

``deployments/docker/opentaxii/bootstrap.py`` runs inside the OpenTAXII image and
cannot import haidr_tix, so it recomputes the namespace and ids; these tests pin
both implementations together. Importing the script does not import OpenTAXII.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from haidr_tix.registry.identifiers import HAIDR_STIX_NAMESPACE
from haidr_tix.taxii.collections import HAIDR_COLLECTIONS, default_api_root_id, default_collection_id

SCRIPT = Path(__file__).resolve().parents[2] / "deployments" / "docker" / "opentaxii" / "bootstrap.py"


@pytest.fixture(scope="module")
def bootstrap() -> ModuleType:
    spec = importlib.util.spec_from_file_location("haidr_opentaxii_bootstrap", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_identifiers_match(bootstrap: ModuleType) -> None:
    assert bootstrap.NAMESPACE == HAIDR_STIX_NAMESPACE
    assert str(bootstrap.api_root_id()) == default_api_root_id()
    assert set(bootstrap.COLLECTIONS) == set(HAIDR_COLLECTIONS)
    for name in HAIDR_COLLECTIONS:
        assert str(bootstrap.collection_id(name)) == default_collection_id(name)
        assert bootstrap.COLLECTIONS[name][0] == HAIDR_COLLECTIONS[name]


def test_argument_safety(bootstrap: ModuleType) -> None:
    with pytest.raises(SystemExit):
        bootstrap._parse_args(["--public-read", "staging"])
    with pytest.raises(SystemExit):
        bootstrap._parse_args(["--public-read", "not-a-collection"])
    with pytest.raises(SystemExit):
        bootstrap._parse_args(["--writer", "same", "--reader", "same"])
    args = bootstrap._parse_args(["--public-read", "haidr-agentic-indicators"])
    assert args.public_read == ["haidr-agentic-indicators"]


def test_reader_never_gets_never_public_collections(bootstrap: ModuleType) -> None:
    ids = {name: str(bootstrap.collection_id(name)) for name in bootstrap.COLLECTIONS}
    reader = bootstrap.reader_permissions(ids)
    writer = bootstrap.writer_permissions(ids)
    assert {"staging"} == bootstrap.NEVER_PUBLIC
    assert ids["staging"] not in reader
    assert set(reader) == {cid for name, cid in ids.items() if name != "staging"}
    assert all(perms == ["read"] for perms in reader.values())
    assert set(writer) == set(ids.values())
    assert all(perms == ["read", "write"] for perms in writer.values())


def test_passwords_are_required(bootstrap: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(bootstrap.WRITER_PASSWORD_ENV, raising=False)
    with pytest.raises(SystemExit, match="at least"):
        bootstrap._password(bootstrap.WRITER_PASSWORD_ENV)
    monkeypatch.setenv(bootstrap.WRITER_PASSWORD_ENV, "short")
    with pytest.raises(SystemExit):
        bootstrap._password(bootstrap.WRITER_PASSWORD_ENV)
    monkeypatch.setenv(bootstrap.WRITER_PASSWORD_ENV, "x" * 24)
    assert bootstrap._password(bootstrap.WRITER_PASSWORD_ENV) == "x" * 24


def test_configuration_contains_no_secrets() -> None:
    text = (SCRIPT.parent / "opentaxii.yml").read_text()
    assert "secret: null" in text
    assert "public_discovery: false" in text and "taxii1: null" in text
    assert "allow_custom_properties: false" in text
    assert "SECRET-STRING" not in text
