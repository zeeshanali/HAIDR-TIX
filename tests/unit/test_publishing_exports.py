from __future__ import annotations

import csv
import io
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.config.settings import Settings
from haidr_tix.domain import TLP, ObservableType
from haidr_tix.publishing.exports import (
    CSV_COLUMNS,
    CollectionExport,
    ExportError,
    export_release,
    render_csv,
    render_generic_json,
    write_release,
)
from haidr_tix.publishing.manifest import verify_release
from haidr_tix.publishing.signing import (
    Signer,
    SigningError,
    generate_keypair,
    signature_document,
    verify_signature_document,
)
from tests.unit.publishing_helpers import all_type_records, make_record

NOW = datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
PUBLIC = SimpleNamespace(name="haidr-agentic-indicators", visibility="public", content="indicators")


@pytest.fixture
def keypair(tmp_path: Path) -> tuple[Signer, bytes]:
    priv, pub = tmp_path / "keys" / "release.pem", tmp_path / "keys" / "release.pub.pem"
    generate_keypair(priv, pub)
    return Signer.from_pem_file(priv), pub.read_bytes()


def _exports() -> list[CollectionExport]:
    return [CollectionExport(name="haidr-agentic-indicators", records=all_type_records(), definition=PUBLIC)]


def test_release_layout_checksums_and_signature(tmp_path: Path, keypair: tuple[Signer, bytes]) -> None:
    signer, pub = keypair
    result = write_release(_exports(), out_root=tmp_path / "exports", signer=signer, now=NOW)
    assert result.release_id.startswith("20261222T100000Z-")
    assert result.signed and result.key_id == signer.key_id and result.key_id.startswith("ed25519:")
    assert set(result.files) == {
        "SHA256SUMS",
        "manifest.json",
        "manifest.json.sig",
        "stix/haidr-agentic-indicators.json",
        "csv/haidr-agentic-indicators.csv",
        "json/haidr-agentic-indicators.json",
    }
    manifest = json.loads((result.path / "manifest.json").read_text())
    assert manifest["schema"] == "haidr-tix/release-manifest-v1"
    assert manifest["signing"] == {"algorithm": "ed25519", "key_id": signer.key_id}
    assert manifest["collections"]["haidr-agentic-indicators"]["indicators"] == 12
    assert manifest["attributions"] == ["Synthetic Fixture Feed (MIT) - test attribution"]
    assert not list((tmp_path / "exports").glob(".tmp-*"))
    for path in result.path.rglob("*"):
        assert stat.S_IMODE(path.stat().st_mode) == (0o755 if path.is_dir() else 0o644)

    check = verify_release(result.path, pub, require_signature=True)
    assert check.ok, check.errors
    assert check.key_id == signer.key_id and check.files_checked == 5


def test_tamper_extra_file_and_wrong_key_are_detected(tmp_path: Path, keypair: tuple[Signer, bytes]) -> None:
    signer, pub = keypair
    result = write_release(_exports(), out_root=tmp_path, signer=signer, now=NOW)
    csv_path = result.path / "csv" / "haidr-agentic-indicators.csv"
    os.chmod(csv_path, 0o644)
    csv_path.write_bytes(csv_path.read_bytes() + b"x")
    errors = verify_release(result.path, pub).errors
    assert any("checksum mismatch: csv/" in e for e in errors)
    assert any("manifest checksum mismatch" in e for e in errors)

    result2 = write_release(_exports(), out_root=tmp_path / "b", signer=signer, now=NOW)
    (result2.path / "extra.txt").write_text("unexpected")
    assert any("not covered" in e for e in verify_release(result2.path, pub).errors)

    other_priv, other_pub = tmp_path / "o" / "k.pem", tmp_path / "o" / "k.pub.pem"
    generate_keypair(other_priv, other_pub)
    result3 = write_release(_exports(), out_root=tmp_path / "c", signer=signer, now=NOW)
    assert any("signature" in e for e in verify_release(result3.path, other_pub.read_bytes()).errors)

    # a rewritten manifest (with a recomputed SHA256SUMS) still fails the signature
    manifest = result3.path / "manifest.json"
    data = json.loads(manifest.read_text())
    data["attributions"] = []
    os.chmod(manifest, 0o644)
    manifest.write_text(json.dumps(data))
    from haidr_tix.publishing.manifest import write_sha256sums

    os.chmod(result3.path / "SHA256SUMS", 0o644)
    write_sha256sums(result3.path)
    assert any("signature" in e for e in verify_release(result3.path, pub).errors)


def test_sha256sums_path_escape_is_rejected(tmp_path: Path) -> None:
    result = write_release(_exports(), out_root=tmp_path, now=NOW)
    sums = result.path / "SHA256SUMS"
    os.chmod(sums, 0o644)
    sums.write_text(sums.read_text() + "0" * 64 + "  ../../etc/passwd\n")
    assert any("escapes" in e for e in verify_release(result.path).errors)


def test_unsigned_release_and_require_signature(tmp_path: Path) -> None:
    result = write_release(_exports(), out_root=tmp_path, now=NOW)
    assert not result.signed and "manifest.json.sig" not in result.files
    assert verify_release(result.path).ok
    assert not verify_release(result.path, require_signature=True).ok


def test_releases_are_immutable_and_deterministic(tmp_path: Path) -> None:
    a = write_release(_exports(), out_root=tmp_path, now=NOW)
    with pytest.raises(ExportError, match="immutable"):
        write_release(_exports(), out_root=tmp_path, now=NOW)
    b = write_release(_exports(), out_root=tmp_path, now=NOW, release_id="second")
    name = "stix/haidr-agentic-indicators.json"
    assert (a.path / name).read_bytes() == (b.path / name).read_bytes()
    with pytest.raises(ExportError, match="invalid release id"):
        write_release(_exports(), out_root=tmp_path, now=NOW, release_id="../escape")


def test_invalid_input_leaves_nothing_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    amber = CollectionExport(
        name="haidr-agentic-indicators", records=[make_record(tlp=TLP.AMBER)], definition=PUBLIC
    )
    from haidr_tix.publishing.stix import PublicationIntegrityError

    with pytest.raises(PublicationIntegrityError):
        write_release([amber], out_root=tmp_path, now=NOW)
    from haidr_tix.publishing import exports as exports_mod
    from haidr_tix.publishing.validation import ValidationReport

    monkeypatch.setattr(
        exports_mod, "validate_stix_bundle", lambda *a, **k: ValidationReport(ok=False, errors=["boom"])
    )
    with pytest.raises(ExportError, match="failed validation: boom"):
        write_release(_exports(), out_root=tmp_path, now=NOW)
    monkeypatch.undo()

    def explode(records: object) -> bytes:
        raise OSError("disk full")

    monkeypatch.setattr(exports_mod, "render_csv", explode)
    with pytest.raises(OSError, match="disk full"):
        write_release(_exports(), out_root=tmp_path, now=NOW)
    assert list(tmp_path.iterdir()) == []  # temp dir removed, no partial release
    monkeypatch.undo()
    with pytest.raises(ExportError, match="invalid collection name"):
        write_release([CollectionExport(name="../x", records=[])], out_root=tmp_path, now=NOW)
    with pytest.raises(ExportError, match="unknown export format"):
        write_release(_exports(), out_root=tmp_path, now=NOW, formats=["xml"])
    with pytest.raises(ExportError, match="nothing to export"):
        write_release([], out_root=tmp_path, now=NOW)
    assert list(tmp_path.iterdir()) == []


def test_unpublishable_record_is_skipped_and_reported(tmp_path: Path) -> None:
    bad = make_record(pattern="[ipv4-addr:value = '203.0.113.7'")
    good = make_record(ObservableType.DOMAIN, "ok.example.com")
    result = write_release(
        [CollectionExport(name="haidr-agentic-indicators", records=[bad, good], definition=PUBLIC)],
        out_root=tmp_path,
        now=NOW,
    )
    meta = result.collections["haidr-agentic-indicators"]
    assert meta["indicators"] == 1 and meta["skipped"] == 1
    assert any(bad.stix_id in w for w in result.warnings)


def test_csv_neutralises_formula_injection() -> None:
    rec = make_record(
        ObservableType.USER_AGENT,
        '=HYPERLINK("https://evil.example.com")',
        name="+cmd|' /C calc'!A0",
        labels=["@SUM(1)", "-2+3"],
    )
    rows = list(csv.DictReader(io.StringIO(render_csv([rec]).decode("utf-8"))))
    assert list(rows[0]) == list(CSV_COLUMNS)
    for col in ("value", "name"):
        assert rows[0][col].startswith("'")
    assert all(not cell.startswith(("=", "+", "@")) for cell in rows[0].values())


def test_generic_json_export() -> None:
    rec = make_record()
    doc = json.loads(render_generic_json("haidr-agentic-indicators", [rec], "bundle--x"))
    assert doc["schema"] == "haidr-tix/export-v1"
    assert doc["stix_bundle_id"] == "bundle--x"
    item = doc["indicators"][0]
    assert item["stix_id"] == rec.stix_id and item["value"] == "203.0.113.7"
    assert sorted(item["attack_techniques"]) == ["T1110.003", "T1190"]


def test_private_collection_export_keeps_markings(tmp_path: Path) -> None:
    private = SimpleNamespace(name="private-client-a", visibility="private", content="indicators")
    rec = make_record(scope="private:client-a", tlp=TLP.AMBER)
    result = write_release(
        [CollectionExport(name="private-client-a", records=[rec], visibility="private", definition=private)],
        out_root=tmp_path,
        now=NOW,
        formats=["stix"],
    )
    assert result.files == ["SHA256SUMS", "manifest.json", "stix/private-client-a.json"]


# --------------------------------------------------------------------- signing keys
def test_keypair_permissions_and_overwrite_refusal(tmp_path: Path) -> None:
    priv, pub = tmp_path / "keys" / "k.pem", tmp_path / "keys" / "k.pub.pem"
    key_id = generate_keypair(priv, pub)
    assert stat.S_IMODE(priv.stat().st_mode) == 0o600
    assert stat.S_IMODE(pub.stat().st_mode) == 0o644
    with pytest.raises(SigningError, match="already exists"):
        generate_keypair(priv, pub)
    assert generate_keypair(priv, pub, force=True) != key_id

    os.chmod(priv, 0o644)
    with pytest.raises(SigningError, match="group/other"):
        Signer.from_pem_file(priv)
    with pytest.raises(SigningError, match="cannot read"):
        Signer.from_pem_file(tmp_path / "missing.pem")


def test_passphrase_protected_key(tmp_path: Path) -> None:
    priv, pub = tmp_path / "k.pem", tmp_path / "k.pub.pem"
    generate_keypair(priv, pub, passphrase=b"runtime-generated-passphrase")
    with pytest.raises(SigningError):
        Signer.from_pem_file(priv)
    signer = Signer.from_pem_file(priv, passphrase=b"runtime-generated-passphrase")
    doc = signature_document(b"payload", signer)
    assert verify_signature_document(b"payload", doc, pub.read_bytes()) == signer.key_id
    with pytest.raises(SigningError):
        verify_signature_document(b"payload!", doc, pub.read_bytes())
    with pytest.raises(SigningError):
        verify_signature_document(b"payload", b"not json", pub.read_bytes())


def test_non_ed25519_key_is_refused(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / "ec.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    os.chmod(path, 0o600)
    with pytest.raises(SigningError, match="not an Ed25519"):
        Signer.from_pem_file(path)


# --------------------------------------------------------------------- registry wrapper
def test_export_release_records_publication_and_audit(
    session: Session, settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from haidr_tix.governance import eligibility
    from haidr_tix.registry.models import AuditLog, Publication

    records = [make_record(), make_record(ObservableType.DOMAIN, "c2.example.net")]
    monkeypatch.setattr(eligibility, "select_export_records", lambda s, d, **kw: records, raising=False)
    monkeypatch.setattr(eligibility, "select_stix_objects", lambda s, d, **kw: [], raising=False)

    result = export_release(
        session,
        settings,
        None,
        policy=None,
        sources={},
        definitions={"haidr-agentic-indicators": PUBLIC},
        actor="tester",
        out_root=tmp_path / "exports",
    )
    session.commit()
    assert verify_release(result.path).ok
    pubs = session.execute(select(Publication)).scalars().all()
    assert [(p.collection, p.target, p.status, p.object_count) for p in pubs] == [
        ("haidr-agentic-indicators", "file", "success", 5)
    ]
    assert pubs[0].manifest_sha256 == result.manifest_sha256
    audit = session.execute(select(AuditLog).where(AuditLog.action == "export.release")).scalars().all()
    assert len(audit) == 1 and audit[0].entity_id == result.release_id
    manifest = json.loads((result.path / "manifest.json").read_text())
    assert manifest["registry"]["indicators_total"] == 0 and "url" not in json.dumps(manifest["registry"])

    with pytest.raises(ExportError, match="unknown collection"):
        export_release(
            session, settings, ["nope"], policy=None, sources={}, definitions={}, out_root=tmp_path
        )
