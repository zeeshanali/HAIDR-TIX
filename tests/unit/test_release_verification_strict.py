"""Offline regression tests for the release authenticity boundary."""

import json
import tempfile
from pathlib import Path
from unittest import TestCase

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from haidr_tix.publishing.manifest import (
    MANIFEST_NAME,
    SIGNATURE_NAME,
    SUMS_NAME,
    build_manifest,
    verify_release,
    write_sha256sums,
)
from haidr_tix.publishing.signing import Signer, signature_document


class StrictReleaseTests(TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "release"
        self.root.mkdir()
        self.data = self.root / "stix" / "test.json"
        self.data.parent.mkdir()
        self.data.write_bytes(b'{"type":"bundle","objects":[]}')
        self.signer = Signer(Ed25519PrivateKey.generate())
        self.manifest = self.root / MANIFEST_NAME
        self.manifest.write_bytes(
            build_manifest(
                self.root,
                release_id="test",
                created="2026-12-24T00:00:00Z",
                collections={},
                attributions=[],
                sources=[],
                signing={"algorithm": "ed25519", "key_id": self.signer.key_id},
            )
        )
        self.resign()

    def resign(self):
        (self.root / SIGNATURE_NAME).write_bytes(
            signature_document(self.manifest.read_bytes(), self.signer)
        )
        write_sha256sums(self.root)

    def check(self):
        return verify_release(self.root, self.signer.public_key_pem, require_signature=True)

    def rewrite_manifest(self, document):
        self.manifest.write_text(json.dumps(document), encoding="utf-8")
        self.resign()

    def test_valid_signed_release(self):
        result = self.check()
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.key_id, self.signer.key_id)
        self.assertEqual(result.files_checked, 3)

    def test_unsigned_sums_cannot_add_data_to_signed_manifest(self):
        (self.root / "unlisted.txt").write_text("unexpected", encoding="utf-8")
        write_sha256sums(self.root)
        result = self.check()
        self.assertFalse(result.ok)
        self.assertIn("file not covered by signed manifest data list: unlisted.txt", result.errors)

    def test_traversal_and_absolute_manifest_paths_are_rejected(self):
        for path in ("../outside.txt", "/etc/example", "stix//test.json", "stix/./test.json"):
            with self.subTest(path=path):
                document = json.loads(self.manifest.read_bytes())
                document["files"] = [{"path": path, "size": 0, "sha256": "0" * 64}]
                self.rewrite_manifest(document)
                self.assertFalse(self.check().ok)

    def test_duplicate_and_wrong_size_manifest_entries_fail(self):
        document = json.loads(self.manifest.read_bytes())
        document["files"][0]["size"] = 0
        document["files"].append(document["files"][0].copy())
        self.rewrite_manifest(document)
        errors = self.check().errors
        self.assertTrue(any("size mismatch" in error for error in errors))
        self.assertTrue(any("duplicate manifest" in error for error in errors))

    def test_duplicate_checksums_fail(self):
        sums = self.root / SUMS_NAME
        text = sums.read_text()
        sums.write_text(text + text.splitlines()[0] + "\n", encoding="utf-8")
        self.assertTrue(any("duplicate SHA256SUMS" in error for error in self.check().errors))

    def test_symlink_data_and_control_files_fail(self):
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("not release data", encoding="utf-8")
        link = self.root / "link.txt"
        link.symlink_to(outside)
        self.assertFalse(self.check().ok)
        link.unlink()
        sums = self.root / SUMS_NAME
        sums.unlink()
        sums.symlink_to(outside)
        self.assertFalse(self.check().ok)

    def test_wrong_schema_and_non_array_files_fail(self):
        document = json.loads(self.manifest.read_bytes())
        document["files"] = {}
        self.rewrite_manifest(document)
        self.assertFalse(self.check().ok)
        document["schema"] = "other"
        self.rewrite_manifest(document)
        self.assertFalse(self.check().ok)

    def test_missing_key_and_missing_signature_fail_when_required(self):
        self.assertFalse(verify_release(self.root, require_signature=True).ok)
        (self.root / SIGNATURE_NAME).unlink()
        write_sha256sums(self.root)
        self.assertFalse(self.check().ok)

    def test_unsigned_release_remains_supported_in_explicit_non_strict_mode(self):
        payload = json.loads(self.manifest.read_bytes())
        payload["signing"] = None
        self.manifest.write_text(json.dumps(payload), encoding="utf-8")
        (self.root / SIGNATURE_NAME).unlink()
        write_sha256sums(self.root)
        result = verify_release(self.root)
        self.assertTrue(result.ok, result.errors)
        self.assertFalse(result.signed)
        self.assertFalse(self.check().ok)

    def test_signature_metadata_must_match_trusted_key(self):
        payload = json.loads(self.manifest.read_bytes())
        payload["signing"]["key_id"] = "ed25519:" + "0" * 16
        self.rewrite_manifest(payload)
        self.assertTrue(any("key id" in error for error in self.check().errors))
