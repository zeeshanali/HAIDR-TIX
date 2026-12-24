# Signed release verification hardening

Consumers should validate an immutable, fully extracted directory before
importing intelligence into a SIEM or creating review-only policy packages.

```bash
haidr-tix verify-release /path/to/release --public-key /path/to/trusted.pub.pem --require-signature
```

The public key must be pinned via an independently trusted distribution
channel, not simply obtained from the same untrusted release. The verifier
checks exact coverage of every data file by the manifest and every data/control
file (except SHA256SUMS itself) by SHA256SUMS. It rejects paths that are not
canonical relative POSIX paths, duplicate entries, symlinks, non-regular files,
invalid manifest structures, incorrect sizes, missing or extra files, invalid
hashes, and signing metadata that does not match the verified key. It hashes
data files using streaming SHA-256 to avoid loading whole feeds into memory;
control files are bounded. Signature authenticity is established only when
a trusted key is supplied; use --require-signature for production consumers.

The manifest schema and exporter remain unchanged. Existing clean releases
should verify without a migration. Previously accepted malformed or extra
files now fail intentionally. Do not verify a directory that is concurrently
being modified; this is a release verifier, not a sandbox or an archive
extractor. No live TAXII publishing, cloud firewall changes or external feed
updates occur during verification.

Run the new test_release_verification_strict.py and the existing
test_publishing_exports.py plus the full project CI before deployment.
