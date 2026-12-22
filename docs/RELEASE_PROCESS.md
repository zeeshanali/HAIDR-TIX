# Release process

HAIDR-TIX uses [Semantic Versioning](https://semver.org/) (`MAJOR.MINOR.PATCH`, with
`-rc.N` pre-releases in tags when needed). The version lives in
`src/haidr_tix/__init__.py` (`__version__`) and must match the tag (`v0.1.0`).

## Gate: maintainer approval

**Nothing is released without an explicit maintainer decision.** Tagging, pushing images
and publishing a GitHub release are separate, deliberate steps:

1. The `release` workflow runs only for tags matching `v*.*.*`.
2. It pauses on the protected **`release` environment**. Configure required reviewers in
   *Settings → Environments → release*.
3. After approval it builds, checksums, generates SBOMs, signs, pushes the image to GHCR
   and creates a **draft** GitHub release.
4. A maintainer reviews the draft (notes, artifacts, signatures) and publishes it
   manually.

## Checklist

1. `main` is green in CI: format, lint, types, tests, `pip-audit`, gitleaks, Trivy,
   SBOM and the reproducible build.
2. ROADMAP.md has the actual test results for this version; COMPATIBILITY.md and
   docs/DEPLOYMENT.md have honest test-status labels.
3. CHANGELOG.md: move `[Unreleased]` entries under the new version with the date.
4. Write `docs/RELEASE_NOTES_vX.Y.Z.md`: highlights, upgrade notes, known limitations.
5. Bump `__version__`, open a PR and merge it after review.
6. Create a signed tag: `git tag -s vX.Y.Z -m "HAIDR-TIX vX.Y.Z"` and push the tag.
7. Approve the `release` environment, review the draft release, then publish it.

## Artifacts and verification

| Artifact | Integrity |
|---|---|
| `haidr_tix-X.Y.Z-py3-none-any.whl`, `haidr_tix-X.Y.Z.tar.gz` | `SHA256SUMS`, Sigstore bundle (`*.sigstore.json`), GitHub build-provenance attestation |
| `haidr-tix-vX.Y.Z.python.cdx.json` | CycloneDX SBOM of the Python environment |
| `ghcr.io/zeeshanali/haidr-tix:X.Y.Z` | cosign keyless signature, BuildKit SBOM and provenance |

Verify a download:

```bash
sha256sum --check SHA256SUMS
cosign verify-blob haidr_tix-X.Y.Z-py3-none-any.whl \
  --bundle haidr_tix-X.Y.Z-py3-none-any.whl.sigstore.json \
  --certificate-identity-regexp '^https://github.com/zeeshanali/HAIDR-TIX/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify haidr_tix-X.Y.Z-py3-none-any.whl --repo zeeshanali/HAIDR-TIX
cosign verify ghcr.io/zeeshanali/haidr-tix:X.Y.Z \
  --certificate-identity-regexp '^https://github.com/zeeshanali/HAIDR-TIX/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Reproducible builds

sdist and wheel are built with `SOURCE_DATE_EPOCH` set to the commit timestamp. CI builds
twice and compares the hashes. To reproduce locally:

```bash
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) python -m build
sha256sum dist/*
```

## Intelligence releases are separate

Software releases (this document) are separate from **intelligence exports**, which are
produced by `haidr-tix export` with their own `SHA256SUMS` and Ed25519-signed manifests.
Publishing intelligence to any public collection or service also requires explicit
approval (see PLAN.md, approval gates).
