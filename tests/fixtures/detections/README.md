# Synthetic detection-rule fixtures

Synthetic data only (RFC 5737 addresses, RFC 2606 names). Used by `tests/unit/test_detections_*.py`.

- `upstream/`: a fake upstream release (Suricata rules, a Sentinel ARM export and a YARA file)
  for the rules-update workflow tests. It is not real upstream content.
- `upstreams.test.yaml`: a reference-only and a copy-mode upstream pointing at that release.
- `stix_bundle.json`: a STIX 2.1 bundle for the Sentinel upload-API payload tests.
