## Summary

<!-- What does this change and why? Link related issues. -->

## Type
- [ ] Bug fix
- [ ] Feature / integration
- [ ] Intelligence source (licence evidence attached in the linked issue)
- [ ] Detection rule (tests and telemetry requirements included)
- [ ] Documentation / deployment

## Checklist
- [ ] Tests added or updated; `pytest`, `ruff check`, `ruff format --check` and `mypy` pass locally (in a venv)
- [ ] No secrets, customer data or restricted (TLP:AMBER/RED) intelligence in code, fixtures or logs
- [ ] Fixtures use synthetic data only (RFC 5737/3849 addresses, RFC 2606 names)
- [ ] Third-party content: licence reviewed and attribution recorded (or referenced instead of copied)
- [ ] Defensive scope: no scanning, exploitation, or unreviewed production enforcement
- [ ] Documentation and CHANGELOG updated where user-visible
- [ ] Status labels are honest (unit-tested / integration-tested / mock-tested / untested)
