from __future__ import annotations

import json
import multiprocessing
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy import update
from sqlalchemy.orm import Session

from haidr_tix.config.settings import Settings
from haidr_tix.governance import audit
from haidr_tix.monitoring.logging import REDACTED, JsonFormatter, redact
from haidr_tix.registry.lock import LockHeld, file_lock
from haidr_tix.registry.models import AuditLog
from haidr_tix.sources.models import SourceDefinition


def test_public_api_lazy_names() -> None:
    import haidr_tix

    assert "validate_observable" in haidr_tix.__all__
    assert callable(haidr_tix.validate_observable)
    with pytest.raises(AttributeError):
        _ = haidr_tix.does_not_exist  # type: ignore[attr-defined]


def test_settings_production_guards() -> None:
    with pytest.raises(ValidationError):
        Settings(environment="production", test_mode_allow_reserved=True)
    s = Settings(data_dir=Path("/tmp/x"))
    assert s.resolved_database_url == "sqlite:////tmp/x/haidr_tix.db"
    assert s.config_path("policy").name == "policy.yaml"


def test_audit_chain_detects_tampering(session: Session) -> None:
    for i in range(3):
        audit.append(
            session, actor="tester", action="test", entity_type="x", entity_id=str(i), details={"i": i}
        )
    session.commit()
    assert audit.verify_chain(session) == (True, None, 3)
    session.execute(update(AuditLog).where(AuditLog.id == 2).values(actor="mallory"))
    session.commit()
    ok, bad, _ = audit.verify_chain(session)
    assert not ok and bad == 2


def _hold(
    path: str, ready: multiprocessing.synchronize.Event, release: multiprocessing.synchronize.Event
) -> None:
    with file_lock(Path(path)):
        ready.set()
        release.wait(10)


def test_file_lock_is_exclusive_across_processes(tmp_path: Path) -> None:
    lock = tmp_path / "w.lock"
    ctx = multiprocessing.get_context("fork")
    ready, release = ctx.Event(), ctx.Event()
    p = ctx.Process(target=_hold, args=(str(lock), ready, release))
    p.start()
    try:
        assert ready.wait(10)
        with pytest.raises(LockHeld), file_lock(lock):
            pass
    finally:
        release.set()
        p.join(10)
    with file_lock(lock):
        pass


def test_redaction() -> None:
    assert redact({"password": "hunter2", "nested": {"api_key": "x"}, "ok": "v"}) == {
        "password": REDACTED,
        "nested": {"api_key": REDACTED},
        "ok": "v",
    }
    s = redact("GET https://user:s3cret@host/x Authorization: Bearer abc.def token=zzz ghp_" + "a" * 36)
    assert "s3cret" not in s and "abc.def" not in s and "zzz" not in s and "ghp_" not in s


def test_json_formatter_redacts_extra() -> None:
    import logging

    rec = logging.makeLogRecord({"msg": "password=abc", "levelname": "INFO", "name": "t", "token": "T"})
    out = json.loads(JsonFormatter().format(rec))
    assert out["msg"] == f"password={REDACTED}"
    assert out["token"] == REDACTED


def _src(**kw: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "td",
        "name": "x",
        "owner": "y",
        "adapter": "stix_bundle",
        "url": "https://example.com/x.json",
        "allowed_hosts": ["example.com"],
        "format": "stix2.1-bundle",
    }
    base.update(kw)
    return base


def test_source_schema() -> None:
    s = SourceDefinition.model_validate(_src())
    assert s.is_public and not s.license.publishable
    with pytest.raises(ValidationError):
        SourceDefinition.model_validate(_src(allowed_hosts=[]))
    with pytest.raises(ValidationError):
        SourceDefinition.model_validate(_src(scope="client-a"))
    with pytest.raises(ValidationError):
        SourceDefinition.model_validate(_src(auth={"type": "bearer", "token_env": "ghp_literal-secret"}))
    with pytest.raises(ValidationError):
        SourceDefinition.model_validate(_src(license={"reviewed": True}))
    priv = SourceDefinition.model_validate(_src(scope="private:client-a"))
    assert priv.tlp.value == "amber"
