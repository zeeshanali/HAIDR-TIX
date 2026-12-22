"""Copied-but-unedited secrets must fail closed."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from haidr_tix.config.settings import Settings


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("database_url", "postgresql+psycopg://haidr_tix:CHANGE-ME@postgres:5432/haidr_tix"),
        ("taxii_password", "CHANGE-ME"),
        ("taxii_token", "CHANGE-ME"),
    ],
)
def test_placeholder_secrets_are_refused(field: str, value: str) -> None:
    with pytest.raises(ValidationError) as excinfo:
        Settings(**{field: value})
    message = str(excinfo.value)
    assert "CHANGE-ME placeholder" in message
    assert "scripts/init-env.sh" in message
    assert "input_value" not in message  # errors never echo the settings input


def test_errors_never_echo_other_secrets() -> None:
    real = "s3cr3t-value-that-must-not-leak-0123456789"
    with pytest.raises(ValidationError) as excinfo:
        Settings(taxii_password="CHANGE-ME", taxii_token=real)
    assert real not in str(excinfo.value)


def test_real_secrets_are_accepted() -> None:
    password = "t" * 24  # any non-placeholder value; built at runtime, not a credential
    s = Settings(
        database_url=f"postgresql+psycopg://haidr_tix:{password}@postgres:5432/haidr_tix",
        taxii_password=password,
    )
    assert s.taxii_password is not None
