"""API keys, roles, signed sessions and the ``api-keys`` CLI (keys generated at runtime only)."""

from __future__ import annotations

import base64
import json
import stat
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from haidr_tix.api.auth import (
    KEY_PREFIX,
    ApiKeyEntry,
    ApiKeyStore,
    Principal,
    Role,
    add_key_to_file,
    extract_key,
    generate_key,
    hash_key,
)
from haidr_tix.api.session import SessionSigner, csrf_matches
from haidr_tix.cli import ops_cmds
from haidr_tix.config.loader import ConfigError


def _secret() -> str:
    import secrets

    return secrets.token_urlsafe(48)


def _cli() -> typer.Typer:
    app = typer.Typer()

    @app.callback()
    def _root() -> None:
        """test root"""

    ops_cmds.register(app)
    return app


# -- roles and keys ----------------------------------------------------------------------


def test_role_ordering_and_parse() -> None:
    assert Role.READER < Role.ANALYST < Role.ADMIN
    assert Role.parse(" Analyst ") is Role.ANALYST
    assert Principal(name="x", role=Role.ADMIN).has(Role.READER)
    assert not Principal(name="x", role=Role.READER).has(Role.ANALYST)
    with pytest.raises(ValueError):
        Role.parse("root")


def test_generated_keys_are_random_and_prefixed() -> None:
    a, b = generate_key(), generate_key()
    assert a != b and a.startswith(KEY_PREFIX) and len(a) > 40


def test_key_entry_rejects_plain_keys_and_unknown_roles() -> None:
    with pytest.raises(ValueError):
        ApiKeyEntry(name="ops", role="reader", sha256=generate_key())  # a plain key, not a digest
    with pytest.raises(ValueError):
        ApiKeyEntry(name="ops", role="superuser", sha256=hash_key(generate_key()))
    with pytest.raises(ValueError):
        ApiKeyEntry(name="bad name!", role="reader", sha256=hash_key(generate_key()))
    with pytest.raises(ValueError):
        ApiKeyEntry.model_validate({"name": "ops", "role": "reader", "sha256": "0" * 64, "key": "x"})


def test_store_from_file_rejects_invalid_files(tmp_path: Path) -> None:
    bad = tmp_path / "keys.yaml"
    bad.write_text(
        f"keys:\n  - name: ops\n    role: reader\n    sha256: {generate_key()}\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError):
        ApiKeyStore.from_file(bad)
    dup = tmp_path / "dup.yaml"
    digest = hash_key(generate_key())
    entry = "- {{name: ops, role: {role}, sha256: '{digest}'}}\n"
    dup.write_text(
        entry.format(role="reader", digest=digest) + entry.format(role="admin", digest=digest), "utf-8"
    )
    with pytest.raises(ConfigError):
        ApiKeyStore.from_file(dup)
    assert len(ApiKeyStore.from_file(tmp_path / "missing.yaml")) == 0
    assert len(ApiKeyStore.from_file(None)) == 0


def test_store_authenticates_only_matching_keys(tmp_path: Path) -> None:
    path = tmp_path / "keys.yaml"
    reader = add_key_to_file(path, name="r", role="reader")
    admin = add_key_to_file(path, name="a", role="admin")
    store = ApiKeyStore.from_file(path)
    assert store.authenticate(reader) == Principal(name="r", role=Role.READER)
    assert store.authenticate(admin) == Principal(name="a", role=Role.ADMIN)
    for bad in (None, "", generate_key(), reader + "x", reader[:-1], "x" * 600):
        assert store.authenticate(bad) is None


def test_key_file_holds_digests_only_with_owner_only_mode(tmp_path: Path) -> None:
    path = tmp_path / "keys.yaml"
    key = add_key_to_file(path, name="ops", role="analyst")
    text = path.read_text(encoding="utf-8")
    assert key not in text and hash_key(key) in text
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(ConfigError):
        add_key_to_file(path, name="ops", role="reader")
    assert not list(tmp_path.glob("*.tmp"))


def test_extract_key_header_precedence() -> None:
    assert extract_key(None, " k1 ") == "k1"
    assert extract_key("Bearer k2", None) == "k2"
    assert extract_key("bearer   k3 ", None) == "k3"
    assert extract_key("Basic Zm9vOmJhcg==", None) is None
    assert extract_key("Bearer ", None) is None
    assert extract_key(None, None) is None


# -- signed sessions ---------------------------------------------------------------------


def test_session_roundtrip_and_csrf() -> None:
    signer = SessionSigner(_secret(), 600)
    token, sess = signer.issue(Principal(name="ana", role=Role.ANALYST), now=1_000)
    loaded = signer.load(token, now=1_100)
    assert loaded is not None and loaded.principal.role is Role.ANALYST and loaded.csrf == sess.csrf
    assert csrf_matches(loaded, sess.csrf)
    assert not csrf_matches(loaded, None) and not csrf_matches(loaded, "") and not csrf_matches(loaded, "x")


def test_session_expiry_and_tampering() -> None:
    signer = SessionSigner(_secret(), 600)
    token, _ = signer.issue(Principal(name="rd", role=Role.READER), now=1_000)
    assert signer.load(token, now=1_601) is None  # expired
    body, _, sig = token.rpartition(".")
    data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    data["r"] = "admin"
    forged = base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    assert signer.load(f"{forged}.{sig}", now=1_100) is None  # role escalation
    assert signer.load(token[:-2] + "AA", now=1_100) is None  # signature tamper
    assert signer.load(token, now=1_100) is not None
    assert SessionSigner(_secret(), 600).load(token, now=1_100) is None  # other secret
    for junk in (None, "", "nodot", "a.b", "x" * 5000):
        assert signer.load(junk) is None


def test_signed_non_dict_and_incomplete_payloads_rejected() -> None:
    signer = SessionSigner(_secret(), 600)
    assert signer.load(signer.sign_value({"n": "x"})) is None
    assert signer.load(signer.sign_value({"n": "x", "r": "god", "c": "c", "e": 10**12})) is None


def test_short_session_secret_refused() -> None:
    with pytest.raises(ValueError):
        SessionSigner("too-short", 600)


def test_login_csrf_nonce() -> None:
    signer = SessionSigner(_secret(), 600)
    nonce, cookie = signer.issue_login_csrf()
    assert signer.check_login_csrf(cookie, nonce)
    assert not signer.check_login_csrf(cookie, nonce + "x")
    assert not signer.check_login_csrf(cookie, None)
    assert not signer.check_login_csrf(None, nonce)
    assert not SessionSigner(_secret(), 600).check_login_csrf(cookie, nonce)
    expired = signer.sign_value({"l": nonce, "e": 1})
    assert not signer.check_login_csrf(expired, nonce)


# -- CLI ---------------------------------------------------------------------------------


def test_cli_api_keys_create(tmp_path: Path) -> None:
    runner = CliRunner()
    path = tmp_path / "keys.yaml"
    result = runner.invoke(
        _cli(), ["api-keys", "create", "--name", "sentinel-ops", "--role", "reader", "--file", str(path)]
    )
    assert result.exit_code == 0, result.output
    key = result.output.strip().splitlines()[-1]
    assert key.startswith(KEY_PREFIX)
    assert result.output.count(key) == 1  # printed exactly once
    assert key not in path.read_text(encoding="utf-8")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert ApiKeyStore.from_file(path).authenticate(key) == Principal(name="sentinel-ops", role=Role.READER)

    dup = runner.invoke(_cli(), ["api-keys", "create", "--name", "sentinel-ops", "--file", str(path)])
    assert dup.exit_code == 2
    bad_role = runner.invoke(
        _cli(), ["api-keys", "create", "--name", "x", "--role", "root", "--file", str(path)]
    )
    assert bad_role.exit_code == 2
    bad_name = runner.invoke(_cli(), ["api-keys", "create", "--name", "bad name", "--file", str(path)])
    assert bad_name.exit_code == 2
    assert len(ApiKeyStore.from_file(path)) == 1


def test_cli_api_keys_requires_target(monkeypatch: pytest.MonkeyPatch) -> None:
    from haidr_tix.config import settings as settings_mod

    if hasattr(settings_mod.get_settings, "cache_clear"):
        settings_mod.get_settings.cache_clear()
    result = CliRunner().invoke(_cli(), ["api-keys", "create", "--name", "x"])
    if hasattr(settings_mod.get_settings, "cache_clear"):
        settings_mod.get_settings.cache_clear()
    assert result.exit_code == 2


def test_cli_registers_ops_commands() -> None:
    result = CliRunner().invoke(_cli(), ["--help"])
    assert result.exit_code == 0
    for name in ("serve", "mcp", "api-keys"):
        assert name in result.output
