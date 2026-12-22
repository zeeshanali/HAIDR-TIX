"""Runtime settings.

Every option has a default and can be overridden with an environment variable
prefixed ``HAIDR_TIX_`` (nested keys use ``__``). Secrets are only ever read from
the environment or a secret manager mounted as environment variables. They are
never read from YAML files committed to a repository.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from haidr_tix import __version__

PACKAGE_DIR = Path(__file__).resolve().parent.parent
DEFAULTS_DIR = PACKAGE_DIR / "config" / "defaults"


PLACEHOLDER_SECRET = "CHANGE-ME"  # noqa: S105 - the marker that is refused, not a secret


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="HAIDR_TIX_",
        env_nested_delimiter="__",
        extra="ignore",
        validate_default=True,
        # An empty variable means "not set" (Compose passes optional ones as "").
        env_ignore_empty=True,
        # Validation errors must never echo the input: it holds every secret setting.
        hide_input_in_errors=True,
    )

    environment: Literal["development", "staging", "production"] = "development"

    # storage
    data_dir: Path = Path("var")
    database_url: str | None = Field(
        default=None,
        description="SQLAlchemy URL. Defaults to SQLite at <data_dir>/haidr_tix.db.",
    )

    # configuration files; None = packaged defaults in haidr_tix/config/defaults/
    sources_file: Path = Path("config/sources.yaml")
    sources_dir: Path | None = None  # drop-in source files; None = <dir of sources_file>/sources.d
    policy_file: Path | None = None
    collections_file: Path | None = None
    exclusions_file: Path | None = None
    curated_dir: Path | None = None

    # logging / metrics
    log_level: str = "INFO"
    log_json: bool = True
    metrics_textfile: Path | None = None

    # outbound HTTP defaults; sources may tighten them
    http_user_agent: str = f"haidr-tix/{__version__} (+https://tix.haidr.net)"
    http_connect_timeout_seconds: float = 10.0
    http_read_timeout_seconds: float = 30.0
    http_total_deadline_seconds: float = 300.0
    http_max_bytes: int = 64 * 1024 * 1024
    http_max_retries: int = 4
    http_backoff_base_seconds: float = 1.0
    http_backoff_max_seconds: float = 60.0
    http_max_redirects: int = 5
    http_ca_bundle: Path | None = None
    http_rate_limit_per_minute: int = 60

    # TAXII publication target (staging by default; never a public server without approval)
    taxii_discovery_url: str | None = None
    taxii_api_root_url: str | None = None
    taxii_username: str | None = None
    taxii_password: SecretStr | None = None
    taxii_token: SecretStr | None = None  # bearer token; takes precedence over username/password
    taxii_verify_tls: bool = True
    # Scheduled publication (the ``publish`` job): auto-approval, then these collections
    # are published to the TAXII target above. Set to [] to approve without publishing.
    publish_collections: list[str] = Field(
        default_factory=lambda: [
            "haidr-curated-high-confidence",
            "haidr-agentic-indicators",
            "haidr-emerging-hunting",
            "haidr-behavioral",
        ]
    )
    taxii_target: str = "staging"  # label for publication checkpoints (matches the publish CLI default)
    taxii_allow_insecure_localhost: bool = Field(
        default=False,
        description="Allow plain HTTP only for localhost staging servers.",
    )

    # release signing (Ed25519); private key file must never be committed
    signing_key_file: Path | None = None
    signing_public_key_file: Path | None = None

    # API
    api_keys_file: Path | None = Field(
        default=None,
        description="YAML file with entries {name, role, sha256} (hashes of API keys, never plain keys).",
    )
    api_public_read: bool = Field(
        default=False,
        description="Allow unauthenticated read of public-scope, approved intelligence only.",
    )

    # test-only switch: treat RFC 5737/3849 documentation ranges and RFC 2606 names as
    # publishable so synthetic fixtures can exercise the full pipeline. Refused in production.
    test_mode_allow_reserved: bool = False

    @model_validator(mode="after")
    def _guard_placeholders(self) -> Settings:
        # A copied-but-unedited .env must fail closed, never run with a guessable secret.
        candidates = {
            "database_url": self.database_url,
            "taxii_password": self.taxii_password.get_secret_value() if self.taxii_password else None,
            "taxii_token": self.taxii_token.get_secret_value() if self.taxii_token else None,
        }
        for name, value in candidates.items():
            if value and PLACEHOLDER_SECRET in value:
                raise ValueError(
                    f"{name} still contains the {PLACEHOLDER_SECRET} placeholder: "
                    "run scripts/init-env.sh or set a real secret"
                )
        return self

    @model_validator(mode="after")
    def _guard_production(self) -> Settings:
        if self.environment == "production" and self.test_mode_allow_reserved:
            raise ValueError("test_mode_allow_reserved must never be enabled in production")
        if self.environment == "production" and self.taxii_allow_insecure_localhost:
            raise ValueError("taxii_allow_insecure_localhost must never be enabled in production")
        return self

    # derived paths --------------------------------------------------------
    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'haidr_tix.db').as_posix()}"

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def exports_dir(self) -> Path:
        return self.data_dir / "exports"

    @property
    def keys_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def lock_file(self) -> Path:
        return self.data_dir / "haidr_tix.writer.lock"

    @property
    def resolved_curated_dir(self) -> Path:
        return self.curated_dir or (self.data_dir / "curated")

    @property
    def resolved_signing_key_file(self) -> Path:
        return self.signing_key_file or (self.keys_dir / "release-signing.ed25519.pem")

    @property
    def resolved_signing_public_key_file(self) -> Path:
        return self.signing_public_key_file or (self.keys_dir / "release-signing.ed25519.pub.pem")

    def config_path(self, name: Literal["policy", "collections", "exclusions"]) -> Path:
        """Return the configured file for ``name`` or the packaged default."""
        configured = {
            "policy": self.policy_file,
            "collections": self.collections_file,
            "exclusions": self.exclusions_file,
        }[name]
        return configured or (DEFAULTS_DIR / f"{name}.yaml")

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.artifacts_dir, self.exports_dir, self.keys_dir):
            d.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings from the environment (cached)."""
    return Settings()
