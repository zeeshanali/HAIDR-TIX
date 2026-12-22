"""API- and dashboard-specific settings.

These complement the core :class:`haidr_tix.config.settings.Settings` and are read
from the same ``HAIDR_TIX_`` environment namespace. Secrets (the session signing
secret) come from the environment only.
"""

from __future__ import annotations

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class ApiSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HAIDR_TIX_", extra="ignore", hide_input_in_errors=True)

    session_secret: SecretStr | None = Field(
        default=None,
        description="HMAC key for dashboard session cookies (>= 32 chars). Required in production.",
    )
    session_ttl_seconds: int = Field(default=8 * 3600, ge=300, le=7 * 24 * 3600)
    dashboard_enabled: bool = True
    api_docs: bool | None = Field(
        default=None,
        description="Serve Swagger UI at /docs. Default: on outside production, off in production.",
    )
    metrics_anonymous: bool = Field(
        default=False,
        description="Allow unauthenticated /metrics (only on a network-restricted scrape path).",
    )
    max_page_size: int = Field(default=500, ge=1, le=500)
    login_max_failures: int = Field(default=10, ge=1)
    login_window_seconds: int = Field(default=300, ge=10)
