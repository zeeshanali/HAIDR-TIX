"""Policy model and loader (OWNER: Agent B — registry & governance).

CONTRACT (other modules rely on these names; implementers may add fields/kwargs):
- ``Policy`` with at least ``.validation: ValidationPolicy`` (from ``haidr_tix.validation.rules``).
- ``load_policy(settings: Settings) -> Policy`` reading ``settings.config_path("policy")`` and
  ``settings.config_path("exclusions")``; it must set ``validation.allow_reserved_for_tests`` from
  ``settings.test_mode_allow_reserved``.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from haidr_tix.config.settings import Settings
from haidr_tix.validation.rules import ValidationPolicy


class Policy(BaseModel):
    version: int = 1
    validation: ValidationPolicy = Field(default_factory=ValidationPolicy)


def load_policy(settings: Settings) -> Policy:
    raise NotImplementedError("implemented by the registry & governance work stream")
