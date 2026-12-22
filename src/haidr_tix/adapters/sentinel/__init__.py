"""Microsoft Sentinel integration helpers.

- :mod:`.taxii_connector`: values for the "Threat Intelligence - TAXII" data connector
  (the primary, recommended integration).
- :mod:`.upload_api`: optional upload-API payload builder; disabled by default, review
  package only unless explicitly enabled and approved.

Analytics rules are built from ``detections/sentinel`` by
:mod:`haidr_tix.detection_rules.builders.sentinel_arm`.
"""

from haidr_tix.adapters.sentinel.taxii_connector import ConnectorValues, connector_values
from haidr_tix.adapters.sentinel.upload_api import (
    SentinelUploadConfig,
    UploadRefused,
    build_payloads,
    send,
    write_review_package,
)

__all__ = [
    "ConnectorValues",
    "SentinelUploadConfig",
    "UploadRefused",
    "build_payloads",
    "connector_values",
    "send",
    "write_review_package",
]
