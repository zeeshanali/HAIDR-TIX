"""Elastic Security adapter (ECS threat indicators, indicator-match rules)."""

from haidr_tix.adapters.elastic.adapter import ElasticAdapter, ElasticConfig, ecs_confidence

__all__ = ["ElasticAdapter", "ElasticConfig", "ecs_confidence"]
